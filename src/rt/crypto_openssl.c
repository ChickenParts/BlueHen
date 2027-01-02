// bh_crypto over OpenSSL's EVP interface: see bluehen/crypto.h. Each request is done
// inside submit(). The other side's public key is hostile input; OpenSSL checks that it
// is a point of the curve (Core 6.0 Vol 3 Part H 2.3.5.6.1).
//
// A failed call leaves the thread's OpenSSL error queue as it found it.
#include "bluehen/crypto.h"
#include "core/bound.h"
#include "core/secret.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <string.h>

#define CURVE "P-256"
#define COORD 32u

static bool aes(struct bh_crypto_req *r)
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int n = 0;
	bool ok = c && EVP_EncryptInit_ex2(c, EVP_aes_128_ecb(), r->key, NULL, NULL) == 1 &&
		  EVP_CIPHER_CTX_set_padding(c, 0) == 1 && EVP_EncryptUpdate(c, r->out, &n, r->in, 16) == 1 &&
		  n == 16;
	EVP_CIPHER_CTX_free(c);
	return ok;
}

static bool cmac(struct bh_crypto_req *r)
{
	if (BH_BOUND(BH_B_CRYPTO_CMAC_LEN, r->len > sizeof r->in))
		return false;
	char cipher[] = "AES-128-CBC";
	OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0),
			   OSSL_PARAM_construct_end() };
	EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
	EVP_MAC_CTX *c = mac ? EVP_MAC_CTX_new(mac) : NULL;
	size_t n = 0;
	bool ok = c && EVP_MAC_init(c, r->key, sizeof r->key, p) == 1 && EVP_MAC_update(c, r->in, r->len) == 1 &&
		  EVP_MAC_final(c, r->out, &n, sizeof r->out) == 1 && n == 16;
	EVP_MAC_CTX_free(c);
	EVP_MAC_free(mac);
	return ok;
}

static bool random_bytes(struct bh_crypto_req *r)
{
	if (BH_BOUND(BH_B_CRYPTO_RANDOM_LEN, r->len > sizeof r->out))
		return false;
	return !r->len || !BH_BOUND(BH_B_CRYPTO_RANDOM_FAIL, RAND_priv_bytes(r->out, (int)r->len) != 1);
}

static bool keygen(struct bh_crypto_req *r)
{
	EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", CURVE);
	BIGNUM *d = NULL, *x = NULL, *y = NULL;
	bool ok = key && EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
		  EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x) == 1 &&
		  EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) == 1 &&
		  BN_bn2binpad(d, r->priv, sizeof r->priv) == sizeof r->priv &&
		  BN_bn2binpad(x, r->out, COORD) == COORD && BN_bn2binpad(y, r->out + COORD, COORD) == COORD;
	BN_clear_free(d);
	BN_free(x);
	BN_free(y);
	EVP_PKEY_free(key); // wipes its private part
	return ok;
}

// A key from our private number, or from a public point (the other one NULL).
static EVP_PKEY *make_key(const BIGNUM *priv, const uint8_t *point, size_t n)
{
	EVP_PKEY *key = NULL;
	OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
	OSSL_PARAM *p = NULL;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (b && c && OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, CURVE, 0) == 1 &&
	    (priv ? OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, priv) :
		    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, point, n)) == 1 &&
	    (p = OSSL_PARAM_BLD_to_param(b)) && EVP_PKEY_fromdata_init(c) == 1 &&
	    EVP_PKEY_fromdata(c, &key, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, p) != 1)
		key = NULL;
	OSSL_PARAM_free(p);
	OSSL_PARAM_BLD_free(b);
	EVP_PKEY_CTX_free(c);
	return key;
}

static bool dh(struct bh_crypto_req *r)
{
	uint8_t point[1 + 2 * COORD] = { 4 }; // uncompressed
	memcpy(point + 1, r->in, 2 * COORD);
	BIGNUM *d = BN_secure_new();
	bool ok = d && BN_bin2bn(r->priv, sizeof r->priv, d) != NULL;
	EVP_PKEY *ours = ok ? make_key(d, NULL, 0) : NULL, *theirs = ok ? make_key(NULL, point, sizeof point) : NULL;
	// our number from 1 to the group's order less one, which deriving does not look at
	EVP_PKEY_CTX *check = ours ? EVP_PKEY_CTX_new_from_pkey(NULL, ours, NULL) : NULL;
	ok = check && !BH_BOUND(BH_B_CRYPTO_PRIV_RANGE, EVP_PKEY_private_check(check) != 1);
	EVP_PKEY_CTX_free(check);
	EVP_PKEY_CTX *c = ok && ours && theirs ? EVP_PKEY_CTX_new_from_pkey(NULL, ours, NULL) : NULL;
	size_t n = COORD;
	ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer_ex(c, theirs, 1) == 1 &&
	     EVP_PKEY_derive(c, r->out, &n) == 1 && n == COORD;
	EVP_PKEY_CTX_free(c);
	EVP_PKEY_free(ours);
	EVP_PKEY_free(theirs);
	BN_clear_free(d);
	bh_wipe(r->priv, sizeof r->priv); // used up
	return ok;
}

static void submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	if (BH_BOUND(BH_B_CRYPTO_BUSY, r->busy))
		return;
	r->busy = true;
	ERR_set_mark();
	memset(r->out, 0, sizeof r->out);
	bool ok = false;
	switch (r->op) {
	case BH_C_RANDOM:
		ok = random_bytes(r);
		break;
	case BH_C_AES:
		ok = aes(r);
		break;
	case BH_C_CMAC:
		ok = cmac(r);
		break;
	case BH_C_KEYGEN:
		bh_wipe(r->priv, sizeof r->priv);
		ok = keygen(r);
		break;
	case BH_C_DH:
		ok = dh(r);
		break;
	}
	ERR_pop_to_mark();
	if (!ok) {
		bh_wipe(r->out, sizeof r->out);
		if (r->op == BH_C_KEYGEN)
			bh_wipe(r->priv, sizeof r->priv);
	}
	r->busy = false;
	if (r->done)
		r->done(r, ok);
}

const struct bh_crypto *bh_crypto_openssl(void)
{
	static const struct bh_crypto c = { .ctx = NULL, .submit = submit };
	return &c;
}
