// The requests of bluehen/crypto.h against the examples of Core 6.0: the security
// functions of Vol 3 Part H 2.2 and their sample data (Appendix D), and P-256 sample data
// (Vol 2 Part G 7.1.2). Each function is put together here from the request it needs,
// once with a provider that answers inside submit() and once with one that answers later.
#define OPENSSL_SUPPRESS_DEPRECATED // RAND_set_rand_method(), to make the source fail
#include "bluehen/crypto.h"
#include "check.h"
#include "core/secret.h"
#include <openssl/err.h>
#include <openssl/rand.h>

// ---- a provider that answers later ----
#define HELD 8
static struct bh_crypto_req *held[HELD];
static unsigned n_held;
static void hold(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	r->busy = true;
	if (n_held < HELD)
		held[n_held++] = r;
}
static const struct bh_crypto later = { NULL, hold };
// Answers them, the newest first.
static void answer(void)
{
	while (n_held) {
		struct bh_crypto_req *r = held[--n_held];
		r->busy = false;
		bh_crypto_openssl()->submit(bh_crypto_openssl()->ctx, r);
	}
}

static const struct bh_crypto *C; // the one under test

static int dones;
static bool done_ok;
static void note(struct bh_crypto_req *r, bool ok)
{
	CHECK(!r->busy);
	dones++;
	done_ok = ok;
	if (r->arg)
		*(int *)r->arg = ok ? 1 : -1;
}

static bool run(struct bh_crypto_req *r)
{
	int before = dones;
	r->done = note;
	C->submit(C->ctx, r);
	if (C == &later) {
		CHECK(dones == before && r->busy);
		answer();
	}
	CHECK(dones == before + 1 && !r->busy);
	return dones == before + 1 && done_ok;
}

// ---- hex, as the specification prints it ----
static size_t hex(uint8_t *out, const char *s)
{
	size_t n = 0;
	while (*s) {
		if (*s == ' ' || *s == '_') {
			s++;
			continue;
		}
		unsigned v;
		if (sscanf(s, "%2x", &v) != 1)
			abort();
		out[n++] = (uint8_t)v;
		s += 2;
	}
	return n;
}
static bool is(const uint8_t *got, const char *want)
{
	uint8_t w[128];
	size_t n = hex(w, want);
	return !memcmp(got, w, n);
}
static bool zero(const void *p, size_t n)
{
	const uint8_t *b = p;
	while (n--)
		if (*b++)
			return false;
	return true;
}

// ---- the two block functions ----
static void e(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	struct bh_crypto_req r = { .op = BH_C_AES };
	memcpy(r.key, key, 16);
	memcpy(r.in, in, 16);
	CHECK(run(&r));
	memcpy(out, r.out, 16);
}
static void cmac(const uint8_t key[16], const uint8_t *m, size_t n, uint8_t out[16])
{
	struct bh_crypto_req r = { .op = BH_C_CMAC, .len = n };
	memcpy(r.key, key, 16);
	if (n)
		memcpy(r.in, m, n);
	CHECK(run(&r));
	memcpy(out, r.out, 16);
}

// D.1, from RFC 4493
static void t_cmac(void)
{
	uint8_t k[16], m[64], out[16];
	hex(k, "2b7e1516 28aed2a6 abf71588 09cf4f3c");
	hex(m, "6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51"
	       "30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710");
	static const struct {
		size_t len;
		const char *mac;
	} t[] = {
		{ 0, "bb1d6929 e9593728 7fa37d12 9b756746" },
		{ 16, "070a16b4 6b4d4144 f79bdd9d d04a287c" },
		{ 40, "dfa66747 de9ae630 30ca3261 1497c827" },
		{ 64, "51f0bebf 7e3b9d92 fc497417 79363cfe" },
	};
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		cmac(k, m, t[i].len, out);
		CHECK(is(out, t[i].mac));
	}
}

// 2.2.2 and D.7
static void t_ah(void)
{
	uint8_t irk[16], r_[16] = { 0 }, out[16];
	hex(irk, "ec0234a3 57c8ad05 341010a6 0a397d9b");
	hex(r_ + 13, "708194"); // r' = padding || r
	e(irk, r_, out);
	CHECK(is(out, "159d5fb7 2ebe2311 a48c1bdc c40dfbaa"));
	CHECK(is(out + 13, "0dfbaa")); // ah: the 24 least significant bits
}

// 2.2.3: c1(k, r, preq, pres, iat, rat, ia, ra) = e(k, e(k, r XOR p1) XOR p2)
static void t_c1(void)
{
	uint8_t k[16] = { 0 }, r[16], p1[16], p2[16] = { 0 }, x[16], out[16];
	hex(r, "5783D52156AD6F0E6388274EC6702EE0");
	// p1 = pres || preq || rat' || iat'
	hex(p1, "05000800000302");
	hex(p1 + 7, "07071000000101");
	p1[14] = 0x00;
	p1[15] = 0x01;
	CHECK(is(p1, "05000800000302070710000001010001"));
	// p2 = padding || ia || ra
	hex(p2 + 4, "A1A2A3A4A5A6");
	hex(p2 + 10, "B1B2B3B4B5B6");
	CHECK(is(p2, "00000000A1A2A3A4A5A6B1B2B3B4B5B6"));
	for (unsigned i = 0; i < 16; i++)
		x[i] = r[i] ^ p1[i];
	e(k, x, out);
	for (unsigned i = 0; i < 16; i++)
		x[i] = out[i] ^ p2[i];
	e(k, x, out);
	CHECK(is(out, "1E1E3FEF878988EAD2A74DC5BEF13B86"));
}

// 2.2.4: s1(k, r1, r2) = e(k, r1' || r2'), the less significant halves
static void t_s1(void)
{
	uint8_t k[16] = { 0 }, r1[16], r2[16], r_[16], out[16];
	hex(r1, "000F0E0D0C0B0A091122334455667788");
	hex(r2, "010203040506070899AABBCCDDEEFF00");
	memcpy(r_, r1 + 8, 8);
	memcpy(r_ + 8, r2 + 8, 8);
	CHECK(is(r_, "112233445566778899AABBCCDDEEFF00"));
	e(k, r_, out);
	CHECK(is(out, "9a1fe1f0e8b0f49b5b4216ae796da062"));
}

// the inputs of D.2 to D.5
#define U_ "20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6"
#define V_ "55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd"
#define X_ "d5cb8454 d177733e ffffb2ec 712baeab"
#define Y_ "a6e8e7cc 25a75f6e 216583f7 ff3dc4cf"
#define DHKEY "ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698"
#define MACKEY "2965f176 a1084a02 fd3f6a20 ce636e20"
#define A1_ "00561237 37bfce"
#define A2_ "00a71370 2dcfc1"

// 2.2.6 and D.2: f4(U, V, X, Z) = AES-CMAC_X(U || V || Z)
static void t_f4(void)
{
	uint8_t x[16], m[65], out[16];
	hex(x, X_);
	size_t n = hex(m, U_);
	n += hex(m + n, V_);
	m[n++] = 0x00;
	CHECK(n == 65);
	cmac(x, m, n, out);
	CHECK(is(out, "f2c916f1 07a9bd1c f1eda1be a974872d"));
}

// 2.2.7 and D.3
static void t_f5(void)
{
	uint8_t salt[16], w[32], t[16], m[53], out[16];
	hex(salt, "6C888391_AAF5A538_60370BDB_5A6083BE");
	hex(w, DHKEY);
	cmac(salt, w, 32, t);
	CHECK(is(t, "3c128f20 de883288 97624bdb 8dac6989"));
	size_t n = 1; // Counter || keyID || N1 || N2 || A1 || A2 || Length
	n += hex(m + n, "62746c65");
	n += hex(m + n, X_);
	n += hex(m + n, Y_);
	n += hex(m + n, A1_);
	n += hex(m + n, A2_);
	n += hex(m + n, "0100");
	CHECK(n == 53);
	m[0] = 0;
	cmac(t, m, n, out);
	CHECK(is(out, MACKEY));
	m[0] = 1;
	cmac(t, m, n, out);
	CHECK(is(out, "69867911 69d7cd23 980522b5 94750a38")); // the LTK
}

// 2.2.8 and D.4: f6(W, N1, N2, R, IOcap, A1, A2)
static void t_f6(void)
{
	uint8_t w[16], m[65], out[16];
	hex(w, MACKEY);
	size_t n = hex(m, X_);
	n += hex(m + n, Y_);
	n += hex(m + n, "12a3343b b453bb54 08da42d2 0c2d0fc8");
	n += hex(m + n, "010102");
	n += hex(m + n, A1_);
	n += hex(m + n, A2_);
	CHECK(n == 65);
	cmac(w, m, n, out);
	CHECK(is(out, "e3c47398 9cd0e8c5 d26c0b09 da958f61"));
}

// 2.2.9 and D.5: g2(U, V, X, Y) = AES-CMAC_X(U || V || Y) mod 2^32
static void t_g2(void)
{
	uint8_t x[16], m[80], out[16];
	hex(x, X_);
	size_t n = hex(m, U_);
	n += hex(m + n, V_);
	n += hex(m + n, Y_);
	CHECK(n == 80);
	cmac(x, m, n, out);
	CHECK(is(out, "1536d18d e3d20df9 9b7044c1 2f9ed5ba"));
	CHECK(is(out + 12, "2f9ed5ba"));
}

// 2.2.10, 2.2.11, D.6 and D.8
static void h6(const uint8_t w[16], const char *key_id, uint8_t out[16])
{
	uint8_t m[4];
	CHECK(hex(m, key_id) == 4);
	cmac(w, m, 4, out);
}
static void h7(const char *salt, const uint8_t w[16], uint8_t out[16])
{
	uint8_t k[16];
	CHECK(hex(k, salt) == 16);
	cmac(k, w, 16, out);
}
#define SALT1 "00000000 00000000 00000000 746D7031" // "tmp1"
#define SALT2 "00000000 00000000 00000000 746D7032" // "tmp2"
static void t_h6_h7(void)
{
	uint8_t key[16], out[16];
	hex(key, "ec0234a3 57c8ad05 341010a6 0a397d9b");
	h6(key, "6c656272", out);
	CHECK(is(out, "2d9ae102 e76dc91c e8d3a9e2 80b16399"));
	h7(SALT1, key, out);
	CHECK(is(out, "fb173597 c6a3c0ec d2998c2a 75a57011"));
}

// 2.4.2.4, 2.4.2.5 and D.9 to D.12
static void t_conversion(void)
{
	uint8_t ltk[16], link[16], mid[16], out[16];
	hex(ltk, "368df9bc e3264b58 bd066c33 334fbf64");
	h7(SALT1, ltk, mid); // CT2 = 1
	h6(mid, "6C656272", out); // "lebr"
	CHECK(is(out, "287ad379 dca40253 0a39f1f4 3047b835"));
	h6(ltk, "746D7031", mid); // CT2 = 0, "tmp1"
	h6(mid, "6C656272", out);
	CHECK(is(out, "bc1ca4ef 633fc1bd 0d8230af ee388fb0"));
	hex(link, "05040302 01000908 07060504 03020100");
	h7(SALT2, link, mid);
	h6(mid, "62726C65", out); // "brle"
	CHECK(is(out, "e85e09eb 5eccb3e2 69418a13 3211bc79"));
	h6(link, "746D7032", mid); // "tmp2"
	h6(mid, "62726C65", out);
	CHECK(is(out, "a813fb72 f1a3dfa1 8a2c9a43 f10d0a30"));
}

// ---- P-256 ----
static bool dh(const char *priv, const char *x, const char *y, const char *want)
{
	struct bh_crypto_req r = { .op = BH_C_DH };
	hex(r.priv, priv);
	hex(r.in, x);
	hex(r.in + 32, y);
	memset(r.out, 0xAA, sizeof r.out);
	bool ok = run(&r);
	CHECK(zero(r.priv, sizeof r.priv)); // used up, however it went
	if (!ok)
		CHECK(zero(r.out, sizeof r.out));
	else if (want)
		CHECK(is(r.out, want));
	CHECK(ERR_peek_error() == 0);
	return ok;
}

// Vol 2 Part G 7.1.2
static void t_dh_samples(void)
{
	static const struct {
		const char *a, *b, *ax, *ay, *bx, *by, *key;
	} t[] = {
		{ "3f49f6d4 a3c55f38 74c9b3e3 d2103f50 4aff607b eb40b799 5899b8a6 cd3c1abd", V_, U_,
		  "dc809c49 652aeb6d 63329abf 5a52155c 766345c2 8fed3024 741c8ed0 1589d28b",
		  "1ea1f0f0 1faf1d96 09592284 f19e4c00 47b58afd 8615a69f 559077b2 2faaa190",
		  "4c55f33e 429dad37 7356703a 9ab85160 472d1130 e28e3676 5f89aff9 15b1214a", DHKEY },
		{ "06a51669 3c9aa31a 6084545d 0c5db641 b48572b9 7203ddff b7ac73f7 d0457663",
		  "529aa067 0d72cd64 97502ed4 73502b03 7e8803b5 c60829a5 a3caa219 505530ba",
		  "2c31a47b 5779809e f44cb5ea af5c3e43 d5f8faad 4a8794cb 987e9b03 745c78dd",
		  "91951218 3898dfbe cd52e240 8e43871f d0211091 17bd3ed4 eaf84377 43715d4f",
		  "f465e43f f23d3f1b 9dc7dfc0 4da87581 84dbc966 204796ec cf0d6cf5 e16500cc",
		  "0201d048 bcbbd899 eeefc424 164e33c2 01c2b010 ca6b4d43 a8a155ca d8ecb279",
		  "ab85843a 2f6d883f 62e5684b 38e30733 5fe6e194 5ecd1960 4105c6f2 3221eb69" },
	};
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		CHECK(dh(t[i].a, t[i].bx, t[i].by, t[i].key));
		CHECK(dh(t[i].b, t[i].ax, t[i].ay, t[i].key));
	}
}

// Vol 3 Part H 2.3.5.6.1: a public key is a point of the curve, its coordinates below p.
static void t_dh_refused(void)
{
	const char *a = "06a51669 3c9aa31a 6084545d 0c5db641 b48572b9 7203ddff b7ac73f7 d0457663";
	const char *x = "f465e43f f23d3f1b 9dc7dfc0 4da87581 84dbc966 204796ec cf0d6cf5 e16500cc";
	const char *y = "0201d048 bcbbd899 eeefc424 164e33c2 01c2b010 ca6b4d43 a8a155ca d8ecb279";
	const char *p = "ffffffff 00000001 00000000 00000000 00000000 ffffffff ffffffff ffffffff";
	const char *nil = "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000";
	const char *all = "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff";
	// the point of the curve with x = 0
	const char *y0 = "66485c78 0e2f83d7 2433bd5d 84a06bb6 541c2af3 1dae8717 28bf856a 174f93f4";
	CHECK(dh(a, x, y, NULL));
	CHECK(dh(a, nil, y0, NULL));
	CHECK(!dh(a, p, y0, NULL)); // the same point, if x were taken modulo p
	CHECK(!dh(a, x, x, NULL));  // not on the curve
	CHECK(!dh(a, y, x, NULL));
	CHECK(!dh(a, nil, nil, NULL)); // how the point at infinity would be written
	CHECK(!dh(a, x, p, NULL));
	CHECK(!dh(a, all, y, NULL));
	CHECK(!dh(a, x, all, NULL));
	CHECK(!dh(nil, x, y, NULL)); // no private key
	CHECK(!dh(all, x, y, NULL)); // nor one beyond the group's order
}

static void t_keygen(void)
{
	struct bh_crypto_req a = { .op = BH_C_KEYGEN }, b = { .op = BH_C_KEYGEN };
	CHECK(run(&a) && run(&b));
	CHECK(!zero(a.priv, 32) && !zero(a.out, 64) && memcmp(a.priv, b.priv, 32) && memcmp(a.out, b.out, 64));
	// each side with its own private key and the other's public one
	uint8_t pa[64], pb[64], shared[32];
	memcpy(pa, a.out, 64);
	memcpy(pb, b.out, 64);
	a.op = b.op = BH_C_DH;
	memcpy(a.in, pb, 64);
	memcpy(b.in, pa, 64);
	CHECK(run(&a));
	memcpy(shared, a.out, 32);
	CHECK(run(&b) && !memcmp(shared, b.out, 32) && !zero(shared, 32));
	CHECK(zero(a.priv, 32) && zero(b.priv, 32));
	CHECK(zero(a.out + 32, 32)); // nothing of an earlier answer is left behind
	CHECK(ERR_peek_error() == 0);
}

// ---- random ----
static void t_random(void)
{
	struct bh_crypto_req r = { .op = BH_C_RANDOM, .len = 64 };
	CHECK(run(&r) && !zero(r.out, 32) && !zero(r.out + 32, 32));
	uint8_t first[64];
	memcpy(first, r.out, 64);
	CHECK(run(&r) && memcmp(first, r.out, 64));
	r.len = 16;
	CHECK(run(&r) && !zero(r.out, 16) && zero(r.out + 16, 48));
	r.len = 0;
	CHECK(run(&r) && zero(r.out, 64));
	r.len = 65;
	CHECK(!run(&r) && zero(r.out, 64));
}

static int no_bytes(unsigned char *out, int n)
{
	// what a failing source may leave behind
	memset(out, 0x5A, (size_t)n);
	return 0;
}
static int no_status(void) { return 0; }

static void t_random_fails(void)
{
	static const RAND_METHOD broken = { .bytes = no_bytes, .pseudorand = no_bytes, .status = no_status };
	CHECK(RAND_set_rand_method(&broken) == 1);
	struct bh_crypto_req r = { .op = BH_C_RANDOM, .len = 16 };
	memset(r.out, 0xAA, sizeof r.out);
	CHECK(!run(&r) && zero(r.out, sizeof r.out));
	CHECK(ERR_peek_error() == 0);
	struct bh_crypto_req k = { .op = BH_C_KEYGEN };
	memset(k.priv, 0xAA, sizeof k.priv);
	CHECK(!run(&k) && zero(k.priv, sizeof k.priv) && zero(k.out, sizeof k.out));
	CHECK(ERR_peek_error() == 0);
	CHECK(RAND_set_rand_method(NULL) == 1);
	CHECK(run(&r));
}

// ---- requests ----
static void t_refused(void)
{
	struct bh_crypto_req r = { .op = BH_C_CMAC, .len = sizeof r.in };
	CHECK(run(&r));
	r.len = sizeof r.in + 1;
	memset(r.out, 0xAA, sizeof r.out);
	CHECK(!run(&r) && zero(r.out, sizeof r.out));
	r.op = (enum bh_crypto_op)99;
	r.len = 0;
	CHECK(!run(&r));
	// an earlier error of the caller's stays where it was
	ERR_raise(ERR_LIB_USER, 1);
	unsigned long mine = ERR_peek_last_error();
	struct bh_crypto_req bad = { .op = BH_C_DH }; // no key, no point
	CHECK(!run(&bad));
	CHECK(ERR_peek_last_error() == mine);
	ERR_clear_error();

	// one that is still being worked on is left alone
	int before = dones;
	r = (struct bh_crypto_req){ .op = BH_C_AES, .busy = true, .done = note };
	bh_crypto_openssl()->submit(bh_crypto_openssl()->ctx, &r);
	CHECK(dones == before && r.busy);
}

static int chained;
static void again(struct bh_crypto_req *r, bool ok)
{
	CHECK(ok && !r->busy);
	if (++chained < 3) {
		memcpy(r->in, r->out, 16);
		C->submit(C->ctx, r);
	}
}

// Two at once, answered in either order, and one submitted again from its own done().
static void t_outstanding(void)
{
	int first = 0, second = 0;
	struct bh_crypto_req a = { .op = BH_C_CMAC, .len = 0, .done = note, .arg = &first };
	struct bh_crypto_req b = { .op = BH_C_CMAC, .len = 16, .done = note, .arg = &second };
	hex(a.key, "2b7e1516 28aed2a6 abf71588 09cf4f3c");
	memcpy(b.key, a.key, 16);
	hex(b.in, "6bc1bee2 2e409f96 e93d7e11 7393172a");
	C->submit(C->ctx, &a);
	C->submit(C->ctx, &b);
	if (C == &later)
		CHECK(!first && !second && a.busy && b.busy);
	answer();
	CHECK(first == 1 && second == 1);
	CHECK(is(a.out, "bb1d6929 e9593728 7fa37d12 9b756746") && is(b.out, "070a16b4 6b4d4144 f79bdd9d d04a287c"));

	chained = 0;
	struct bh_crypto_req c = { .op = BH_C_AES, .done = again };
	C->submit(C->ctx, &c);
	while (n_held)
		answer();
	CHECK(chained == 3);
}

static void t_equal(void)
{
	uint8_t a[16] = { 1, 2, 3 }, b[16] = { 1, 2, 3 };
	CHECK(bh_equal_ct(a, b, 16) && bh_equal_ct(a, b, 0));
	for (unsigned i = 0; i < 16; i++) {
		b[i] ^= 1;
		CHECK(!bh_equal_ct(a, b, 16) && bh_equal_ct(a, b, i));
		b[i] ^= 1;
	}
}

int main(void)
{
	const struct bh_crypto *both[] = { bh_crypto_openssl(), &later };
	for (unsigned i = 0; i < 2; i++) {
		C = both[i];
		t_cmac();
		t_ah();
		t_c1();
		t_s1();
		t_f4();
		t_f5();
		t_f6();
		t_g2();
		t_h6_h7();
		t_conversion();
		t_dh_samples();
		t_dh_refused();
		t_keygen();
		t_random();
		t_random_fails();
		t_refused();
		t_outstanding();
	}
	t_equal();
	return check_done();
}
