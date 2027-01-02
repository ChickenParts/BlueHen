// The cryptography the protocol code asks for, as requests, so that it can be done in
// software, by a library, or by a controller that answers later. Nothing here includes a
// cryptographic library; bh_crypto_openssl() is the one this tree offers (src/rt).
//
// Every value is most significant byte first, as the specification's examples print them
// (Core 6.0 Vol 3 Part H Appendix D).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum bh_crypto_op {
	BH_C_RANDOM, // out: `len` (at most 64) random bytes
	BH_C_AES,    // out: 16 bytes, AES-128 of the 16 in `in` under `key` (the function e)
	BH_C_CMAC,   // out: 16 bytes, AES-CMAC (RFC 4493) of `len` (at most 80) bytes of `in` under `key`
	BH_C_KEYGEN, // priv: a new P-256 private key; out: its public key, X then Y
	BH_C_DH,     // in: the other side's public key, X then Y; priv: ours; out: 32 bytes, the shared X
};

// The caller's, and must live until done(). It holds secrets: key, priv and out are the
// caller's to wipe, except that BH_C_DH wipes priv however it ends.
struct bh_crypto_req {
	enum bh_crypto_op op;
	bool busy; // from submit() until just before done(); such a request is not submitted again
	size_t len;
	uint8_t key[16], in[80], out[64];
	uint8_t priv[32];
	// ok false: nothing was produced, and out is zeroes.
	void (*done)(struct bh_crypto_req *, bool ok);
	void *arg;
};

// Fill in op, len, the inputs and done, then submit. done() is called once for each
// request, possibly from inside submit(), and may submit again, this request included.
struct bh_crypto {
	void *ctx;
	void (*submit)(void *ctx, struct bh_crypto_req *);
};

// Software cryptography from OpenSSL.
const struct bh_crypto *bh_crypto_openssl(void);
