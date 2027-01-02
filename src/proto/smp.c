// LE pairing, Core 6.0 Vol 3 Part H: Pairing Feature Exchange (2.3.1 to 2.3.4, 3.5),
// legacy pairing (2.3.5.5), LE Secure Connections (2.3.5.6), key distribution (2.4, 3.6),
// encrypting with what was kept (2.4.4), the Security Request (2.4.6), the 30 s of 3.4
// and the waiting of 2.3.6.
//
// A pairing advances in drive(): each step looks at what has arrived and what has been
// worked out, and does the next thing, so that it does not matter whether the
// cryptography answers inside submit() or later, or which of a PDU and an answer comes
// first. The values kept here are most significant byte first, as the functions of 2.2
// take them, except the keys that go to HCI and into a bond, which stay as the wire and
// HCI carry them: least significant byte first.
#include "proto/smp.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "core/passkey.h"
#include "core/secret.h"
#include <string.h>

#define NEVER UINT64_MAX
#define SECOND UINT64_C(1000000000)

// Command codes (3.3, Table 3.3)
enum {
	PAIRING_REQUEST = 1,
	PAIRING_RESPONSE,
	PAIRING_CONFIRM,
	PAIRING_RANDOM,
	PAIRING_FAILED,
	ENCRYPTION_INFORMATION,
	CENTRAL_IDENTIFICATION,
	IDENTITY_INFORMATION,
	IDENTITY_ADDRESS,
	SIGNING_INFORMATION,
	SECURITY_REQUEST,
	PUBLIC_KEY,
	DHKEY_CHECK,
	KEYPRESS,
};
// Their lengths, the code included (3.5, 3.6)
static const uint8_t lengths[] = { 0, 7, 7, 17, 17, 2, 17, 11, 17, 8, 17, 2, 65, 17, 2 };

// Pairing Failed reasons (3.5.5, Table 3.7)
enum {
	NO_REASON = 0, // send nothing
	PASSKEY_FAILED = 0x01,
	AUTHENTICATION_REQUIREMENTS = 0x03,
	CONFIRM_FAILED = 0x04,
	NOT_SUPPORTED = 0x05,
	KEY_SIZE = 0x06,
	COMMAND_NOT_SUPPORTED = 0x07,
	UNSPECIFIED = 0x08,
	REPEATED_ATTEMPTS = 0x09,
	INVALID_PARAMETERS = 0x0A,
	DHKEY_FAILED = 0x0B,
	COMPARISON_FAILED = 0x0C,
};

#define BONDING 0x01u // AuthReq (3.5.1)
#define MITM 0x04u
#define SECURE 0x08u
#define ENC_KEY 0x01u // key distribution (3.6.1)
#define ID_KEY 0x02u
#define KEY_BITS 0x0Fu
#define MAX_KEY_SIZE 16
#define MIN_KEY_SIZE 7
#define PASSKEY_ROUNDS 20 // 999999 has twenty bits
#define HCI_PIN_OR_KEY_MISSING 0x06

enum state {
	FREE,
	IDLE,
	SR_SENT,   // peripheral: we asked the central to pair, or to encrypt
	ENC_BOND,  // central: encrypting with a stored key
	REQ_SENT,  // initiator: waiting for the Pairing Response
	ASK_ALLOW, // responder: the person has not said whether
	RUN,       // confirm values and random numbers, or public keys and checks
	WAIT_ENC,  // for the link to be encrypted with the new key
	KEYS,      // distributing
	SPENT,     // we refused: the other side ends the link, or we do
	DEAD,      // nothing more on this link
};
static bool pairing_in(uint8_t state) { return state >= REQ_SENT && state <= KEYS; }

// the association model, as it concerns this side
enum method { JUST_WORKS, COMPARE, SHOW, TYPE };

// what has arrived or been done
#define H_TK (1u << 0) // the passkey is there (or none is needed)
#define H_PEER_CONFIRM (1u << 1)
#define H_PEER_NONCE (1u << 2)
#define H_NONCE (1u << 3)
#define H_CONFIRM (1u << 4) // ours is worked out
#define H_SENT_CONFIRM (1u << 5)
#define H_SENT_NONCE (1u << 6)
#define ROUND_BITS (H_PEER_CONFIRM | H_PEER_NONCE | H_NONCE | H_CONFIRM | H_SENT_CONFIRM | H_SENT_NONCE)
#define H_PAIR_KEY (1u << 7) // our key pair
#define H_PEER_KEY (1u << 8)
#define H_DHKEY (1u << 9)
#define H_KEY_SENT (1u << 10)
#define H_STAGE1 (1u << 11)
#define H_USER_OK (1u << 12)
#define H_F5_T (1u << 13)
#define H_MACKEY (1u << 14)
#define H_LTK (1u << 15)
#define H_CHECK (1u << 16)
#define H_CHECK_SENT (1u << 17)
#define H_PEER_CHECK (1u << 18)
#define H_NUMBER (1u << 19)   // the number to compare has been worked out
#define H_VERIFIED (1u << 24) // the other side's check is right
#define H_STK (1u << 20)
#define H_LOCAL_KEY (1u << 21)
#define H_KEYS_SENT (1u << 22)
#define H_ID_ADDRESS (1u << 23)

enum job {
	NO_JOB,
	J_NONCE,
	J_PASSKEY,
	J_KEYGEN,
	J_DH,
	J_C1,
	J_C1_END,
	J_VERIFY_C1,
	J_VERIFY_C1_END,
	J_S1,
	J_F4,
	J_VERIFY_F4,
	J_G2,
	J_F5_KEY,
	J_F5_MAC,
	J_F5_LTK,
	J_F6,
	J_VERIFY_F6,
	J_LOCAL_KEY,
};

static void drive(struct bh_smp_slot *s);

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

// Between the wire's order of bytes and the other.
static void flip(uint8_t *to, const uint8_t *from, size_t n)
{
	for (size_t i = 0; i < n; i++)
		to[i] = from[n - 1 - i];
}

// ---- the functions of 2.2 ----
static void request(struct bh_crypto_req *r, enum bh_crypto_op op, const uint8_t key[16], size_t len)
{
	r->op = op;
	r->len = len;
	memcpy(r->key, key, 16);
}

void bh_smp_c1_blocks(uint8_t p1[16], uint8_t p2[16], const uint8_t preq[7], const uint8_t pres[7], uint8_t iat,
		      const uint8_t ia[6], uint8_t rat, const uint8_t ra[6])
{
	// p1 = pres || preq || rat' || iat', p2 = padding || ia || ra
	flip(p1, pres, 7);
	flip(p1 + 7, preq, 7);
	p1[14] = rat;
	p1[15] = iat;
	memset(p2, 0, 4);
	flip(p2 + 4, ia, 6);
	flip(p2 + 10, ra, 6);
}

void bh_smp_c1_step(struct bh_crypto_req *r, const uint8_t k[16], const uint8_t in[16], const uint8_t p[16])
{
	uint8_t x[16];
	for (unsigned i = 0; i < 16; i++)
		x[i] = in[i] ^ p[i];
	request(r, BH_C_AES, k, 16);
	memcpy(r->in, x, 16);
	bh_wipe(x, sizeof x);
}

void bh_smp_s1(struct bh_crypto_req *r, const uint8_t k[16], const uint8_t r1[16], const uint8_t r2[16])
{
	request(r, BH_C_AES, k, 16);
	memcpy(r->in, r1 + 8, 8); // the less significant halves
	memcpy(r->in + 8, r2 + 8, 8);
}

void bh_smp_f4(struct bh_crypto_req *r, const uint8_t u[32], const uint8_t v[32], const uint8_t x[16], uint8_t z)
{
	request(r, BH_C_CMAC, x, 65);
	memcpy(r->in, u, 32);
	memcpy(r->in + 32, v, 32);
	r->in[64] = z;
}

void bh_smp_f5_key(struct bh_crypto_req *r, const uint8_t dhkey[32])
{
	static const uint8_t salt[16] = { 0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38,
					  0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60, 0x83, 0xBE };
	request(r, BH_C_CMAC, salt, 32);
	memcpy(r->in, dhkey, 32);
}

void bh_smp_f5(struct bh_crypto_req *r, const uint8_t t[16], uint8_t counter, const uint8_t n1[16],
	       const uint8_t n2[16], const uint8_t a1[7], const uint8_t a2[7])
{
	request(r, BH_C_CMAC, t, 53);
	r->in[0] = counter;
	memcpy(r->in + 1, "btle", 4);
	memcpy(r->in + 5, n1, 16);
	memcpy(r->in + 21, n2, 16);
	memcpy(r->in + 37, a1, 7);
	memcpy(r->in + 44, a2, 7);
	r->in[51] = 1; // Length: 256
	r->in[52] = 0;
}

void bh_smp_f6(struct bh_crypto_req *r, const uint8_t w[16], const uint8_t n1[16], const uint8_t n2[16],
	       const uint8_t value[16], const uint8_t iocap[3], const uint8_t a1[7], const uint8_t a2[7])
{
	request(r, BH_C_CMAC, w, 65);
	memcpy(r->in, n1, 16);
	memcpy(r->in + 16, n2, 16);
	memcpy(r->in + 32, value, 16);
	memcpy(r->in + 48, iocap, 3);
	memcpy(r->in + 51, a1, 7);
	memcpy(r->in + 58, a2, 7);
}

void bh_smp_g2(struct bh_crypto_req *r, const uint8_t u[32], const uint8_t v[32], const uint8_t x[16],
	       const uint8_t y[16])
{
	request(r, BH_C_CMAC, x, 80);
	memcpy(r->in, u, 32);
	memcpy(r->in + 32, v, 32);
	memcpy(r->in + 64, y, 16);
}

uint32_t bh_smp_g2_number(const uint8_t out[16])
{
	uint32_t v = (uint32_t)out[12] << 24 | (uint32_t)out[13] << 16 | (uint32_t)out[14] << 8 | out[15];
	return v % 1000000u;
}

void bh_smp_address_block(uint8_t out[7], const uint8_t addr[6], bool random)
{
	out[0] = random;
	flip(out + 1, addr, 6);
}

void bh_smp_iocap(uint8_t out[3], const uint8_t pdu[7])
{
	out[0] = pdu[3]; // AuthReq || OOB data flag || IO capability
	out[1] = pdu[2];
	out[2] = pdu[1];
}

bool bh_rpa_prepare(struct bh_crypto_req *r, const uint8_t irk[16], const uint8_t addr[6])
{
	// Vol 6 Part B 1.3.2.2: prand || hash, prand starting 0b01
	if (BH_BOUND(BH_B_SMP_RPA_TYPE, addr[5] >> 6 != 1))
		return false;
	r->op = BH_C_AES;
	r->len = 16;
	flip(r->key, irk, 16);
	memset(r->in, 0, 13);
	flip(r->in + 13, addr + 3, 3);
	return true;
}

bool bh_rpa_matched(const struct bh_crypto_req *r, const uint8_t addr[6])
{
	uint8_t hash[3];
	flip(hash, addr, 3);
	return bh_equal_ct(r->out + 13, hash, BH_BOUND(BH_B_SMP_RPA_HASH, 3));
}

// ---- who is on a link ----
static const struct bh_link *link_of(const struct bh_smp_slot *s)
{
	return bh_link_find(s->smp->links, s->handle);
}
static struct bh_smp_slot *by_handle(struct bh_smp *p, uint16_t handle)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (p->slot[i].ch && p->slot[i].handle == handle)
			return &p->slot[i];
	return NULL;
}
static const struct bh_bond *bond_of(struct bh_smp *p, const uint8_t addr[6], bool random)
{
	const struct bh_bond *b = p->io.bond ? p->io.bond(p->io.ctx, addr, random) : NULL;
	return b && (b->has_ltk || b->has_local_ltk) ? b : NULL;
}
// 2.4.4: which key of a bond is used, and when. As central the one the peripheral gave
// (2.4.4.2), as peripheral the one we gave, named by its EDIV and Rand (2.4.2.3); a
// Secure Connections key is both.
static bool key_for_central(const struct bh_bond *b) { return b && b->has_ltk; }
static bool key_for_peripheral(const struct bh_bond *b)
{
	return b && (BH_BOUND(BH_B_SMP_SC_KEY, b->sc) ? b->has_ltk : b->has_local_ltk);
}

// Nothing weaker than what is there.
static bool weaker(const struct bh_bond *old, bool sc, bool authenticated)
{
	return old && (BH_BOUND(BH_B_SMP_DOWN_SC, old->sc && !sc) ||
		       BH_BOUND(BH_B_SMP_DOWN_MITM, old->authenticated && !authenticated));
}

// ---- failures and the waiting after them (2.3.6) ----
static struct bh_smp_attempt *attempt_of(struct bh_smp *p, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < BH_SMP_ATTEMPTS; i++) {
		struct bh_smp_attempt *a = &p->attempts[i];
		if (a->failures && !memcmp(a->addr, addr, 6) && a->random == random)
			return a;
	}
	return NULL;
}
static bool waiting(struct bh_smp *p, const uint8_t addr[6], bool random)
{
	const struct bh_smp_attempt *a = attempt_of(p, addr, random);
	return a && BH_BOUND(BH_B_SMP_WAIT, p->now < a->until);
}
static void failed_once(struct bh_smp *p, const uint8_t addr[6], bool random)
{
	struct bh_smp_attempt *a = attempt_of(p, addr, random);
	if (!a) {
		// A free place, or that of whoever has failed least and longest ago: a crowd of
		// new addresses does not push out one that has failed often.
		a = &p->attempts[0];
		for (unsigned i = 1; i < BH_SMP_ATTEMPTS; i++) {
			struct bh_smp_attempt *o = &p->attempts[i];
			if (BH_BOUND(BH_B_SMP_EVICT, o->failures < a->failures ||
							     (o->failures == a->failures && o->until < a->until)))
				a = o;
		}
		memcpy(a->addr, addr, 6);
		a->random = random;
		a->failures = 0;
		a->until = 0;
	}
	// half as many for each quiet stretch as long as the longest wait
	for (uint64_t t = a->until; a->failures && BH_BOUND(BH_B_SMP_DECAY, p->now >= t + BH_SMP_WAIT_MAX_NS);
	     t += BH_SMP_WAIT_MAX_NS)
		a->failures /= 2;
	uint64_t wait = SECOND;
	if (BH_BOUND(BH_B_SMP_COUNT_CAP, a->failures < 16))
		a->failures++;
	for (unsigned i = 1; i < a->failures && wait < BH_SMP_WAIT_MAX_NS; i++)
		wait *= 2;
	a->until = p->now + (wait > BH_SMP_WAIT_MAX_NS ? BH_SMP_WAIT_MAX_NS : wait);
}

// ---- sending ----
static void flush(struct bh_smp_slot *s)
{
	while (s->tx_n) {
		if (bh_l2cap_send(s->smp->l2cap, s->ch, s->tx[0].d, s->tx[0].len) == -BH_E_AGAIN)
			return; // writable() follows
		s->tx_n--;
		memmove(s->tx, s->tx + 1, s->tx_n * sizeof s->tx[0]);
		bh_wipe(&s->tx[s->tx_n], sizeof s->tx[0]);
	}
}
static void send(struct bh_smp_slot *s, const uint8_t *pdu, size_t len)
{
	if (s->tx_n >= BH_SMP_TX_QUEUE)
		return;
	s->tx[s->tx_n].len = (uint8_t)len;
	memcpy(s->tx[s->tx_n].d, pdu, len);
	s->tx_n++;
	flush(s);
}
static void send_code(struct bh_smp_slot *s, uint8_t code, uint8_t value)
{
	uint8_t pdu[2] = { code, value };
	send(s, pdu, 2);
}
// `code`, then a value of 16 bytes, most significant first here.
static void send_value(struct bh_smp_slot *s, uint8_t code, const uint8_t value[16])
{
	uint8_t pdu[17] = { code };
	flip(pdu + 1, value, 16);
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS; // 3.4
	send(s, pdu, sizeof pdu);
	bh_wipe(pdu, sizeof pdu);
}

// ---- how a pairing ends ----
// Forgets the secrets and whatever was going on. What the cryptography still holds is
// wiped when it answers.
static void end(struct bh_smp_slot *s, enum state state)
{
	s->serial = ++s->smp->serial;
	bh_wipe(&s->secrets, sizeof s->secrets);
	if (!s->req.busy) {
		bh_wipe(s->req.key, sizeof s->req.key);
		bh_wipe(s->req.in, sizeof s->req.in);
		bh_wipe(s->req.out, sizeof s->req.out);
		bh_wipe(s->req.priv, sizeof s->req.priv);
	}
	s->state = state;
	s->job = NO_JOB;
	s->expect = s->have = 0;
	s->ask = s->early_n = 0;
	s->ltk_pending = s->keyed = false;
	s->deadline = s->ask_deadline = s->encrypt_at = 0;
}
static void wipe_queue(struct bh_smp_slot *s)
{
	bh_wipe(s->tx, sizeof s->tx);
	s->tx_n = 0;
}
static void tell(struct bh_smp_slot *s, enum bh_pair_result result, const struct bh_bond *b)
{
	struct bh_smp *p = s->smp;
	if (!s->owes_done)
		return;
	s->owes_done = false;
	if (p->io.done)
		p->io.done(p->io.ctx, s->handle, result, b);
}
static void count(struct bh_smp_slot *s)
{
	if (BH_BOUND(BH_B_SMP_COUNTED, pairing_in(s->state)))
		failed_once(s->smp, s->peer_addr, s->peer_random);
}
static void distrust(struct bh_smp_slot *s) { bh_link_distrust(s->smp->links, s->handle, s->smp->now); }

// We give up: Pairing Failed with `reason`, and the link ends. The other side does that
// when it has the reason; else we do, unless it is encrypted with what we now refuse,
// which is ended at once.
static void fail(struct bh_smp_slot *s, enum bh_pair_result result, uint8_t reason)
{
	bool encrypted = s->state == KEYS;
	end(s, SPENT);
	wipe_queue(s);
	if (reason)
		send_code(s, PAIRING_FAILED, reason);
	s->deadline = s->smp->now + BH_PAIR_DRAIN_NS;
	if (BH_BOUND(BH_B_SMP_FAIL_ENCRYPTED, encrypted)) {
		s->state = DEAD;
		s->deadline = 0;
		distrust(s);
	}
	tell(s, result, NULL);
}
// A failure that counts against the other side.
static void refuse(struct bh_smp_slot *s, enum bh_pair_result result, uint8_t reason)
{
	count(s);
	fail(s, result, reason);
}
// The link is of no more use.
static void drop(struct bh_smp_slot *s, enum bh_pair_result result)
{
	end(s, DEAD);
	wipe_queue(s);
	distrust(s);
	tell(s, result, NULL);
}

static void succeed(struct bh_smp_slot *s)
{
	struct bh_smp *p = s->smp;
	struct bh_bond b = { 0 };
	const struct bh_link *l = link_of(s);
	if (!l)
		return;
	if (s->have & H_ID_ADDRESS) {
		memcpy(b.addr, s->identity, 6);
		b.random = s->identity_random;
	} else {
		memcpy(b.addr, l->addr, 6);
		b.random = l->random;
	}
	b.sc = s->sc;
	b.authenticated = s->method != JUST_WORKS;
	if (s->sc) {
		b.has_ltk = true;
		flip(b.ltk, s->secrets.ltk, 16);
	} else {
		if (s->have & H_LTK) {
			b.has_ltk = true;
			memcpy(b.ltk, s->secrets.peer_ltk, 16);
			memcpy(b.rand, s->secrets.peer_rand, 8);
			b.ediv = s->secrets.peer_ediv;
		}
		if (s->have & H_LOCAL_KEY) {
			b.has_local_ltk = true;
			memcpy(b.local_ltk, s->secrets.local_ltk, 16);
			memcpy(b.local_rand, s->secrets.local_rand, 8);
			b.local_ediv = s->secrets.local_ediv;
		}
	}
	uint8_t any = 0; // 3.6.4: an all-zero IRK is none
	for (unsigned i = 0; i < 16; i++)
		any |= s->secrets.peer_irk[i];
	if (BH_BOUND(BH_B_SMP_IRK_ZERO, any != 0)) {
		b.has_irk = true;
		memcpy(b.irk, s->secrets.peer_irk, 16);
	}
	bool bonding = s->bonding;
	struct bh_smp_attempt *a = attempt_of(p, s->peer_addr, s->peer_random);
	if (a)
		a->failures = 0;
	end(s, IDLE);
	tell(s, BH_PAIR_OK, BH_BOUND(BH_B_SMP_NOBOND, !bonding) ? NULL : &b);
	bh_wipe(&b, sizeof b);
}

// Encrypted with the stored key: the bond as it was.
static void secured(struct bh_smp_slot *s)
{
	struct bh_smp *p = s->smp;
	const struct bh_link *l = link_of(s);
	const struct bh_bond *old = l ? bond_of(p, l->addr, l->random) : NULL;
	struct bh_bond b = { 0 };
	if (old)
		b = *old;
	end(s, IDLE);
	tell(s, BH_PAIR_OK, old ? &b : NULL);
	bh_wipe(&b, sizeof b);
}

// ---- encryption ----
static void encrypt(struct bh_smp_slot *s)
{
	struct bh_smp *p = s->smp;
	static const uint8_t zero[8];
	const uint8_t *rand = zero;
	uint16_t ediv = 0;
	uint8_t key[16];
	s->encrypt_at = 0;
	if (s->state == WAIT_ENC) {
		flip(key, s->sc ? s->secrets.ltk : s->secrets.stk, 16); // the LTK, or the STK (2.4.4.1)
	} else {
		const struct bh_link *l = link_of(s);
		const struct bh_bond *b = l ? bond_of(p, l->addr, l->random) : NULL;
		if (!key_for_central(b)) {
			drop(s, BH_PAIR_FAILED); // forgotten meanwhile
			return;
		}
		memcpy(key, b->ltk, 16);
		if (!BH_BOUND(BH_B_SMP_SC_EDIV, b->sc)) {
			rand = b->rand;
			ediv = b->ediv;
		}
	}
	int rc = bh_link_encrypt_le(p->links, s->handle, rand, ediv, key);
	bh_wipe(key, sizeof key);
	s->keyed = !rc;
	if (rc == -BH_E_AGAIN)
		s->encrypt_at = p->now + BH_PAIR_ENCRYPT_NS;
	else if (rc && rc != -BH_E_NOENT && rc != -BH_E_NODEV) // else the link is going
		drop(s, BH_PAIR_FAILED);
}

// The key for what the controller asks (7.7.65.5), or none.
static void answer_ltk(struct bh_smp *p, const struct bh_link *link, struct bh_smp_slot *s, const uint8_t rand[8],
		       uint16_t ediv)
{
	static const uint8_t zero[8];
	uint8_t key[16];
	bool have = false;
	if (s && s->state == WAIT_ENC && !s->central) {
		// the STK and a Secure Connections LTK are named by zeroes (2.4.4.1)
		if (!BH_BOUND(BH_B_SMP_LTK_NAME, ediv || memcmp(rand, zero, 8))) {
			flip(key, s->sc ? s->secrets.ltk : s->secrets.stk, 16);
			have = true;
		}
	} else if (!s || !BH_BOUND(BH_B_SMP_LTK_PAIRING, pairing_in(s->state) || s->state >= SPENT)) {
		const struct bh_bond *b = bond_of(p, link->addr, link->random);
		if (key_for_peripheral(b)) {
			if (b->sc) {
				if (!BH_BOUND(BH_B_SMP_BOND_SC_NAME, ediv || memcmp(rand, zero, 8))) {
					memcpy(key, b->ltk, 16);
					have = true;
				}
			} else if (!BH_BOUND(BH_B_SMP_BOND_NAME,
					     ediv != b->local_ediv || memcmp(rand, b->local_rand, 8))) {
				memcpy(key, b->local_ltk, 16);
				have = true;
			}
		}
	}
	int rc = bh_link_ltk_reply(p->links, link->handle, have ? key : NULL);
	bh_wipe(key, sizeof key);
	if (s)
		s->keyed = have && !rc;
	if (s && rc == -BH_E_AGAIN) {
		memmove(s->ltk_rand, rand, 8); // for another try
		s->ltk_ediv = ediv;
		s->ltk_pending = true;
		s->encrypt_at = p->now + BH_PAIR_ENCRYPT_NS;
	}
}

// ---- asking the person ----
static void ask(struct bh_smp_slot *s, enum bh_ask what, uint32_t value)
{
	struct bh_smp *p = s->smp;
	s->ask = (uint8_t)(what + 1);
	// a number shown wants no answer; the 30 s of 3.4 still run
	s->ask_deadline = what == BH_SHOW_PASSKEY ? 0 : p->now + BH_PAIR_TIMEOUT_NS;
	if (p->io.ask)
		p->io.ask(p->io.ctx, s->handle, what, value);
}

// ---- the cryptography ----
static void job_done(struct bh_crypto_req *r, bool ok);
static void submit(struct bh_smp_slot *s, enum job job)
{
	s->job = (uint8_t)job;
	s->job_serial = s->serial;
	s->req.done = job_done;
	s->req.arg = s;
	s->smp->crypto->submit(s->smp->crypto->ctx, &s->req);
}
static void random_bytes(struct bh_smp_slot *s, enum job job, size_t n)
{
	s->req.op = BH_C_RANDOM;
	s->req.len = n;
	submit(s, job);
}
// Without a public address the link was made with the static random one; a link made
// with neither has none, and nothing can be computed for it.
static bool no_address(const struct bh_smp_slot *s)
{
	return !BH_BOUND(BH_B_SMP_OWN_STATIC, s->own_random) && !s->smp->hci->have_bdaddr;
}
// A and B of f5 and f6: the initiator's address and the responder's, with their types.
static void addresses(const struct bh_smp_slot *s, uint8_t a[7], uint8_t b[7])
{
	bh_smp_address_block(s->central ? a : b, s->own_addr, s->own_random);
	bh_smp_address_block(s->central ? b : a, s->peer_addr, s->peer_random);
}
// c1 of 2.2.3, both steps with TK; `value` is our random number or the other's.
static void c1(struct bh_smp_slot *s, enum job job, const uint8_t value[16])
{
	uint8_t p1[16], p2[16];
	const uint8_t *ia = s->central ? s->own_addr : s->peer_addr, *ra = s->central ? s->peer_addr : s->own_addr;
	uint8_t iat = s->central ? s->own_random : s->peer_random, rat = s->central ? s->peer_random : s->own_random;
	bh_smp_c1_blocks(p1, p2, s->preq, s->pres, iat, ia, rat, ra);
	if (job == J_C1 || job == J_VERIFY_C1)
		bh_smp_c1_step(&s->req, s->secrets.tk, value, p1);
	else
		bh_smp_c1_step(&s->req, s->secrets.tk, s->secrets.c1_first, p2);
	submit(s, job);
}
static uint8_t z_bit(const struct bh_smp_slot *s)
{
	return (uint8_t)(0x80 | (s->secrets.passkey >> s->round & 1)); // 2.3.5.6.3
}
static void set_passkey(struct bh_smp_slot *s, uint32_t v)
{
	s->secrets.passkey = v;
	memset(s->secrets.tk, 0, 12); // 2.3.5.5: the passkey as a number of 128 bits
	for (unsigned i = 0; i < 4; i++)
		s->secrets.tk[15 - i] = (uint8_t)(v >> (8 * i));
	s->have |= H_TK;
}

static void job_done(struct bh_crypto_req *r, bool ok)
{
	struct bh_smp_slot *s = r->arg;
	struct bh_smp_secrets *k = &s->secrets;
	enum job job = (enum job)s->job;
	// given up meanwhile, or for an earlier pairing
	if (BH_BOUND(BH_B_SMP_STALE, job == NO_JOB || s->job_serial != s->serial)) {
		bh_wipe(r->key, sizeof r->key);
		bh_wipe(r->in, sizeof r->in);
		bh_wipe(r->out, sizeof r->out);
		bh_wipe(r->priv, sizeof r->priv);
		return;
	}
	s->job = NO_JOB;
	if (BH_BOUND(BH_B_SMP_CRYPTO_OK, !ok)) {
		// 3.5.5: a public key that is not a point of the curve is told by its reason
		refuse(s, BH_PAIR_FAILED, job == J_DH ? DHKEY_FAILED : UNSPECIFIED);
		return;
	}
	switch (job) {
	case J_NONCE:
		memcpy(k->nonce, r->out, 16);
		s->have |= H_NONCE;
		break;
	case J_PASSKEY: {
		uint32_t v = 0;
		if (!bh_passkey_from(r->out, &v)) { // one chance in millions
			refuse(s, BH_PAIR_FAILED, UNSPECIFIED);
			return;
		}
		set_passkey(s, v);
		bh_wipe(r->out, sizeof r->out);
		ask(s, BH_SHOW_PASSKEY, v);
		break;
	}
	case J_KEYGEN:
		memcpy(s->pkx, r->out, 32);
		memcpy(s->pky, r->out + 32, 32);
		s->have |= H_PAIR_KEY;
		break;
	case J_DH:
		memcpy(k->dhkey, r->out, 32);
		s->have |= H_DHKEY;
		break;
	case J_C1:
	case J_VERIFY_C1:
		memcpy(k->c1_first, r->out, 16);
		c1(s, job == J_C1 ? J_C1_END : J_VERIFY_C1_END, NULL);
		break;
	case J_C1_END:
		memcpy(k->confirm, r->out, 16);
		s->have |= H_CONFIRM;
		break;
	case J_VERIFY_C1_END:
	case J_VERIFY_F4:
		if (BH_BOUND(BH_B_SMP_CONFIRM, !bh_equal_ct(r->out, k->peer_confirm, 16))) {
			refuse(s, BH_PAIR_FAILED, CONFIRM_FAILED);
			return;
		}
		if (job == J_VERIFY_C1_END) {
			// s1(TK, Srand, Mrand) (2.3.5.5)
			bh_smp_s1(&s->req, k->tk, s->central ? k->peer_nonce : k->nonce,
				  s->central ? k->nonce : k->peer_nonce);
			submit(s, J_S1);
		} else if (s->method == TYPE || s->method == SHOW) {
			if (!s->central) { // ours follows theirs
				send_value(s, PAIRING_RANDOM, k->nonce);
				s->expect |= 1u << (s->round + 1 < PASSKEY_ROUNDS ? PAIRING_CONFIRM : DHKEY_CHECK);
			}
			if (++s->round < PASSKEY_ROUNDS) {
				s->have &= ~ROUND_BITS;
			} else {
				s->have |= H_STAGE1 | H_USER_OK;
				s->ask = 0;
			}
		} else {
			s->have |= H_STAGE1;
		}
		break;
	case J_S1:
		memcpy(k->stk, r->out, 16);
		s->have |= H_STK;
		break;
	case J_F4:
		memcpy(k->confirm, r->out, 16);
		s->have |= H_CONFIRM;
		break;
	case J_G2: {
		uint32_t number = bh_smp_g2_number(r->out);
		s->have |= H_NUMBER;
		if (s->method == COMPARE)
			ask(s, BH_ASK_COMPARE, number);
		else
			s->have |= H_USER_OK;
		break;
	}
	case J_F5_KEY:
		memcpy(k->f5_key, r->out, 16);
		s->have |= H_F5_T;
		break;
	case J_F5_MAC:
		memcpy(k->mackey, r->out, 16);
		s->have |= H_MACKEY;
		break;
	case J_F5_LTK:
		memcpy(k->ltk, r->out, 16);
		s->have |= H_LTK;
		break;
	case J_F6:
		memcpy(k->check, r->out, 16);
		s->have |= H_CHECK;
		break;
	case J_VERIFY_F6:
		if (BH_BOUND(BH_B_SMP_CHECK, !bh_equal_ct(r->out, k->peer_check, 16))) {
			refuse(s, BH_PAIR_FAILED, DHKEY_FAILED);
			return;
		}
		s->have |= H_VERIFIED;
		break;
	case J_LOCAL_KEY:
		memcpy(k->local_ltk, r->out, 16);
		memcpy(k->local_rand, r->out + 16, 8);
		k->local_ediv = (uint16_t)get16(r->out + 24);
		s->have |= H_LOCAL_KEY;
		break;
	case NO_JOB:
		break;
	}
	if (!r->busy) {
		bh_wipe(r->key, sizeof r->key);
		bh_wipe(r->in, sizeof r->in);
		bh_wipe(r->out, sizeof r->out);
	}
	drive(s);
}

// ---- one step of a pairing; false: nothing to do until something arrives ----
static bool need_passkey(struct bh_smp_slot *s)
{
	if (s->have & H_TK)
		return false;
	if (s->method == SHOW) {
		random_bytes(s, J_PASSKEY, BH_PASSKEY_BYTES);
		return true;
	}
	return false;
}

static bool step_legacy(struct bh_smp_slot *s)
{
	struct bh_smp_secrets *k = &s->secrets;
	if (!(s->have & H_TK))
		return need_passkey(s);
	// the initiator speaks first; the responder answers (2.3.5.5)
	if (!s->central && !(s->have & H_PEER_CONFIRM))
		return false;
	if (!(s->have & H_NONCE)) {
		random_bytes(s, J_NONCE, 16);
	} else if (!(s->have & H_CONFIRM)) {
		c1(s, J_C1, k->nonce);
	} else if (!(s->have & H_SENT_CONFIRM)) {
		s->have |= H_SENT_CONFIRM;
		s->expect |= 1u << (s->central ? PAIRING_CONFIRM : PAIRING_RANDOM);
		send_value(s, PAIRING_CONFIRM, k->confirm);
	} else if (s->central && (s->have & H_PEER_CONFIRM) && !(s->have & H_SENT_NONCE)) {
		s->have |= H_SENT_NONCE;
		s->expect |= 1u << PAIRING_RANDOM;
		send_value(s, PAIRING_RANDOM, k->nonce);
	} else if ((s->have & H_PEER_NONCE) && !(s->have & H_STK)) {
		c1(s, J_VERIFY_C1, k->peer_nonce);
	} else if (s->have & H_STK) {
		s->state = WAIT_ENC; // before the other side can ask for the key
		if (s->central)
			encrypt(s);
		else
			send_value(s, PAIRING_RANDOM, k->nonce);
		return false;
	} else {
		return false;
	}
	return true;
}

static void send_public_key(struct bh_smp_slot *s)
{
	uint8_t pdu[65] = { PUBLIC_KEY };
	flip(pdu + 1, s->pkx, 32);
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS;
	flip(pdu + 33, s->pky, 32);
	send(s, pdu, sizeof pdu);
}

// Authentication stage 1 (2.3.5.6.2, 2.3.5.6.3).
static bool step_stage1(struct bh_smp_slot *s)
{
	struct bh_smp_secrets *k = &s->secrets;
	if (s->method == TYPE || s->method == SHOW) {
		if (!(s->have & H_TK))
			return false; // asked already, or being drawn
		if (!s->central && !(s->have & H_PEER_CONFIRM))
			return false;
		if (!(s->have & H_NONCE)) {
			random_bytes(s, J_NONCE, 16);
		} else if (!(s->have & H_CONFIRM)) {
			bh_smp_f4(&s->req, s->pkx, s->peer_pkx, k->nonce, z_bit(s));
			submit(s, J_F4);
		} else if (!(s->have & H_SENT_CONFIRM)) {
			s->have |= H_SENT_CONFIRM;
			s->expect |= 1u << (s->central ? PAIRING_CONFIRM : PAIRING_RANDOM);
			send_value(s, PAIRING_CONFIRM, k->confirm);
		} else if (s->central && (s->have & H_PEER_CONFIRM) && !(s->have & H_SENT_NONCE)) {
			s->have |= H_SENT_NONCE;
			s->expect |= 1u << PAIRING_RANDOM;
			send_value(s, PAIRING_RANDOM, k->nonce);
		} else if (s->have & H_PEER_NONCE) {
			bh_smp_f4(&s->req, s->peer_pkx, s->pkx, k->peer_nonce, z_bit(s));
			submit(s, J_VERIFY_F4);
		} else {
			return false;
		}
		return true;
	}
	// Just Works and Numeric Comparison: the responder commits, the initiator shows its
	// number, then the responder does
	if (!s->central) {
		if (!(s->have & H_NONCE)) {
			random_bytes(s, J_NONCE, 16);
		} else if (!(s->have & H_CONFIRM)) {
			bh_smp_f4(&s->req, s->pkx, s->peer_pkx, k->nonce, 0);
			submit(s, J_F4);
		} else if (!(s->have & H_SENT_CONFIRM)) {
			s->have |= H_SENT_CONFIRM;
			s->expect |= 1u << PAIRING_RANDOM;
			send_value(s, PAIRING_CONFIRM, k->confirm);
		} else if (s->have & H_PEER_NONCE) {
			s->have |= H_STAGE1;
			s->expect |= 1u << DHKEY_CHECK;
			send_value(s, PAIRING_RANDOM, k->nonce);
		} else {
			return false;
		}
		return true;
	}
	if (!(s->have & H_PEER_CONFIRM))
		return false;
	if (!(s->have & H_NONCE)) {
		random_bytes(s, J_NONCE, 16);
	} else if (!(s->have & H_SENT_NONCE)) {
		s->have |= H_SENT_NONCE;
		s->expect |= 1u << PAIRING_RANDOM;
		send_value(s, PAIRING_RANDOM, k->nonce);
	} else if (s->have & H_PEER_NONCE) {
		bh_smp_f4(&s->req, s->peer_pkx, s->pkx, k->peer_nonce, 0);
		submit(s, J_VERIFY_F4);
	} else {
		return false;
	}
	return true;
}

static bool step_sc(struct bh_smp_slot *s)
{
	struct bh_smp_secrets *k = &s->secrets;
	if (!(s->have & H_TK) && s->method == SHOW)
		return need_passkey(s);
	// 2.3.5.6.1: the initiator sends its public key first
	if (!(s->have & H_PAIR_KEY)) {
		if (!s->central && !(s->have & H_PEER_KEY))
			return false;
		s->req.op = BH_C_KEYGEN;
		s->req.len = 0;
		submit(s, J_KEYGEN);
		return true;
	}
	if ((s->have & H_PEER_KEY) && !(s->have & H_DHKEY)) {
		// our own key sent back would make a DHKey anyone who sent it can see through
		if (BH_BOUND(BH_B_SMP_REFLECT, !memcmp(s->pkx, s->peer_pkx, 32))) {
			refuse(s, BH_PAIR_FAILED, DHKEY_FAILED);
			return false;
		}
		s->req.op = BH_C_DH;
		s->req.len = 0;
		memcpy(s->req.in, s->peer_pkx, 32);
		memcpy(s->req.in + 32, s->peer_pky, 32);
		submit(s, J_DH);
		return true;
	}
	// the responder's goes once the other's has proven to be a point of the curve
	if (!(s->have & H_KEY_SENT)) {
		if (!s->central && !(s->have & H_DHKEY))
			return false;
		s->have |= H_KEY_SENT;
		s->expect |= s->central ? 1u << PUBLIC_KEY :
			     s->method == TYPE || s->method == SHOW ? 1u << PAIRING_CONFIRM : 0;
		send_public_key(s);
		return true;
	}
	if (!(s->have & H_DHKEY))
		return false;
	if (!(s->have & H_STAGE1))
		return step_stage1(s);
	if (!(s->have & H_USER_OK)) {
		if (s->have & H_NUMBER)
			return false; // the person has the number
		bh_smp_g2(&s->req, s->central ? s->pkx : s->peer_pkx, s->central ? s->peer_pkx : s->pkx,
			  s->central ? k->nonce : k->peer_nonce, s->central ? k->peer_nonce : k->nonce);
		submit(s, J_G2);
		return true;
	}
	// Authentication stage 2 (2.3.5.6.5)
	const uint8_t *na = s->central ? k->nonce : k->peer_nonce, *nb = s->central ? k->peer_nonce : k->nonce;
	uint8_t a[7], b[7], iocap[3];
	addresses(s, a, b);
	if (!(s->have & H_F5_T)) {
		bh_smp_f5_key(&s->req, k->dhkey);
		submit(s, J_F5_KEY);
	} else if (!(s->have & H_MACKEY)) {
		bh_smp_f5(&s->req, k->f5_key, 0, na, nb, a, b);
		submit(s, J_F5_MAC);
	} else if (!(s->have & H_LTK)) {
		bh_smp_f5(&s->req, k->f5_key, 1, na, nb, a, b);
		submit(s, J_F5_LTK);
	} else if (!s->central && !(s->have & H_VERIFIED)) { // Ea first
		if (!(s->have & H_PEER_CHECK))
			return false;
		bh_smp_iocap(iocap, s->preq);
		bh_smp_f6(&s->req, k->mackey, na, nb, k->tk, iocap, a, b);
		submit(s, J_VERIFY_F6);
	} else if (!(s->have & H_CHECK)) {
		// Ea = f6(MacKey, Na, Nb, rb, IOcapA, A, B), Eb = f6(MacKey, Nb, Na, ra, IOcapB, B, A)
		bh_smp_iocap(iocap, s->central ? s->preq : s->pres);
		bh_smp_f6(&s->req, k->mackey, s->central ? na : nb, s->central ? nb : na, k->tk, iocap,
			  s->central ? a : b, s->central ? b : a);
		submit(s, J_F6);
	} else if (!s->central) {
		s->state = WAIT_ENC; // before the central can ask for the key
		send_value(s, DHKEY_CHECK, k->check);
		return false;
	} else if (!(s->have & H_CHECK_SENT)) {
		s->have |= H_CHECK_SENT;
		s->expect |= 1u << DHKEY_CHECK;
		send_value(s, DHKEY_CHECK, k->check);
	} else if (!(s->have & H_VERIFIED)) {
		if (!(s->have & H_PEER_CHECK))
			return false;
		bh_smp_iocap(iocap, s->pres);
		bh_smp_f6(&s->req, k->mackey, nb, na, k->tk, iocap, b, a);
		submit(s, J_VERIFY_F6);
	} else {
		s->state = WAIT_ENC;
		encrypt(s);
		return false;
	}
	return true;
}

// ---- distributing keys (2.4.3, 3.6.1) ----
static uint32_t next_key(const struct bh_smp_slot *s)
{
	if (s->keys_from_peer & ENC_KEY)
		return 1u << ENCRYPTION_INFORMATION;
	if (s->keys_from_peer & ID_KEY)
		return 1u << IDENTITY_INFORMATION;
	return 0;
}

static void send_keys(struct bh_smp_slot *s)
{
	struct bh_smp_secrets *k = &s->secrets;
	if (s->keys_from_us & ENC_KEY) {
		uint8_t pdu[17] = { ENCRYPTION_INFORMATION };
		memcpy(pdu + 1, k->local_ltk, 16);
		send(s, pdu, 17);
		pdu[0] = CENTRAL_IDENTIFICATION;
		put16(pdu + 1, k->local_ediv);
		memcpy(pdu + 3, k->local_rand, 8);
		send(s, pdu, 11);
		bh_wipe(pdu, sizeof pdu);
	}
	if (s->keys_from_us & ID_KEY) {
		// Our address does not change, so there is no IRK to give: all zeroes (3.6.4,
		// Vol 3 Part C 9.4.4.2), then the address.
		uint8_t pdu[17] = { IDENTITY_INFORMATION };
		send(s, pdu, 17);
		pdu[0] = IDENTITY_ADDRESS;
		pdu[1] = s->own_random; // 3.6.5: 0 public, 1 static random
		memcpy(pdu + 2, s->own_addr, 6);
		send(s, pdu, 8);
	}
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS;
	s->have |= H_KEYS_SENT;
}

static bool step_keys(struct bh_smp_slot *s)
{
	// the peripheral's come first (3.6.1)
	if (s->central && s->keys_from_peer)
		return false;
	if (!(s->have & H_KEYS_SENT)) {
		if ((s->keys_from_us & ENC_KEY) && !(s->have & H_LOCAL_KEY)) {
			random_bytes(s, J_LOCAL_KEY, 26); // LTK, Rand, EDIV (2.4.2.3)
			return true;
		}
		s->expect |= next_key(s);
		send_keys(s);
		return true;
	}
	if (!s->keys_from_peer)
		succeed(s);
	return false;
}

static void drive(struct bh_smp_slot *s)
{
	if (s->driving)
		return;
	s->driving = true;
	for (unsigned n = 0; n < 256 && !s->req.busy; n++) {
		bool more = false;
		if (s->state == RUN)
			more = s->sc ? step_sc(s) : step_legacy(s);
		else if (s->state == KEYS)
			more = step_keys(s);
		if (!more)
			break;
	}
	s->driving = false;
}

// ---- the feature exchange (2.3.1 to 2.3.4) ----
static uint8_t our_auth(const struct bh_smp *p, uint8_t cap)
{
	// protection against someone in the middle needs a way to get it
	return (uint8_t)(BONDING | (cap != BH_IO_NONE ? MITM : 0) | (p->offer_sc ? SECURE : 0));
}
static void our_features(struct bh_smp_slot *s, uint8_t pdu[7], uint8_t code)
{
	pdu[0] = code;
	pdu[1] = s->cap; // the values of enum bh_io_cap are those of Table 3.3
	pdu[2] = 0;      // no out-of-band data
	pdu[3] = our_auth(s->smp, s->cap);
	pdu[4] = MAX_KEY_SIZE;
	pdu[5] = ENC_KEY | ID_KEY; // never a signing key, never a classic link key
	pdu[6] = ENC_KEY | ID_KEY;
}

// Table 2.8: responder's rows, initiator's columns. J: Just Works. I, R: a passkey the
// initiator or the responder shows and the other types. B: both type. Small letters: so
// in legacy pairing, Numeric Comparison with Secure Connections ('n': Just Works).
static const char models[5][5] = {
	{ 'J', 'J', 'R', 'J', 'R' }, { 'J', 'n', 'R', 'J', 'r' }, { 'I', 'I', 'B', 'J', 'I' },
	{ 'J', 'J', 'J', 'J', 'J' }, { 'I', 'i', 'R', 'J', 'i' },
};

static enum method model(const struct bh_smp_slot *s)
{
	// 2.3.5.1: with neither side asking for protection, Just Works whatever they can do
	if (!BH_BOUND(BH_B_SMP_MITM_ASKED, (s->preq[3] | s->pres[3]) & MITM))
		return JUST_WORKS;
	char m = models[s->pres[1] % 5][s->preq[1] % 5];
	if (s->sc && (m == 'n' || m == 'r' || m == 'i'))
		return COMPARE;
	switch (m) {
	case 'I':
	case 'i':
		return s->central ? SHOW : TYPE;
	case 'R':
	case 'r':
		return s->central ? TYPE : SHOW;
	case 'B':
		return TYPE;
	}
	return JUST_WORKS;
}

// Judges the other side's request or response. False: refused.
static bool features(struct bh_smp_slot *s)
{
	struct bh_smp *p = s->smp;
	const uint8_t *peer = s->central ? s->pres : s->preq;
	// 3.5.1, 3.5.2: values with no meaning
	if (BH_BOUND(BH_B_SMP_IO_RANGE, peer[1] > BH_IO_KEYBOARD_DISPLAY) ||
	    BH_BOUND(BH_B_SMP_OOB_RANGE, peer[2] > 1) ||
	    BH_BOUND(BH_B_SMP_SIZE_RANGE, peer[4] < MIN_KEY_SIZE || peer[4] > MAX_KEY_SIZE)) {
		refuse(s, BH_PAIR_FAILED, INVALID_PARAMETERS);
		return false;
	}
	if (BH_BOUND(BH_B_SMP_KEY_SIZE, peer[4] < MAX_KEY_SIZE)) { // 2.3.4: 16 bytes or nothing
		refuse(s, BH_PAIR_WEAK, KEY_SIZE);
		return false;
	}
	// 3.6.1: the responder may not add to what the initiator offered
	if (s->central && BH_BOUND(BH_B_SMP_DIST, (s->pres[5] & ~s->preq[5] & KEY_BITS) ||
							   (s->pres[6] & ~s->preq[6] & KEY_BITS))) {
		refuse(s, BH_PAIR_FAILED, INVALID_PARAMETERS);
		return false;
	}
	s->sc = s->preq[3] & s->pres[3] & SECURE;
	s->bonding = (peer[3] & 3) == BONDING;
	if (!s->sc && BH_BOUND(BH_B_SMP_LEGACY, !p->allow_legacy)) {
		refuse(s, BH_PAIR_WEAK, AUTHENTICATION_REQUIREMENTS);
		return false;
	}
	s->method = (uint8_t)model(s);
	if (weaker(bond_of(p, s->peer_addr, s->peer_random), s->sc, s->method != JUST_WORKS)) {
		refuse(s, BH_PAIR_WEAK, AUTHENTICATION_REQUIREMENTS);
		return false;
	}
	return true;
}

// Both PDUs are there and acceptable: begin.
static void begin(struct bh_smp_slot *s)
{
	uint16_t serial = s->serial;
	uint8_t mask = s->sc ? ID_KEY : ENC_KEY | ID_KEY; // 3.6.1: no LTK is sent with SC
	s->keys_from_peer = (uint8_t)((s->central ? s->pres[6] : s->pres[5]) & mask);
	s->keys_from_us = (uint8_t)((s->central ? s->pres[5] : s->pres[6]) & mask);
	s->state = RUN;
	s->round = 0;
	if (s->method == JUST_WORKS || s->method == COMPARE)
		s->have |= H_TK; // zero
	if (!s->central)
		s->expect |= 1u << (s->sc ? PUBLIC_KEY : PAIRING_CONFIRM);
	s->driving = true; // the person may answer at once
	if (s->method == TYPE)
		ask(s, BH_ASK_TYPE_PASSKEY, 0);
	s->driving = false;
	if (s->serial == serial)
		drive(s);
}

static void respond(struct bh_smp_slot *s)
{
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS;
	send(s, s->pres, 7);
	begin(s);
}

// A Pairing Request.
static void pairing_request(struct bh_smp_slot *s, const uint8_t *pdu)
{
	struct bh_smp *p = s->smp;
	const struct bh_link *l = link_of(s);
	if (BH_BOUND(BH_B_SMP_REQ_ROLE, s->central)) { // 2.3: the central initiates
		send_code(s, PAIRING_FAILED, COMMAND_NOT_SUPPORTED);
		return;
	}
	bool asked = s->state == SR_SENT, solicited = asked && s->asked_by_us;
	if (!l)
		return;
	if (BH_BOUND(BH_B_SMP_PAIRABLE, !solicited && !p->pairable)) {
		send_code(s, PAIRING_FAILED, NOT_SUPPORTED);
		if (asked) { // we asked for the stored key and were offered a new one
			end(s, IDLE);
			tell(s, BH_PAIR_NO_KEY_THERE, NULL);
		}
		return;
	}
	if (!asked && waiting(p, l->addr, l->random)) {
		send_code(s, PAIRING_FAILED, REPEATED_ATTEMPTS);
		return;
	}
	if (s->req.busy || BH_BOUND(BH_B_SMP_NO_ADDRESS_THERE, no_address(s))) {
		send_code(s, PAIRING_FAILED, UNSPECIFIED);
		if (asked) {
			end(s, IDLE);
			tell(s, BH_PAIR_FAILED, NULL);
		}
		return;
	}
	end(s, ASK_ALLOW);
	s->owes_done = true;
	s->asked_by_us = solicited;
	if (!solicited)
		s->cap = p->pairable_cap;
	s->deadline = p->now + BH_SMP_TIMEOUT_NS;
	memcpy(s->preq, pdu, 7);
	our_features(s, s->pres, PAIRING_RESPONSE);
	s->pres[5] &= s->preq[5];
	s->pres[6] &= s->preq[6];
	if (!features(s))
		return;
	// nothing else shows a person who is there: they let the other device in, each time
	if (s->method == JUST_WORKS && !BH_BOUND(BH_B_SMP_ALLOW_ASKED, solicited)) {
		ask(s, BH_ASK_ALLOW, 0);
		return;
	}
	respond(s);
}

static void pairing_response(struct bh_smp_slot *s, const uint8_t *pdu)
{
	memcpy(s->pres, pdu, 7);
	if (!features(s))
		return;
	begin(s);
}

// 2.4.6, as central.
static void security_request(struct bh_smp_slot *s)
{
	struct bh_smp *p = s->smp;
	const struct bh_link *l = link_of(s);
	// ignored while a pairing or an encryption is under way
	if (!l || BH_BOUND(BH_B_SMP_SR_BUSY, s->state != IDLE) || BH_BOUND(BH_B_SMP_SR_ENCRYPTED, l->encrypted))
		return;
	if (key_for_central(bond_of(p, l->addr, l->random))) {
		end(s, ENC_BOND);
		s->owes_done = false;
		s->asked_by_us = false;
		s->deadline = p->now + BH_SMP_TIMEOUT_NS;
		encrypt(s);
	} else if (!BH_BOUND(BH_B_SMP_SR_PAIRABLE, p->pairable)) {
		// nothing starts by itself; with pairing off it cannot be started at all
		send_code(s, PAIRING_FAILED, NOT_SUPPORTED);
	}
}

static enum bh_pair_result result_of(uint8_t reason)
{
	switch (reason) {
	case KEY_SIZE:
		return BH_PAIR_WEAK;
	case CONFIRM_FAILED:
	case DHKEY_FAILED:
	case INVALID_PARAMETERS:
		return BH_PAIR_FAILED;
	}
	return BH_PAIR_REFUSED_THERE;
}

static void pairing_failed(struct bh_smp_slot *s, uint8_t reason)
{
	if (s->state == SR_SENT) { // it will not: the link is as it was
		end(s, IDLE);
		tell(s, result_of(reason), NULL);
	} else if (BH_BOUND(BH_B_SMP_FAILED_IDLE, pairing_in(s->state))) {
		count(s);
		drop(s, result_of(reason));
	}
}

// A PDU that was expected and has the right length.
static void value_received(struct bh_smp_slot *s, const uint8_t *d)
{
	struct bh_smp_secrets *k = &s->secrets;
	// Vol 3 Part H 2.3.5.6.1: the key pair of the specification's debug mode, its X
	static const uint8_t debug_x[32] = {
		0x20, 0xB0, 0x03, 0xD2, 0xF2, 0x97, 0xBE, 0x2C, 0x5E, 0x2C, 0x83, 0xA7, 0xE9, 0xF9, 0xA5, 0xB9,
		0xEF, 0xF4, 0x91, 0x11, 0xAC, 0xF4, 0xFD, 0xDB, 0xCC, 0x03, 0x01, 0x48, 0x0E, 0x35, 0x9D, 0xE6,
	};
	switch (d[0]) {
	case PAIRING_CONFIRM:
		flip(k->peer_confirm, d + 1, 16);
		// Ours sent back. In legacy pairing our random number would then check out too,
		// c1 being the same for both sides, and with that number the passkey can be
		// found by trying them all before the link is encrypted.
		if (BH_BOUND(BH_B_SMP_CONFIRM_OURS,
			     (s->have & H_SENT_CONFIRM) && bh_equal_ct(k->peer_confirm, k->confirm, 16))) {
			refuse(s, BH_PAIR_FAILED, CONFIRM_FAILED);
			return;
		}
		s->have |= H_PEER_CONFIRM;
		break;
	case PAIRING_RANDOM:
		flip(k->peer_nonce, d + 1, 16);
		s->have |= H_PEER_NONCE;
		break;
	case PUBLIC_KEY:
		flip(s->peer_pkx, d + 1, 32);
		flip(s->peer_pky, d + 33, 32);
		if (BH_BOUND(BH_B_SMP_DEBUG_KEY, !memcmp(s->peer_pkx, debug_x, 32))) {
			refuse(s, BH_PAIR_WEAK, DHKEY_FAILED);
			return;
		}
		s->have |= H_PEER_KEY;
		if (s->central && (s->method == JUST_WORKS || s->method == COMPARE))
			s->expect |= 1u << PAIRING_CONFIRM; // Cb follows at once
		break;
	case DHKEY_CHECK:
		flip(k->peer_check, d + 1, 16);
		s->have |= H_PEER_CHECK;
		break;
	case ENCRYPTION_INFORMATION:
		memcpy(k->peer_ltk, d + 1, 16);
		s->expect |= 1u << CENTRAL_IDENTIFICATION;
		break;
	case CENTRAL_IDENTIFICATION:
		k->peer_ediv = (uint16_t)get16(d + 1);
		memcpy(k->peer_rand, d + 3, 8);
		s->have |= H_LTK;
		s->keys_from_peer &= (uint8_t)~ENC_KEY;
		s->expect |= next_key(s);
		break;
	case IDENTITY_INFORMATION:
		memcpy(k->peer_irk, d + 1, 16);
		s->expect |= 1u << IDENTITY_ADDRESS;
		break;
	case IDENTITY_ADDRESS: {
		uint8_t any = 0;
		for (unsigned i = 2; i < 8; i++)
			any |= d[i];
		// 3.6.5: a public address or a static random one; all zeroes: none
		if (BH_BOUND(BH_B_SMP_ID_TYPE, d[1] > 1) ||
		    BH_BOUND(BH_B_SMP_ID_STATIC, d[1] == 1 && d[7] >> 6 != 3)) {
			refuse(s, BH_PAIR_FAILED, INVALID_PARAMETERS);
			return;
		}
		if (BH_BOUND(BH_B_SMP_ID_ZERO, any != 0)) {
			memcpy(s->identity, d + 2, 6);
			s->identity_random = d[1];
			s->have |= H_ID_ADDRESS;
			// the name it gives must not be a way past what is kept under it
			if (BH_BOUND(BH_B_SMP_ID_DOWN,
				     weaker(bond_of(s->smp, s->identity, s->identity_random), s->sc,
					    s->method != JUST_WORKS))) {
				refuse(s, BH_PAIR_WEAK, AUTHENTICATION_REQUIREMENTS);
				return;
			}
		}
		s->keys_from_peer &= (uint8_t)~ID_KEY;
		break;
	}
	}
	drive(s);
}

// ---- keys that overtake the news of the encryption ----
// Over USB events and data come by different ways, so the other side's first keys can be
// here before Encryption Change is. They are kept until it comes: only once the
// controller has the key, only from the side whose turn it is, only those due and in
// their order (3.6.1). What was sent in the clear just before the encryption began cannot
// be told from them.
static bool keep_early(struct bh_smp_slot *s, const uint8_t *d, size_t len)
{
	if (s->state != WAIT_ENC || BH_BOUND(BH_B_SMP_EARLY_KEYED, !s->keyed) ||
	    BH_BOUND(BH_B_SMP_EARLY_TURN, !s->central && s->keys_from_us))
		return false;
	// Encryption Information, Central Identification; Identity Information and Address
	unsigned n = s->early_n + (s->keys_from_peer & ENC_KEY ? 0u : 2u);
	if (n >= (s->keys_from_peer & ID_KEY ? 4u : 2u) ||
	    BH_BOUND(BH_B_SMP_EARLY_DUE, d[0] != ENCRYPTION_INFORMATION + n))
		return false;
	memcpy(s->secrets.early[s->early_n++], d, len);
	return true;
}
static void receive(struct bh_smp_slot *s, const uint8_t *d, size_t len);
static void replay_early(struct bh_smp_slot *s)
{
	uint8_t early[4][17];
	unsigned n = s->early_n;
	memcpy(early, s->secrets.early, sizeof early);
	s->early_n = 0;
	for (unsigned i = 0; i < n && s->state == KEYS; i++)
		receive(s, early[i], lengths[early[i][0]]);
	bh_wipe(early, sizeof early);
}

// ---- the channel ----
static void rx(void *arg, int ch, const uint8_t *d, size_t len)
{
	struct bh_smp *p = arg;
	struct bh_smp_slot *s = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (p->slot[i].ch == ch)
			s = &p->slot[i];
	p->now = p->l2cap->now;
	// after a failure, and after the 30 s of 3.4, nothing more on this link
	if (!s || BH_BOUND(BH_B_SMP_RX_DEAD, s->state >= SPENT))
		return;
	if (len)
		receive(s, d, len);
}
static void receive(struct bh_smp_slot *s, const uint8_t *d, size_t len)
{
	uint8_t code = d[0];
	// 3.3: reserved codes are ignored
	if (BH_BOUND(BH_B_SMP_RX_CODE, !code || code > KEYPRESS) || code >= sizeof lengths)
		return;
	bool pairing = pairing_in(s->state), fits = !BH_BOUND(BH_B_SMP_RX_LEN, len != lengths[code]);
	if (code == PAIRING_FAILED) {
		if (fits)
			pairing_failed(s, d[1]);
		else if (pairing)
			refuse(s, BH_PAIR_FAILED, INVALID_PARAMETERS);
		return;
	}
	if (code == SECURITY_REQUEST && s->central) {
		if (fits)
			security_request(s);
		return;
	}
	if (code == PAIRING_REQUEST && !pairing) {
		if (!fits)
			send_code(s, PAIRING_FAILED, INVALID_PARAMETERS);
		else if (s->state == IDLE || s->state == SR_SENT)
			pairing_request(s, d);
		else
			send_code(s, PAIRING_FAILED, COMMAND_NOT_SUPPORTED);
		return;
	}
	if (BH_BOUND(BH_B_SMP_RX_IDLE, !pairing))
		return;
	// we never asked for keypresses (3.5.1); a few devices send them anyway
	if (code == KEYPRESS && s->state == RUN && (s->method == TYPE || s->method == SHOW) && !(s->have & H_STAGE1))
		return;
	if (fits && keep_early(s, d, len))
		return;
	uint32_t want = s->state == REQ_SENT ? 1u << PAIRING_RESPONSE : s->expect;
	if (BH_BOUND(BH_B_SMP_RX_ORDER, !(want & 1u << code))) {
		refuse(s, BH_PAIR_FAILED, UNSPECIFIED);
		return;
	}
	if (!fits) {
		refuse(s, BH_PAIR_FAILED, INVALID_PARAMETERS);
		return;
	}
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS;
	s->expect &= ~(1u << code);
	if (code == PAIRING_RESPONSE)
		pairing_response(s, d);
	else
		value_received(s, d);
}

static void opened(void *arg, int ch, uint16_t mtu)
{
	struct bh_smp *p = arg;
	(void)mtu;
	uint16_t handle = (uint16_t)bh_l2cap_handle(p->l2cap, ch);
	const struct bh_link *l = bh_link_find(p->links, handle);
	if (!l)
		return;
	struct bh_smp_slot *s = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (!p->slot[i].ch && (!s || s->req.busy))
			s = &p->slot[i];
	if (!s)
		return;
	end(s, IDLE);
	wipe_queue(s);
	s->ch = ch;
	s->handle = handle;
	s->central = l->outgoing;
	s->owes_done = s->driving = s->asked_by_us = false;
	memcpy(s->peer_addr, l->addr, 6);
	s->peer_random = l->random;
	memcpy(s->own_addr, l->own_addr, 6);
	s->own_random = l->own_random;
}

static void closed(void *arg, int ch, int reason)
{
	struct bh_smp *p = arg;
	(void)reason;
	p->now = p->l2cap->now;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_smp_slot *s = &p->slot[i];
		if (s->ch != ch)
			continue;
		count(s);
		end(s, FREE);
		wipe_queue(s);
		s->ch = 0;
		tell(s, BH_PAIR_LOST, NULL);
	}
}

static void writable(void *arg, int ch)
{
	struct bh_smp *p = arg;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (p->slot[i].ch == ch)
			flush(&p->slot[i]);
}

static const struct bh_chan_ops ops = { .open = opened, .rx = rx, .closed = closed, .writable = writable };

// ---- the owner's side ----
void bh_smp_init(struct bh_smp *p, struct bh_l2cap *l2cap, struct bh_links *links, const struct bh_crypto *crypto,
		 const struct bh_pair_io *io)
{
	memset(p, 0, sizeof *p);
	p->l2cap = l2cap;
	p->links = links;
	p->hci = links->hci;
	p->crypto = crypto;
	p->io = *io;
	p->allow_legacy = p->offer_sc = true;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		p->slot[i].smp = p;
	bh_l2cap_fixed(l2cap, BH_CID_SMP, &ops, p);
}

void bh_smp_pairable(struct bh_smp *p, bool on, enum bh_io_cap cap)
{
	p->pairable = on && (unsigned)cap <= BH_IO_KEYBOARD_DISPLAY;
	p->pairable_cap = (uint8_t)cap;
}
void bh_smp_policy(struct bh_smp *p, bool allow_legacy) { p->allow_legacy = allow_legacy; }
void bh_smp_secure_connections(struct bh_smp *p, bool offer) { p->offer_sc = offer; }

// What pair() and secure() have in common. 0 and the slot, or why not.
static int startable(struct bh_smp *p, uint16_t handle, struct bh_smp_slot **out, const struct bh_link **link)
{
	struct bh_smp_slot *s = by_handle(p, handle);
	const struct bh_link *l = s ? bh_link_find(p->links, handle) : NULL;
	if (!l)
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_SMP_START_BUSY, s->state != IDLE || s->req.busy))
		return -BH_E_AGAIN;
	if (BH_BOUND(BH_B_SMP_START_ENCRYPTED, l->encrypted))
		return -BH_E_EXIST;
	*out = s;
	*link = l;
	return 0;
}

static void security_request_send(struct bh_smp_slot *s, uint8_t cap)
{
	end(s, SR_SENT);
	s->owes_done = true;
	s->deadline = s->smp->now + BH_SMP_TIMEOUT_NS; // 3.4
	send_code(s, SECURITY_REQUEST, (uint8_t)(our_auth(s->smp, cap)));
}

int bh_smp_pair(struct bh_smp *p, uint16_t handle, enum bh_io_cap cap, uint64_t now)
{
	struct bh_smp_slot *s = NULL;
	const struct bh_link *l = NULL;
	p->now = now;
	if (!by_handle(p, handle))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_SMP_CAP, (unsigned)cap > BH_IO_KEYBOARD_DISPLAY))
		return -BH_E_INVAL;
	int rc = startable(p, handle, &s, &l);
	if (rc)
		return rc;
	if (waiting(p, l->addr, l->random))
		return -BH_E_AGAIN;
	if (BH_BOUND(BH_B_SMP_NO_ADDRESS, no_address(s)))
		return -BH_E_NODEV;
	s->cap = (uint8_t)cap;
	s->asked_by_us = true;
	if (!s->central) {
		security_request_send(s, s->cap);
		return 0;
	}
	end(s, REQ_SENT);
	s->owes_done = true;
	s->deadline = now + BH_SMP_TIMEOUT_NS;
	our_features(s, s->preq, PAIRING_REQUEST);
	send(s, s->preq, 7);
	return 0;
}

int bh_smp_secure(struct bh_smp *p, uint16_t handle, uint64_t now)
{
	struct bh_smp_slot *s = NULL;
	const struct bh_link *l = NULL;
	p->now = now;
	int rc = startable(p, handle, &s, &l);
	if (rc)
		return rc;
	const struct bh_bond *b = bond_of(p, l->addr, l->random);
	if (!(s->central ? key_for_central(b) : key_for_peripheral(b)))
		return -BH_E_NOENT;
	s->asked_by_us = false;
	if (!s->central) {
		s->cap = b->authenticated ? BH_IO_KEYBOARD_DISPLAY : BH_IO_NONE; // what to ask for (2.4.6)
		security_request_send(s, s->cap);
		return 0;
	}
	end(s, ENC_BOND);
	s->owes_done = true;
	s->deadline = now + BH_SMP_TIMEOUT_NS;
	encrypt(s);
	return 0;
}

int bh_smp_answer(struct bh_smp *p, uint16_t handle, bool yes, uint32_t passkey, uint64_t now)
{
	struct bh_smp_slot *s = by_handle(p, handle);
	p->now = now;
	if (!s || !s->ask)
		return -BH_E_NOENT;
	enum bh_ask what = (enum bh_ask)(s->ask - 1);
	if (!yes) {
		refuse(s, BH_PAIR_REFUSED_HERE,
		       what == BH_ASK_COMPARE		   ? COMPARISON_FAILED :
		       s->method == TYPE || s->method == SHOW ? PASSKEY_FAILED :
								UNSPECIFIED);
		return 0;
	}
	if (BH_BOUND(BH_B_SMP_ANSWER_SHOWN, what == BH_SHOW_PASSKEY))
		return -BH_E_INVAL;
	if (what == BH_ASK_TYPE_PASSKEY && BH_BOUND(BH_B_SMP_PASSKEY_RANGE, passkey > 999999))
		return -BH_E_INVAL;
	s->ask = 0;
	s->ask_deadline = 0;
	if (what == BH_ASK_ALLOW) {
		respond(s);
		return 0;
	}
	if (what == BH_ASK_TYPE_PASSKEY)
		set_passkey(s, passkey);
	else
		s->have |= H_USER_OK;
	drive(s);
	return 0;
}

int bh_smp_cancel(struct bh_smp *p, uint16_t handle, uint64_t now)
{
	struct bh_smp_slot *s = by_handle(p, handle);
	p->now = now;
	if (!s || !(pairing_in(s->state) || s->state == SR_SENT || s->state == ENC_BOND))
		return -BH_E_NOENT;
	if (s->state == SR_SENT) {
		end(s, IDLE);
		tell(s, BH_PAIR_REFUSED_HERE, NULL);
	} else if (s->state == ENC_BOND) {
		drop(s, BH_PAIR_REFUSED_HERE);
	} else {
		fail(s, BH_PAIR_REFUSED_HERE, UNSPECIFIED); // our own doing: no waiting after it
	}
	return 0;
}

void bh_smp_encrypted(struct bh_smp *p, const struct bh_link *l, int status, uint64_t now)
{
	struct bh_smp_slot *s = l->kind == BH_LE ? by_handle(p, l->handle) : NULL;
	p->now = now;
	if (!s)
		return;
	if (!status) // every key we hand over is of 16 bytes (2.3.4)
		bh_link_le_key_size(p->links, l->handle, MAX_KEY_SIZE);
	switch (s->state) {
	case ENC_BOND:
	case SR_SENT:
		if (!status) {
			secured(s);
		} else if (s->state == ENC_BOND) {
			// the other side has lost the key: said, and no pairing starts by itself
			s->owes_done = true;
			drop(s, status == HCI_PIN_OR_KEY_MISSING ? BH_PAIR_NO_KEY_THERE : BH_PAIR_FAILED);
		}
		break;
	case WAIT_ENC:
		if (BH_BOUND(BH_B_SMP_ENC_STATUS, status != 0)) {
			refuse(s, BH_PAIR_FAILED, UNSPECIFIED);
			break;
		}
		s->state = KEYS;
		s->expect = s->central || (s->have & H_KEYS_SENT) ? next_key(s) : 0;
		s->deadline = now + BH_SMP_TIMEOUT_NS;
		drive(s);
		replay_early(s);
		break;
	case KEYS:
		if (status)
			drop(s, BH_PAIR_FAILED);
		break;
	case SPENT:
		if (BH_BOUND(BH_B_SMP_SPENT_ENC, !status))
			drop(s, BH_PAIR_FAILED);
		break;
	default:
		break;
	}
}

void bh_smp_ltk_wanted(struct bh_smp *p, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv, uint64_t now)
{
	p->now = now;
	struct bh_smp_slot *s = by_handle(p, l->handle);
	answer_ltk(p, l, s, rand, ediv);
}

void bh_smp_tick(struct bh_smp *p, uint64_t now)
{
	p->now = now;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_smp_slot *s = &p->slot[i];
		if (!s->ch)
			continue;
		if (s->deadline && BH_BOUND(BH_B_SMP_TIMEOUT, now >= s->deadline)) {
			// 3.4: nothing more is sent, and the link goes
			count(s);
			drop(s, BH_PAIR_TIMEOUT);
			continue;
		}
		if (s->ask_deadline && BH_BOUND(BH_B_SMP_ASK_TIMEOUT, now >= s->ask_deadline)) {
			refuse(s, BH_PAIR_TIMEOUT, UNSPECIFIED);
			continue;
		}
		if (s->encrypt_at && now >= s->encrypt_at) {
			s->encrypt_at = 0;
			const struct bh_link *l = link_of(s);
			if (s->ltk_pending && l) {
				s->ltk_pending = false;
				answer_ltk(p, l, s, s->ltk_rand, s->ltk_ediv);
			} else if (s->central && (s->state == ENC_BOND || s->state == WAIT_ENC)) {
				encrypt(s);
			}
		}
	}
}

uint64_t bh_smp_next(const struct bh_smp *p)
{
	uint64_t next = NEVER;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_smp_slot *s = &p->slot[i];
		if (!s->ch)
			continue;
		if (s->deadline && s->deadline < next)
			next = s->deadline;
		if (s->ask_deadline && s->ask_deadline < next)
			next = s->ask_deadline;
		if (s->encrypt_at && s->encrypt_at < next)
			next = s->encrypt_at;
	}
	return next;
}
