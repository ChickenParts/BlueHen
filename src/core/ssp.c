// Classic pairing: see ssp.h. A link has a slot while something is going on: SECURING
// (authenticating with the stored key), PAIRING, SPENT (we refused, and the controller has
// yet to finish) or DEAD (the link is being ended). Link encryption belongs to link.c,
// keys and authentication to this file. Everything from the controller and the other side
// is hostile input. Section numbers are Core 6.0 Vol 4 Part E unless stated.
#include "core/ssp.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include <string.h>

enum { IDLE, SECURING, PAIRING, SPENT, DEAD };

// cookie: a tag, what the command was, and the slot's serial number
#define TAG 0xC2000000u
enum { K_NOBODY = 1, K_AUTHENTICATE, K_FEATURES, K_REPLY };

// IO capabilities and authentication requirements, 7.1.29
#define IO_DISPLAY_YESNO 1
#define IO_KEYBOARD 2
#define IO_NONE 3
#define AUTH_MITM 1u
#define AUTH_BONDING 0x04u // general bonding; below 2 the other side keeps nothing

// how far a PIN request has come
enum { PIN_NONE, PIN_FEATURES, PIN_GOING };

// link key types, 7.7.24
#define KEY_COMBINATION 0x00 // from a PIN
#define KEY_DEBUG 0x03
#define KEY_P192 0x04
#define KEY_P192_MITM 0x05
#define KEY_P256 0x07
#define KEY_P256_MITM 0x08

#define PASSKEY_MAX 999999u
#define PASSKEYS 1000000u
// Random numbers from here up would favor the small passkeys: 2^32 holds 4294 millions.
#define RANDOM_LIMIT 4294000000u
#define RANDOM_BYTES 16 // four tries at once
#define RANDOM_TRIES 3

// Class of Device: major class peripheral, and the keyboard bit of its minor class
// (Assigned Numbers 2.8).
#define COD_MAJOR_MASK 0x1F00u
#define COD_PERIPHERAL 0x0500u
#define COD_KEYBOARD 0x0040u

#define HOST_SSP 0x01 // page 1 of the LMP features, Vol 2 Part C 3.3

static void put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t get32(const uint8_t *p) { return get16(p) | (uint32_t)get16(p + 2) << 16; }

static bool ready(const struct bh_ssp *p) { return p->links->hci->state == BH_HCI_READY; }

// ---- commands ----
// Answers the controller where nothing is kept about it; if there is no room, its own
// timer refuses.
static void send_and_forget(struct bh_ssp *p, uint16_t op, const void *params, size_t n)
{
	bh_hci_cmd(p->links->hci, op, params, n, TAG | (uint32_t)K_NOBODY << 16);
}

static void send_negative(struct bh_ssp *p, uint16_t op, const uint8_t addr[6])
{
	uint8_t q[7];
	memcpy(q, addr, 6);
	q[6] = BH_ST_PAIRING_NOT_ALLOWED; // the reason, 7.1.36; the others take no more
	send_and_forget(p, op, q, op == BH_OP_IO_CAPABILITY_NEGATIVE_REPLY ? 7 : 6);
}

// Sends what the slots owe. A callback can arrive from under the transport, so a slot may
// be a new one afterwards.
static void pump(struct bh_ssp *p)
{
	if (p->pumping)
		return;
	p->pumping = true;
	p->retry_at = 0;
	for (unsigned i = 0; i < BH_CONN_MAX && ready(p); i++) {
		struct bh_ssp_slot *s = &p->slot[i];
		if (!s->owe_op)
			continue;
		uint16_t op = s->owe_op, serial = s->serial;
		uint8_t q[sizeof s->owe], n = s->owe_len, kind = s->owe_kind;
		memcpy(q, s->owe, sizeof q);
		s->owe_op = 0;
		bh_wipe(s->owe, sizeof s->owe);
		int rc = bh_hci_cmd(p->links->hci, op, q, n, TAG | (uint32_t)kind << 16 | serial);
		if (rc == -BH_E_AGAIN && s->serial == serial && !s->owe_op) { // try again later
			s->owe_op = op;
			s->owe_len = n;
			s->owe_kind = kind;
			memcpy(s->owe, q, sizeof q);
			p->retry_at = p->now + BH_RETRY_NS;
		}
		bh_wipe(q, sizeof q);
	}
	p->pumping = false;
}

static void command(struct bh_ssp_slot *s, int kind, uint16_t op, const void *params, size_t n)
{
	s->owe_op = op;
	s->owe_kind = (uint8_t)kind;
	s->owe_len = (uint8_t)n;
	memcpy(s->owe, params, n);
	pump(s->ssp);
}

static void reply_address(struct bh_ssp_slot *s, uint16_t op) { command(s, K_REPLY, op, s->addr, 6); }

static void authenticate(struct bh_ssp_slot *s)
{
	uint8_t q[2]; // 7.1.15: handle
	put16(q, s->handle);
	s->auth_sent = true;
	command(s, K_AUTHENTICATE, BH_OP_AUTHENTICATION_REQUESTED, q, sizeof q);
}

// ---- slots ----
static struct bh_ssp_slot *slot_find(struct bh_ssp *p, uint16_t handle)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (p->slot[i].state != IDLE && p->slot[i].handle == handle)
			return &p->slot[i];
	return NULL;
}

static void slot_clear(struct bh_ssp_slot *s)
{
	s->state = IDLE;
	s->ask = 0;
	s->owe_op = 0;
	s->deadline = s->encrypt_at = 0;
	s->auth_sent = s->random_wanted = s->have_key = false;
	bh_wipe(s->key, sizeof s->key);
	bh_wipe(s->owe, sizeof s->owe);
}

// A slot for a procedure that begins now on this link. NULL: none is free, which takes
// more dead links than there are links.
static struct bh_ssp_slot *slot_start(struct bh_ssp *p, const struct bh_link *l, uint8_t state)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_ssp_slot *s = &p->slot[i];
		// not one whose random numbers are still on their way
		if (s->state != IDLE || BH_BOUND(BH_B_SSP_SLOT_BUSY, s->random.busy))
			continue;
		slot_clear(s);
		s->state = state;
		s->ssp = p;
		s->handle = l->handle;
		memcpy(s->addr, l->addr, 6);
		s->serial = ++p->serial;
		s->mine = s->approved = s->numbered = false;
		s->owes_done = true;
		s->peer_known = s->ssp_seen = s->model_passkey = s->model_compare = false;
		s->io = s->peer_io = IO_NONE;
		s->authreq = s->peer_authreq = 0;
		s->features_asked = PIN_NONE;
		s->random_tries = 0;
		s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
		return s;
	}
	return NULL;
}

// ---- the stored bond ----
static const struct bh_bond *bond_of(struct bh_ssp *p, const uint8_t addr[6])
{
	return p->io.bond ? p->io.bond(p->io.ctx, addr, false) : NULL;
}

// A stored key that can authenticate. A debug key protects nothing (Vol 2 Part H 7.6.4).
static bool usable(const struct bh_bond *b)
{
	return b && !BH_BOUND(BH_B_SSP_KEY_NONE, !b->has_link_key) &&
	       !BH_BOUND(BH_B_SSP_KEY_DEBUG, b->link_key_type == KEY_DEBUG);
}

static bool p256(uint8_t type) { return type == KEY_P256 || type == KEY_P256_MITM; }

static bool bond_sc(const struct bh_bond *b) { return b->sc || (b->has_link_key && p256(b->link_key_type)); }

// Bonded with something a PIN must not replace.
static bool better_than_pin(const struct bh_bond *b)
{
	return BH_BOUND(BH_B_SSP_BETTER_LE, b->has_ltk) ||
	       BH_BOUND(BH_B_SSP_BETTER_SSP, b->has_link_key && b->link_key_type != KEY_COMBINATION);
}

// ---- how it ends ----
// Tells the owner; the slot is in its next state already, and is not touched after.
static void report(struct bh_ssp_slot *s, enum bh_pair_result result)
{
	struct bh_ssp *p = s->ssp;
	struct bh_bond b = { 0 };
	const struct bh_bond *give = NULL;
	uint16_t handle = s->handle;
	s->owes_done = false;
	s->ask = 0;
	s->random_wanted = false;
	s->encrypt_at = 0;
	if (result == BH_PAIR_OK) {
		if (s->have_key) {
			memcpy(b.addr, s->addr, 6);
			b.has_link_key = true;
			memcpy(b.link_key, s->key, 16);
			b.link_key_type = s->key_type;
			b.sc = p256(s->key_type);
			b.authenticated = (s->key_type == KEY_P192_MITM || s->key_type == KEY_P256_MITM) &&
					  !BH_BOUND(BH_B_SSP_UNSEEN_MITM, !s->model_passkey && !s->model_compare);
			// the other side keeps nothing, so neither do we
			if (!BH_BOUND(BH_B_SSP_NOBOND, !s->mine && s->peer_known && s->peer_authreq < 2))
				give = &b;
		} else {
			const struct bh_bond *old = bond_of(p, s->addr);
			if (old) {
				b = *old;
				give = &b;
			}
		}
	}
	s->have_key = false;
	bh_wipe(s->key, sizeof s->key);
	if (p->io.done)
		p->io.done(p->io.ctx, handle, result, give);
	bh_wipe(&b, sizeof b);
}

static void succeed(struct bh_ssp_slot *s)
{
	s->state = IDLE;
	s->deadline = 0;
	report(s, BH_PAIR_OK);
}

// The negative reply a question still waiting is answered with, 0 if it takes none.
static uint16_t negative_of(uint8_t ask)
{
	switch (ask - 1) {
	case BH_ASK_COMPARE:
	case BH_ASK_ALLOW:
		return BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY;
	case BH_ASK_TYPE_PASSKEY:
		return BH_OP_USER_PASSKEY_NEGATIVE_REPLY;
	case BH_ASK_TYPE_PIN:
		return BH_OP_PIN_CODE_NEGATIVE_REPLY;
	}
	return 0;
}

// Gives up: the link is not used again.
static void fail(struct bh_ssp_slot *s, enum bh_pair_result result)
{
	struct bh_ssp *p = s->ssp;
	uint16_t serial = s->serial, op = s->ask ? negative_of(s->ask) : 0;
	s->state = DEAD;
	s->deadline = 0;
	if (op)
		reply_address(s, op);
	// If the transport broke under that, the pairing may have ended already.
	if (s->serial != serial)
		return;
	if (s->state == DEAD)
		bh_link_distrust(p->links, s->handle, p->now);
	if (s->serial == serial && s->owes_done)
		report(s, result);
}

// Says no to what the controller is waiting for; it then ends the pairing.
static void refuse(struct bh_ssp_slot *s, enum bh_pair_result result, uint16_t op)
{
	uint16_t serial = s->serial;
	s->state = SPENT;
	s->deadline = s->ssp->now + BH_PAIR_DRAIN_NS;
	if (op == BH_OP_IO_CAPABILITY_NEGATIVE_REPLY) {
		uint8_t q[7];
		memcpy(q, s->addr, 6);
		q[6] = BH_ST_PAIRING_NOT_ALLOWED;
		command(s, K_REPLY, op, q, sizeof q);
	} else {
		reply_address(s, op);
	}
	if (s->serial == serial && s->owes_done)
		report(s, result);
}

// What an HCI error says about why (Vol 1 Part F 2).
static enum bh_pair_result result_of(uint8_t status)
{
	switch (status) {
	case BH_ST_AUTHENTICATION_FAILURE:
	case BH_ST_PIN_OR_KEY_MISSING:
	case BH_ST_REJECTED_SECURITY:
	case BH_ST_REPEATED_ATTEMPTS:
	case BH_ST_PAIRING_NOT_ALLOWED:
	case BH_ST_SSP_NOT_SUPPORTED_BY_HOST:
	case BH_ST_HOST_BUSY_PAIRING:
		return BH_PAIR_REFUSED_THERE;
	case BH_ST_CONNECTION_TIMEOUT:
		return BH_PAIR_LOST;
	case BH_ST_ACCEPT_TIMEOUT:
	case BH_ST_LMP_RESPONSE_TIMEOUT:
		return BH_PAIR_TIMEOUT;
	case BH_ST_INSUFFICIENT_SECURITY:
		return BH_PAIR_WEAK;
	}
	return BH_PAIR_FAILED;
}

// With a stored key, these two mean that the device does not have it.
static enum bh_pair_result secure_result_of(uint8_t status)
{
	if (status == BH_ST_AUTHENTICATION_FAILURE || status == BH_ST_PIN_OR_KEY_MISSING)
		return BH_PAIR_NO_KEY_THERE;
	return result_of(status);
}

static bool collision(uint8_t status)
{
	return status == BH_ST_TRANSACTION_COLLISION || status == BH_ST_DIFFERENT_COLLISION;
}

// ---- encryption ----
static void encrypt(struct bh_ssp_slot *s)
{
	struct bh_ssp *p = s->ssp;
	s->encrypt_at = 0;
	int rc = bh_link_encrypt(p->links, s->handle, p->now);
	// on already, or being turned on: encrypted() says when
	if (!rc || rc == -BH_E_EXIST || s->state == IDLE || s->state == DEAD)
		return;
	if (rc == -BH_E_AGAIN)
		s->encrypt_at = p->now + BH_PAIR_ENCRYPT_NS;
	else
		fail(s, BH_PAIR_FAILED);
}

static void auth_result(struct bh_ssp_slot *s, uint8_t status)
{
	struct bh_ssp *p = s->ssp;
	if (BH_BOUND(BH_B_SSP_AUTH_UNASKED, !s->auth_sent))
		return;
	s->auth_sent = false;
	if (s->state == SPENT) { // the end of what we refused
		slot_clear(s);
		return;
	}
	// Both sides started: the other one's procedure goes on, and we follow it
	// (Vol 2 Part C 2.5.1).
	if (BH_BOUND(BH_B_SSP_COLLISION, collision(status))) {
		if (s->state == SECURING || s->have_key)
			s->encrypt_at = p->now + BH_PAIR_ENCRYPT_NS;
		return;
	}
	if (s->state == SECURING) {
		if (status)
			fail(s, secure_result_of(status));
		else
			encrypt(s);
	} else if (s->state == PAIRING) {
		if (status)
			fail(s, result_of(status));
		else if (BH_BOUND(BH_B_SSP_AUTH_NOKEY, !s->have_key))
			fail(s, BH_PAIR_FAILED);
		else
			encrypt(s);
	}
}

void bh_ssp_encrypted(struct bh_ssp *p, const struct bh_link *l, int status, uint64_t now)
{
	p->now = now;
	struct bh_ssp_slot *s = slot_find(p, l->handle);
	if (!s || (s->state != SECURING && s->state != PAIRING))
		return;
	if (status == 0) {
		succeed(s);
		return;
	}
	// A controller that refuses because the other side is at it already: wait.
	if (status > 0 && (collision((uint8_t)status) || status == BH_ST_COMMAND_DISALLOWED))
		return;
	enum bh_pair_result r = status < 0 ? BH_PAIR_LOST
				: s->state == SECURING ? secure_result_of((uint8_t)status)
						       : result_of((uint8_t)status);
	fail(s, r);
}

// ---- the PIN ----
static void pin_reply(struct bh_ssp_slot *s, const char *pin, size_t len)
{
	uint8_t q[23] = { 0 }; // 7.1.12: address, length, 16 octets
	memcpy(q, s->addr, 6);
	q[6] = (uint8_t)len;
	memcpy(q + 7, pin, len <= 16 ? len : 16);
	s->approved = true;
	command(s, K_REPLY, BH_OP_PIN_CODE_REPLY, q, sizeof q);
	bh_wipe(q, sizeof q);
}

static void ask(struct bh_ssp_slot *s, enum bh_ask what, uint32_t value)
{
	struct bh_ssp *p = s->ssp;
	s->ask = (uint8_t)(what + 1);
	s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
	if (p->io.ask)
		p->io.ask(p->io.ctx, s->handle, what, value);
}

static void random_done(struct bh_crypto_req *r, bool ok);

static void random_submit(struct bh_ssp_slot *s)
{
	s->random_serial = s->serial;
	s->random_wanted = true;
	s->random.op = BH_C_RANDOM;
	s->random.len = RANDOM_BYTES;
	s->random.done = random_done;
	s->random.arg = s;
	s->ssp->crypto->submit(s->ssp->crypto->ctx, &s->random);
}

// The keyboard's PIN: six digits, each number as likely as any other.
static void random_done(struct bh_crypto_req *r, bool ok)
{
	struct bh_ssp_slot *s = r->arg;
	// given up meanwhile, or for an earlier pairing
	if (!BH_BOUND(BH_B_SSP_RANDOM_STALE, !s->random_wanted || s->serial != s->random_serial)) {
		s->random_wanted = false;
		uint32_t v = RANDOM_LIMIT;
		for (unsigned i = 0; ok && i < RANDOM_BYTES && BH_BOUND(BH_B_SSP_RANDOM_BIAS, v >= RANDOM_LIMIT); i += 4)
			v = (uint32_t)r->out[i] << 24 | (uint32_t)r->out[i + 1] << 16 | (uint32_t)r->out[i + 2] << 8 |
			    r->out[i + 3];
		if (ok && v < RANDOM_LIMIT) {
			char pin[6];
			v %= PASSKEYS;
			for (unsigned i = 6, n = v; i-- > 0; n /= 10)
				pin[i] = (char)('0' + n % 10);
			uint16_t serial = s->serial;
			pin_reply(s, pin, sizeof pin);
			bh_wipe(pin, sizeof pin);
			bh_wipe(r->out, sizeof r->out);
			if (s->serial == serial && s->state == PAIRING)
				ask(s, BH_SHOW_PIN, v);
			return;
		}
		if (ok && ++s->random_tries < RANDOM_TRIES) {
			random_submit(s);
			return;
		}
		refuse(s, BH_PAIR_FAILED, BH_OP_PIN_CODE_NEGATIVE_REPLY);
	}
	bh_wipe(r->out, sizeof r->out);
}

// The device can do no better than a PIN, as far as can be known.
static void pin_wanted(struct bh_ssp_slot *s)
{
	struct bh_ssp *p = s->ssp;
	s->features_asked = PIN_GOING;
	uint32_t cod = p->io.cod ? p->io.cod(p->io.ctx, s->addr) : 0;
	if ((cod & COD_MAJOR_MASK) == COD_PERIPHERAL && (cod & COD_KEYBOARD)) {
		random_submit(s); // free: slot_start() takes no slot with a request out
	} else {
		ask(s, BH_ASK_TYPE_PIN, 0);
	}
}

// ---- events ----
// The link an event names by address, if it is up.
static const struct bh_link *link_up(struct bh_ssp *p, const uint8_t *addr)
{
	const struct bh_link *l = bh_link_classic(p->links, addr);
	return l && !BH_BOUND(BH_B_SSP_LINK_COMING, !l->used) ? l : NULL;
}

// The pairing on the link of that address, NULL if there is none.
static struct bh_ssp_slot *pairing_at(struct bh_ssp *p, const uint8_t *addr)
{
	const struct bh_link *l = link_up(p, addr);
	struct bh_ssp_slot *s = l ? slot_find(p, l->handle) : NULL;
	return s && s->state == PAIRING ? s : NULL;
}

// Another device begins to pair. NULL: it may not.
static struct bh_ssp_slot *incoming(struct bh_ssp *p, const struct bh_link *l)
{
	if (BH_BOUND(BH_B_SSP_NOT_PAIRABLE, !p->pairable) || BH_BOUND(BH_B_SSP_IN_ENCRYPTED, l->encrypted))
		return NULL;
	struct bh_ssp_slot *s = slot_start(p, l, PAIRING);
	if (s)
		s->io = p->cap;
	return s;
}

static void link_key_request(struct bh_ssp *p, const uint8_t *addr) // 7.7.23
{
	const struct bh_link *l = bh_link_classic(p->links, addr);
	const struct bh_ssp_slot *s = l && l->used ? slot_find(p, l->handle) : NULL;
	const struct bh_bond *b = NULL;
	// Only for a device there is a link with, or coming; and not while a new key is
	// being made.
	if (!BH_BOUND(BH_B_SSP_KEY_NOLINK, !l) && !BH_BOUND(BH_B_SSP_KEY_PAIRING, s && s->state != SECURING))
		b = bond_of(p, addr);
	// A Secure Connections key waits for a link whose encryption can be held to it.
	if (!usable(b) || BH_BOUND(BH_B_SSP_KEY_EARLY_SC, bond_sc(b) && (!l || !l->used))) {
		send_negative(p, BH_OP_LINK_KEY_NEGATIVE_REPLY, addr);
		return;
	}
	uint8_t q[22]; // 7.1.10: address, key
	memcpy(q, addr, 6);
	memcpy(q + 6, b->link_key, 16);
	bool sc = bond_sc(b);
	uint16_t handle = l && l->used ? l->handle : 0;
	send_and_forget(p, BH_OP_LINK_KEY_REPLY, q, sizeof q);
	bh_wipe(q, sizeof q);
	if (sc)
		bh_link_require_sc(p->links, handle, p->now);
}

static void pin_request(struct bh_ssp *p, const uint8_t *addr) // 7.7.22
{
	const struct bh_link *l = link_up(p, addr);
	struct bh_ssp_slot *s = l ? slot_find(p, l->handle) : NULL;
	if (l && !s)
		s = incoming(p, l);
	// not while authenticating with a stored key: a device that lost it is not paired
	// with again by itself
	if (!s || BH_BOUND(BH_B_SSP_PIN_STATE, s->state != PAIRING)) {
		send_negative(p, BH_OP_PIN_CODE_NEGATIVE_REPLY, addr);
		return;
	}
	if (BH_BOUND(BH_B_SSP_PIN_AGAIN, s->features_asked != PIN_NONE))
		return;
	const struct bh_bond *b = bond_of(p, addr);
	enum bh_pair_result no = BH_PAIR_OK;
	if (BH_BOUND(BH_B_SSP_PIN_AFTER_SSP, s->ssp_seen) || (b && better_than_pin(b)))
		no = BH_PAIR_WEAK;
	else if (BH_BOUND(BH_B_SSP_PIN_OFF, !p->pin_allowed))
		no = BH_PAIR_PIN_OFF;
	if (no != BH_PAIR_OK) {
		refuse(s, no, BH_OP_PIN_CODE_NEGATIVE_REPLY);
		return;
	}
	// ask what the device's host can do before settling for a PIN (7.1.22)
	uint8_t q[3];
	put16(q, s->handle);
	q[2] = 1;
	s->features_asked = PIN_FEATURES;
	s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
	command(s, K_FEATURES, BH_OP_READ_REMOTE_EXTENDED_FEATURES, q, sizeof q);
}

// 7.7.34: status, handle (2), page, highest page, features (8).
static void remote_features(struct bh_ssp *p, const uint8_t *e)
{
	struct bh_ssp_slot *s = slot_find(p, get16(e + 1) & BH_ACL_HANDLE_MASK);
	if (!s || s->state != PAIRING || BH_BOUND(BH_B_SSP_FEAT_UNASKED, s->features_asked != PIN_FEATURES))
		return;
	if (e[0] == 0 && BH_BOUND(BH_B_SSP_FEAT_PAGE, e[3] == 1) && BH_BOUND(BH_B_SSP_FEAT_SSP, e[5] & HOST_SSP))
		refuse(s, BH_PAIR_WEAK, BH_OP_PIN_CODE_NEGATIVE_REPLY);
	else
		pin_wanted(s);
}

// 7.7.41: address, capability, out of band data, requirements.
static void io_response(struct bh_ssp *p, const uint8_t *e)
{
	const struct bh_link *l = link_up(p, e);
	if (!l)
		return;
	struct bh_ssp_slot *s = slot_find(p, l->handle);
	if (s && BH_BOUND(BH_B_SSP_IO_LOST_KEY, s->state == SECURING)) {
		// It pairs while we authenticate: it does not have our key. Whether it may pair
		// is a new question.
		s->state = IDLE;
		s->deadline = 0;
		report(s, BH_PAIR_NO_KEY_THERE);
		l = link_up(p, e);
		if (!l)
			return;
		s = slot_find(p, l->handle);
	}
	if (!s)
		s = incoming(p, l);
	if (!s || s->state != PAIRING || BH_BOUND(BH_B_SSP_IO_AGAIN, s->peer_known))
		return;
	if (BH_BOUND(BH_B_SSP_IO_RANGE, e[6] > IO_NONE || e[8] > 5)) {
		fail(s, BH_PAIR_FAILED);
		return;
	}
	s->peer_known = s->ssp_seen = true;
	s->peer_io = e[6];
	s->peer_authreq = e[8];
}

static void io_request(struct bh_ssp *p, const uint8_t *addr) // 7.7.40
{
	const struct bh_link *l = link_up(p, addr);
	struct bh_ssp_slot *s = l ? slot_find(p, l->handle) : NULL;
	if (l && !s)
		s = incoming(p, l);
	if (!s || BH_BOUND(BH_B_SSP_IOREQ_STATE, s->state != PAIRING) ||
	    BH_BOUND(BH_B_SSP_IOREQ_PIN, s->features_asked != PIN_NONE)) {
		send_negative(p, BH_OP_IO_CAPABILITY_NEGATIVE_REPLY, addr);
		return;
	}
	if (BH_BOUND(BH_B_SSP_IOREQ_AGAIN, s->authreq != 0))
		return;
	s->ssp_seen = true;
	s->authreq = (uint8_t)(AUTH_BONDING | (s->io == IO_NONE ? 0 : AUTH_MITM));
	s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
	uint8_t q[9]; // 7.1.29: address, capability, no out of band data, requirements
	memcpy(q, addr, 6);
	q[6] = s->io;
	q[7] = 0;
	q[8] = s->authreq;
	command(s, K_REPLY, BH_OP_IO_CAPABILITY_REPLY, q, sizeof q);
}

// The association model the two sides' abilities give (Vol 3 Part C 5.2.2.6).
static bool mitm(const struct bh_ssp_slot *s) { return (s->authreq | s->peer_authreq) & AUTH_MITM; }
static bool passkey_model(const struct bh_ssp_slot *s)
{
	return s->peer_known && mitm(s) && (s->io == IO_KEYBOARD || s->peer_io == IO_KEYBOARD) && s->io != IO_NONE &&
	       s->peer_io != IO_NONE;
}
static bool compare_model(const struct bh_ssp_slot *s)
{
	return s->peer_known && mitm(s) && s->io == IO_DISPLAY_YESNO && s->peer_io == IO_DISPLAY_YESNO;
}

static void confirmation_request(struct bh_ssp *p, const uint8_t *e) // 7.7.42
{
	struct bh_ssp_slot *s = pairing_at(p, e);
	// only once our capabilities were given
	if (!s || BH_BOUND(BH_B_SSP_CONFIRM_EARLY, !s->authreq)) {
		send_negative(p, BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY, e);
		return;
	}
	if (BH_BOUND(BH_B_SSP_CONFIRM_AGAIN, s->numbered))
		return;
	s->numbered = true;
	uint32_t value = get32(e + 6);
	if (BH_BOUND(BH_B_SSP_CONFIRM_RANGE, value > PASSKEY_MAX) ||
	    BH_BOUND(BH_B_SSP_CONFIRM_MODEL, passkey_model(s))) {
		refuse(s, BH_PAIR_FAILED, BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY);
		return;
	}
	s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
	if (compare_model(s)) {
		s->model_compare = true;
		ask(s, BH_ASK_COMPARE, value);
	} else if (BH_BOUND(BH_B_SSP_ALLOW, !s->mine)) {
		ask(s, BH_ASK_ALLOW, 0); // just works, and they started it
	} else {
		reply_address(s, BH_OP_USER_CONFIRMATION_REPLY);
	}
}

static void passkey_request(struct bh_ssp *p, const uint8_t *addr) // 7.7.43
{
	struct bh_ssp_slot *s = pairing_at(p, addr);
	if (!s || BH_BOUND(BH_B_SSP_PASSKEY_EARLY, !s->authreq) ||
	    BH_BOUND(BH_B_SSP_PASSKEY_IO, s->io != IO_KEYBOARD || (s->peer_known && s->peer_io == IO_NONE))) {
		send_negative(p, BH_OP_USER_PASSKEY_NEGATIVE_REPLY, addr);
		return;
	}
	if (BH_BOUND(BH_B_SSP_PASSKEY_AGAIN, s->numbered))
		return;
	s->numbered = true;
	s->model_passkey = true;
	ask(s, BH_ASK_TYPE_PASSKEY, 0);
}

static void passkey_notification(struct bh_ssp *p, const uint8_t *e) // 7.7.48
{
	struct bh_ssp_slot *s = pairing_at(p, e);
	if (!s || BH_BOUND(BH_B_SSP_NOTIFY_AGAIN, s->numbered))
		return;
	s->numbered = true;
	uint32_t value = get32(e + 6);
	// only for a side that shows, facing one that types
	if (BH_BOUND(BH_B_SSP_NOTIFY_EARLY, !s->authreq) ||
	    BH_BOUND(BH_B_SSP_NOTIFY_IO, s->io == IO_KEYBOARD || s->io == IO_NONE ||
						 (s->peer_known && s->peer_io != IO_KEYBOARD)) ||
	    BH_BOUND(BH_B_SSP_NOTIFY_RANGE, value > PASSKEY_MAX)) {
		fail(s, BH_PAIR_FAILED);
		return;
	}
	s->model_passkey = true;
	s->approved = true; // nothing goes on until a person has typed it there
	ask(s, BH_SHOW_PASSKEY, value);
}

// 7.7.45: status, address.
static void pairing_complete(struct bh_ssp *p, const uint8_t *e)
{
	const struct bh_link *l = link_up(p, e + 1);
	struct bh_ssp_slot *s = l ? slot_find(p, l->handle) : NULL;
	if (!s || e[0] == 0)
		return;
	if (s->state == SPENT && BH_BOUND(BH_B_SSP_DRAINED, !s->auth_sent))
		slot_clear(s);
	else if (s->state == PAIRING)
		fail(s, result_of(e[0]));
}

// 7.7.8: status, handle, on. The links report encryption only once they know the key's
// size, so it is watched here too: encryption that comes before the new key does not use it,
// and must not pass for a success when the key arrives a moment later.
static void encryption_change(struct bh_ssp *p, const uint8_t *e)
{
	struct bh_ssp_slot *s = slot_find(p, get16(e + 1) & BH_ACL_HANDLE_MASK);
	if (s && s->state == PAIRING && e[0] == 0 && e[3] && BH_BOUND(BH_B_SSP_ENC_NOKEY, !s->have_key))
		fail(s, BH_PAIR_FAILED);
}

// 7.7.24: address, key, type.
static void key_notification(struct bh_ssp *p, const uint8_t *e)
{
	const struct bh_link *l = link_up(p, e);
	if (!l)
		return;
	struct bh_ssp_slot *s = slot_find(p, l->handle);
	if (s && s->state == DEAD)
		return;
	// A key nobody agreed to is not kept, and its link is not trusted.
	if (!s || BH_BOUND(BH_B_SSP_KEY_UNASKED, s->state != PAIRING)) {
		if (s && s->state == SECURING)
			fail(s, BH_PAIR_FAILED);
		else
			bh_link_distrust(p->links, l->handle, p->now);
		return;
	}
	uint8_t type = e[22];
	bool pin = s->features_asked == PIN_GOING;
	// a question for the person is still open: they have agreed to nothing
	bool open = s->ask && s->ask - 1 != BH_SHOW_PIN && s->ask - 1 != BH_SHOW_PASSKEY;
	if (BH_BOUND(BH_B_SSP_KEY_AGAIN, s->have_key) || BH_BOUND(BH_B_SSP_KEY_UNAPPROVED, !s->approved) ||
	    BH_BOUND(BH_B_SSP_KEY_UNANSWERED, open)) {
		fail(s, BH_PAIR_FAILED);
		return;
	}
	if (BH_BOUND(BH_B_SSP_NEW_DEBUG, type == KEY_DEBUG)) {
		fail(s, BH_PAIR_WEAK);
		return;
	}
	bool ssp = type == KEY_P192 || type == KEY_P192_MITM || p256(type);
	if (BH_BOUND(BH_B_SSP_KEY_TYPE, pin ? type != KEY_COMBINATION : !ssp)) {
		fail(s, BH_PAIR_FAILED);
		return;
	}
	const struct bh_bond *b = bond_of(p, s->addr);
	bool authenticated = (type == KEY_P192_MITM || type == KEY_P256_MITM) && (s->model_passkey || s->model_compare);
	if (b && (BH_BOUND(BH_B_SSP_DOWN_SC, bond_sc(b) && !p256(type)) ||
		  BH_BOUND(BH_B_SSP_DOWN_MITM, b->authenticated && !authenticated))) {
		fail(s, BH_PAIR_WEAK);
		return;
	}
	memcpy(s->key, e + 6, 16);
	s->key_type = type;
	s->have_key = true;
	s->deadline = p->now + BH_PAIR_TIMEOUT_NS;
	// whoever started turns encryption on; if that is not us, give them the first go
	if (!s->auth_sent)
		s->encrypt_at = p->now + BH_PAIR_ENCRYPT_NS;
	if (p256(type) && bh_link_require_sc(p->links, s->handle, p->now) == -BH_E_PIPE)
		fail(s, BH_PAIR_WEAK);
}

void bh_ssp_event(struct bh_ssp *p, uint8_t code, const uint8_t *e, size_t len, uint64_t now)
{
	p->now = now;
	if (!ready(p))
		return;
	switch (code) {
	case BH_EV_ENCRYPTION_CHANGE:
		if (!BH_BOUND(BH_B_SSP_ENC_LEN, len != 4))
			encryption_change(p, e);
		break;
	case BH_EV_AUTHENTICATION_COMPLETE: // 7.7.6: status, handle
		if (!BH_BOUND(BH_B_SSP_AUTH_LEN, len != 3)) {
			struct bh_ssp_slot *s = slot_find(p, get16(e + 1) & BH_ACL_HANDLE_MASK);
			if (s)
				auth_result(s, e[0]);
		}
		break;
	case BH_EV_PIN_CODE_REQUEST:
		if (!BH_BOUND(BH_B_SSP_PINREQ_LEN, len != 6))
			pin_request(p, e);
		break;
	case BH_EV_LINK_KEY_REQUEST:
		if (!BH_BOUND(BH_B_SSP_KEYREQ_LEN, len != 6))
			link_key_request(p, e);
		break;
	case BH_EV_LINK_KEY_NOTIFICATION:
		if (!BH_BOUND(BH_B_SSP_NOTE_LEN, len != 23))
			key_notification(p, e);
		break;
	case BH_EV_REMOTE_EXTENDED_FEATURES:
		if (!BH_BOUND(BH_B_SSP_FEAT_LEN, len != 13))
			remote_features(p, e);
		break;
	case BH_EV_IO_CAPABILITY_REQUEST:
		if (!BH_BOUND(BH_B_SSP_IOREQ_LEN, len != 6))
			io_request(p, e);
		break;
	case BH_EV_IO_CAPABILITY_RESPONSE:
		if (!BH_BOUND(BH_B_SSP_IORSP_LEN, len != 9))
			io_response(p, e);
		break;
	case BH_EV_USER_CONFIRMATION_REQUEST:
		if (!BH_BOUND(BH_B_SSP_CONFIRM_LEN, len != 10))
			confirmation_request(p, e);
		break;
	case BH_EV_USER_PASSKEY_REQUEST:
		if (!BH_BOUND(BH_B_SSP_PASSKEY_LEN, len != 6))
			passkey_request(p, e);
		break;
	case BH_EV_USER_PASSKEY_NOTIFICATION:
		if (!BH_BOUND(BH_B_SSP_NOTIFY_LEN, len != 10))
			passkey_notification(p, e);
		break;
	case BH_EV_SIMPLE_PAIRING_COMPLETE:
		if (!BH_BOUND(BH_B_SSP_COMPLETE_LEN, len != 7))
			pairing_complete(p, e);
		break;
	default:
		return;
	}
	pump(p);
}

// ---- command answers ----
static void slot_done(struct bh_ssp_slot *s, int kind, uint8_t status)
{
	if (!status)
		return;
	switch (kind) {
	case K_AUTHENTICATE:
		auth_result(s, status);
		break;
	case K_FEATURES: // a device too old to be asked
		if (s->state == PAIRING && s->features_asked == PIN_FEATURES)
			pin_wanted(s);
		break;
	case K_REPLY:
		if (s->state == PAIRING || s->state == SECURING) {
			s->ask = 0; // the controller is not waiting for it
			fail(s, result_of(status));
		}
		break;
	}
}

void bh_ssp_cmd_done(struct bh_ssp *p, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		     uint64_t now)
{
	(void)op, (void)ret, (void)len;
	p->now = now;
	// A command dropped without an HCI status: the state callback follows and clears up.
	if (status < 0)
		return;
	if ((cookie & 0xFF000000u) == TAG) {
		int kind = (int)(cookie >> 16 & 0xFF);
		for (unsigned i = 0; i < BH_CONN_MAX && kind != K_NOBODY; i++) {
			struct bh_ssp_slot *s = &p->slot[i];
			if (s->state != IDLE && !BH_BOUND(BH_B_SSP_STALE, s->serial != (cookie & 0xFFFF))) {
				slot_done(s, kind, (uint8_t)status);
				break;
			}
		}
	}
	pump(p); // any answer may have made room in the command queue
}

// ---- the owner's requests ----
void bh_ssp_init(struct bh_ssp *p, struct bh_links *links, const struct bh_pair_io *io, const struct bh_crypto *crypto)
{
	memset(p, 0, sizeof *p);
	p->links = links;
	p->io = *io;
	p->crypto = crypto;
	p->pin_allowed = true;
	p->cap = IO_NONE;
}

static uint8_t capability(enum bh_io_cap cap)
{
	return cap == BH_IO_KEYBOARD_DISPLAY ? IO_DISPLAY_YESNO : (uint8_t)cap;
}

// What bh_ssp_pair() and bh_ssp_secure() need; the link, or a negative error.
static int target(struct bh_ssp *p, uint16_t handle, const struct bh_link **l)
{
	if (BH_BOUND(BH_B_SSP_NOTREADY, !ready(p)))
		return -BH_E_NODEV;
	*l = bh_link_find(p->links, handle);
	const struct bh_ssp_slot *s = slot_find(p, handle);
	if (!*l || BH_BOUND(BH_B_SSP_DEAD, s && s->state == DEAD))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_SSP_KIND, (*l)->kind != BH_CLASSIC))
		return -BH_E_INVAL;
	return 0;
}

int bh_ssp_pair(struct bh_ssp *p, uint16_t handle, enum bh_io_cap cap, uint64_t now)
{
	p->now = now;
	const struct bh_link *l;
	int rc = target(p, handle, &l);
	if (rc)
		return rc;
	if (BH_BOUND(BH_B_SSP_CAP, (unsigned)cap > BH_IO_KEYBOARD_DISPLAY))
		return -BH_E_INVAL;
	struct bh_ssp_slot *s = slot_find(p, handle);
	if (s && s->state == PAIRING && BH_BOUND(BH_B_SSP_JOIN, !s->mine)) {
		// theirs and ours are the same one now
		s->mine = s->approved = true;
		if (!s->authreq)
			s->io = capability(cap);
		return 0;
	}
	if (BH_BOUND(BH_B_SSP_RUNNING, s != NULL))
		return -BH_E_AGAIN;
	if (BH_BOUND(BH_B_SSP_PAIR_ENCRYPTED, l->encrypted))
		return -BH_E_EXIST;
	s = slot_start(p, l, PAIRING);
	if (!s)
		return -BH_E_AGAIN;
	s->mine = s->approved = true;
	s->io = capability(cap);
	authenticate(s);
	return 0;
}

int bh_ssp_secure(struct bh_ssp *p, uint16_t handle, uint64_t now)
{
	p->now = now;
	const struct bh_link *l;
	int rc = target(p, handle, &l);
	if (rc)
		return rc;
	if (BH_BOUND(BH_B_SSP_SEC_RUNNING, slot_find(p, handle) != NULL))
		return -BH_E_AGAIN;
	if (BH_BOUND(BH_B_SSP_SEC_ENCRYPTED, l->encrypted))
		return -BH_E_EXIST;
	const struct bh_bond *b = bond_of(p, l->addr);
	if (!usable(b))
		return -BH_E_NOENT;
	bool sc = bond_sc(b);
	struct bh_ssp_slot *s = slot_start(p, l, SECURING);
	if (!s)
		return -BH_E_AGAIN;
	s->mine = true;
	if (sc)
		bh_link_require_sc(p->links, handle, now);
	authenticate(s);
	return 0;
}

void bh_ssp_pairable(struct bh_ssp *p, bool on, enum bh_io_cap cap)
{
	p->pairable = on;
	p->cap = (unsigned)cap > BH_IO_KEYBOARD_DISPLAY ? IO_NONE : capability(cap);
}

void bh_ssp_allow_pin(struct bh_ssp *p, bool on) { p->pin_allowed = on; }

// The pairing that waits for an answer on this link.
static struct bh_ssp_slot *asking(struct bh_ssp *p, uint16_t handle)
{
	struct bh_ssp_slot *s = slot_find(p, handle);
	return s && s->state == PAIRING && !BH_BOUND(BH_B_SSP_UNASKED, !s->ask) ? s : NULL;
}

int bh_ssp_answer(struct bh_ssp *p, uint16_t handle, bool yes, uint32_t passkey, uint64_t now)
{
	p->now = now;
	struct bh_ssp_slot *s = asking(p, handle);
	if (!s)
		return -BH_E_NOENT;
	int what = s->ask - 1;
	bool shown = what == BH_SHOW_PIN || what == BH_SHOW_PASSKEY;
	if (BH_BOUND(BH_B_SSP_YES_MEANS_NOTHING, yes && (shown || what == BH_ASK_TYPE_PIN)) ||
	    BH_BOUND(BH_B_SSP_PASSKEY_RANGE, yes && what == BH_ASK_TYPE_PASSKEY && passkey > PASSKEY_MAX))
		return -BH_E_INVAL;
	if (!yes) {
		uint16_t op = negative_of(s->ask);
		s->ask = 0;
		if (op)
			refuse(s, BH_PAIR_REFUSED_HERE, op);
		else // what was shown cannot be taken back
			fail(s, BH_PAIR_REFUSED_HERE);
		return 0;
	}
	s->ask = 0;
	s->approved = true;
	s->deadline = now + BH_PAIR_TIMEOUT_NS;
	if (what == BH_ASK_TYPE_PASSKEY) {
		uint8_t q[10]; // 7.1.32: address, passkey
		memcpy(q, s->addr, 6);
		put16(q + 6, passkey & 0xFFFF);
		put16(q + 8, passkey >> 16);
		command(s, K_REPLY, BH_OP_USER_PASSKEY_REPLY, q, sizeof q);
		bh_wipe(q, sizeof q);
	} else {
		reply_address(s, BH_OP_USER_CONFIRMATION_REPLY);
	}
	return 0;
}

int bh_ssp_answer_pin(struct bh_ssp *p, uint16_t handle, const char *pin, size_t len, uint64_t now)
{
	p->now = now;
	struct bh_ssp_slot *s = asking(p, handle);
	if (!s || BH_BOUND(BH_B_SSP_PIN_UNASKED, s->ask - 1 != BH_ASK_TYPE_PIN))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_SSP_PIN_NULL, !pin) || BH_BOUND(BH_B_SSP_PIN_SHORT, len < 1) ||
	    BH_BOUND(BH_B_SSP_PIN_LONG, len > 16))
		return -BH_E_INVAL;
	s->ask = 0;
	s->deadline = now + BH_PAIR_TIMEOUT_NS;
	pin_reply(s, pin, len);
	return 0;
}

int bh_ssp_cancel(struct bh_ssp *p, uint16_t handle, uint64_t now)
{
	p->now = now;
	struct bh_ssp_slot *s = slot_find(p, handle);
	if (!s || BH_BOUND(BH_B_SSP_CANCEL_STATE, s->state != PAIRING && s->state != SECURING))
		return -BH_E_NOENT;
	fail(s, BH_PAIR_REFUSED_HERE);
	return 0;
}

// ---- state and time ----
// The link is gone, or everything is.
static void lost(struct bh_ssp_slot *s)
{
	bool owes = s->owes_done;
	slot_clear(s);
	if (owes)
		report(s, BH_PAIR_LOST);
}

void bh_ssp_link_down(struct bh_ssp *p, uint16_t handle, uint64_t now)
{
	p->now = now;
	struct bh_ssp_slot *s = slot_find(p, handle);
	if (s)
		lost(s);
}

void bh_ssp_hci_state(struct bh_ssp *p, enum bh_hci_state state, uint64_t now)
{
	p->now = now;
	if (state == BH_HCI_READY)
		return;
	p->retry_at = 0;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (p->slot[i].state != IDLE)
			lost(&p->slot[i]);
}

void bh_ssp_tick(struct bh_ssp *p, uint64_t now)
{
	p->now = now;
	for (unsigned i = 0; i < BH_CONN_MAX && ready(p); i++) {
		struct bh_ssp_slot *s = &p->slot[i];
		if (s->state == IDLE || s->state == DEAD)
			continue;
		if (s->deadline && BH_BOUND(BH_B_SSP_DEADLINE, now >= s->deadline)) {
			s->deadline = 0;
			if (s->state == SPENT) { // the controller never finished
				s->state = DEAD;
				bh_link_distrust(p->links, s->handle, now);
			} else {
				fail(s, BH_PAIR_TIMEOUT);
			}
		} else if (s->encrypt_at && now >= s->encrypt_at) {
			encrypt(s);
		}
	}
	pump(p);
}

uint64_t bh_ssp_next(const struct bh_ssp *p)
{
	uint64_t best = UINT64_MAX;
	if (!ready(p))
		return best;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_ssp_slot *s = &p->slot[i];
		if (s->state == IDLE || s->state == DEAD)
			continue;
		if (s->deadline && s->deadline < best)
			best = s->deadline;
		if (s->encrypt_at && s->encrypt_at < best)
			best = s->encrypt_at;
	}
	if (p->retry_at && p->retry_at < best)
		best = p->retry_at;
	return best;
}
