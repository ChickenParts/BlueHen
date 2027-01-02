// Authentication, pairing (Secure Simple Pairing and PIN) and encryption, classic and
// LE, between two controllers on the air. Keys and passkeys are made up: predictable
// and not secret. The order of commands and events is that of Vol 2 Part F 3 and 4 and
// Vol 6 Part D 6; section numbers alone are Core 6.0 Vol 4 Part E.
//
// What answers a command goes to that host at once. What needs the other controller
// goes over the air, to either host, and waits if they are out of range.
#include "int.h"

// events, 7.7
#define EV_AUTH_COMPLETE 0x06
#define EV_PIN_CODE_REQUEST 0x16
#define EV_LINK_KEY_REQUEST 0x17
#define EV_IO_CAP_REQUEST 0x31
#define EV_IO_CAP_RESPONSE 0x32
#define EV_CONFIRM_REQUEST 0x33
#define EV_PASSKEY_REQUEST 0x34
#define EV_PAIRING_COMPLETE 0x36

// IO capabilities, 7.1.29
#define IO_DISPLAY_YESNO 1
#define IO_KEYBOARD 2
#define IO_NONE 3

// ---- who and what ----
static struct btsim *end_of(const struct btsim_link *l, unsigned side) { return l->end[side]; }

// To one end, needing the other one in range.
static void send_over(struct btsim_link *l, unsigned side, uint8_t kind, uint8_t code, const void *data, size_t len,
		      uint64_t now)
{
	struct btsim *to = end_of(l, side), *from = end_of(l, !side);
	if (to && from)
		btsim_post(to, from, l->id, kind, code, data, len, now + BTSIM_AIR_DELAY_NS);
}

static uint16_t handle_of(const struct btsim_link *l, unsigned side)
{
	struct btsim_conn *c = l->end[side] ? btsim_conn_of(l->end[side], l) : NULL;
	return c ? c->handle : 0;
}

// The address of the end across from `side`.
static const uint8_t *addr_across(const struct btsim_link *l, unsigned side) { return l->end[!side]->cfg.addr; }

static void auth_complete(struct btsim_link *l, uint8_t status, uint64_t now) // 7.7.6
{
	uint8_t m[3] = { status };
	put16(m + 1, handle_of(l, l->init));
	send_over(l, l->init, M_EVENT, EV_AUTH_COMPLETE, m, sizeof m, now);
	l->sec = SEC_IDLE;
	l->deadline = 0;
}

static void pairing_complete(struct btsim_link *l, unsigned side, uint8_t status, uint64_t now) // 7.7.45
{
	if (!l->end[0] || !l->end[1])
		return;
	uint8_t m[7] = { status };
	memcpy(m + 1, addr_across(l, side), 6);
	send_over(l, side, M_EVENT, EV_PAIRING_COMPLETE, m, sizeof m, now);
}

static void pairing_failed(struct btsim_link *l, uint8_t status, uint64_t now)
{
	pairing_complete(l, 0, status, now);
	pairing_complete(l, 1, status, now);
	auth_complete(l, status, now);
}

// ---- keys ----
// Sixteen bytes that differ from one pairing to the next. Nothing more.
static void make_key(struct btsim_link *l)
{
	struct btsim_air *air = l->end[0]->air;
	uint32_t x = 2166136261u ^ ++air->keys;
	for (unsigned i = 0; i < 6; i++)
		x = (x ^ l->end[0]->cfg.addr[i] ^ (uint32_t)l->end[1]->cfg.addr[i] << 8) * 16777619u;
	for (unsigned i = 0; i < 16; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		l->key[i] = (uint8_t)x;
	}
}

static bool simple_pairing(const struct btsim_link *l)
{
	for (unsigned side = 0; side < 2; side++)
		if (!l->end[side]->ssp_mode || l->end[side]->cfg.legacy_pin)
			return false;
	return true;
}

// A part of Simple Pairing: not for those who pair with a PIN.
static bool secure_connections(const struct btsim_link *l)
{
	return simple_pairing(l) && l->end[0]->sc_host && l->end[1]->sc_host;
}

// 7.7.24: both hosts get the new key.
static void new_key(struct btsim_link *l, uint8_t type, uint64_t now)
{
	make_key(l);
	for (unsigned side = 0; side < 2; side++)
		if (l->end[side]->cfg.key_type)
			type = l->end[side]->cfg.key_type;
	for (unsigned side = 0; side < 2; side++) {
		uint8_t m[23];
		memcpy(m, addr_across(l, side), 6);
		memcpy(m + 6, l->key, 16);
		m[22] = type;
		send_over(l, side, M_EVENT, BH_EV_LINK_KEY_NOTIFICATION, m, sizeof m, now);
	}
	l->authed = true;
}

// Simple Pairing succeeded: DHKey checks, link key, and the authentication that asked.
static void pairing_done(struct btsim_link *l, uint64_t now)
{
	bool p256 = secure_connections(l);
	uint8_t type = l->authenticated ? (p256 ? 0x08 : 0x05) : (p256 ? 0x07 : 0x04);
	if (l->end[0]->debug_mode || l->end[1]->debug_mode)
		type = 0x03; // Debug Combination Key
	pairing_complete(l, 0, ST_OK, now);
	pairing_complete(l, 1, ST_OK, now);
	new_key(l, type, now);
	auth_complete(l, ST_OK, now);
}

// ---- finding the connection ----
// This host's classic connection to another controller with that address.
static struct btsim_link *by_addr(struct btsim *s, const uint8_t addr[6], unsigned *side)
{
	for (unsigned i = 0; i < BTSIM_MAX_CONN; i++) {
		struct btsim_conn *c = &s->conn[i];
		if (!c->used || c->le || !c->link)
			continue;
		const struct btsim *o = c->link->end[!c->side];
		if (o && !memcmp(o->cfg.addr, addr, 6)) {
			*side = c->side;
			return c->link;
		}
	}
	return NULL;
}

static void addr_done(struct btsim *s, uint16_t op, uint8_t status, const uint8_t addr[6])
{
	btsim_cc(s, op, status, addr, 6);
}

// The connection a reply is about, if the security procedure waits for this host's
// reply. Answers the command either way.
static struct btsim_link *replying(struct btsim *s, uint16_t op, const uint8_t *a, uint8_t init_state,
				   uint8_t resp_state, unsigned *side)
{
	struct btsim_link *l = by_addr(s, a, side);
	if (BH_BOUND(BH_B_SIM_REPLY_ADDR, !l)) {
		addr_done(s, op, ST_UNKNOWN_CONN, a);
		return NULL;
	}
	if (!l)
		return NULL;
	if (BH_BOUND(BH_B_SIM_REPLY_STATE, l->sec != (*side == l->init ? init_state : resp_state))) {
		addr_done(s, op, ST_DISALLOWED, a);
		return NULL;
	}
	addr_done(s, op, ST_OK, a);
	return l;
}

static void wait_reply(struct btsim_link *l, uint8_t sec, uint64_t now)
{
	l->sec = sec;
	l->deadline = now + LMP_TIMEOUT;
}

// ---- authentication and link keys ----
static void authentication_requested(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.15
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	if (BH_BOUND(BH_B_SIM_AUTH_HANDLE, !c || c->le)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	if (!c)
		return;
	if (!c->link) { // scripted peers do not pair
		btsim_cs(s, op, ST_UNSUPPORTED);
		return;
	}
	struct btsim_link *l = c->link;
	// One at a time: the second one collides (Vol 2 Part C 2.5.1).
	if (BH_BOUND(BH_B_SIM_AUTH_BUSY, l->sec != SEC_IDLE)) {
		btsim_cs(s, op, ST_COLLISION);
		return;
	}
	btsim_cs(s, op, ST_OK);
	if (!l->end[!c->side])
		return; // it has left: the connection will time out
	l->init = c->side;
	wait_reply(l, SEC_KEY_INIT, s->now);
	btsim_evt(s, EV_LINK_KEY_REQUEST, addr_across(l, c->side), 6);
}

static void link_key_reply(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.10
{
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_KEY_INIT, SEC_KEY_RESP, &side);
	if (!l)
		return;
	if (side == l->init) { // now the other host is asked for its key
		memcpy(l->key, a + 6, 16);
		wait_reply(l, SEC_KEY_RESP, s->now);
		send_over(l, !side, M_EVENT, EV_LINK_KEY_REQUEST, s->cfg.addr, 6, s->now);
	} else if (BH_BOUND(BH_B_SIM_KEY_MATCH, memcmp(l->key, a + 6, 16))) {
		auth_complete(l, ST_AUTH_FAIL, s->now);
	} else {
		l->authed = true;
		auth_complete(l, ST_OK, s->now);
	}
}

static void link_key_negative(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.11
{
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_KEY_INIT, SEC_KEY_RESP, &side);
	if (!l)
		return;
	if (side != l->init) { // Vol 2 Part C 4.2.1: PIN or Key Missing
		auth_complete(l, ST_KEY_MISSING, s->now);
	} else if (simple_pairing(l)) {
		wait_reply(l, SEC_IO_INIT, s->now);
		btsim_evt(s, EV_IO_CAP_REQUEST, a, 6);
	} else {
		wait_reply(l, SEC_PIN_INIT, s->now);
		btsim_evt(s, EV_PIN_CODE_REQUEST, a, 6);
	}
}

// ---- PIN pairing ----
static void pin_reply(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.12: address, length, 16 octets
{
	if (BH_BOUND(BH_B_SIM_PIN_LEN, a[6] < 1 || a[6] > 16)) {
		addr_done(s, op, ST_INVALID, a);
		return;
	}
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_PIN_INIT, SEC_PIN_RESP, &side);
	if (!l)
		return;
	l->pin_len[side] = a[6];
	memset(l->pin[side], 0, 16);
	memcpy(l->pin[side], a + 7, a[6] <= 16 ? a[6] : 16);
	if (side == l->init) {
		wait_reply(l, SEC_PIN_RESP, s->now);
		send_over(l, !side, M_EVENT, EV_PIN_CODE_REQUEST, s->cfg.addr, 6, s->now);
	} else if (BH_BOUND(BH_B_SIM_PIN_MATCH,
			    l->pin_len[0] != l->pin_len[1] || memcmp(l->pin[0], l->pin[1], 16))) {
		auth_complete(l, ST_AUTH_FAIL, s->now);
	} else {
		new_key(l, 0x00, s->now); // Combination Key
		auth_complete(l, ST_OK, s->now);
	}
}

static void pin_negative(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.13
{
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_PIN_INIT, SEC_PIN_RESP, &side);
	// Vol 2 Part C 4.2.2: the other side refusing is Pairing Not Allowed.
	if (l)
		auth_complete(l, side == l->init ? ST_KEY_MISSING : ST_PAIRING_NOT_ALLOWED, s->now);
}

// ---- Simple Pairing ----
// 7.7.41: address, IO capability, OOB data present, authentication requirements.
static void io_response(struct btsim_link *l, unsigned from, const uint8_t *a, uint64_t now)
{
	uint8_t m[9];
	memcpy(m, l->end[from]->cfg.addr, 6);
	memcpy(m + 6, a + 6, 3);
	send_over(l, !from, M_EVENT, EV_IO_CAP_RESPONSE, m, sizeof m, now);
}

// Both sides have said what they can do. The association model is that of Vol 3 Part C
// 5.2.2.6, Tables 5.6 and 5.7: a passkey when protection against someone in the middle
// is asked for, one side has only a keyboard and the other can do something; otherwise
// numeric comparison, which is authenticated only when both can show it and say yes.
static void stage_one(struct btsim_link *l, uint64_t now)
{
	bool mitm = (l->authreq[0] | l->authreq[1]) & 1u;
	bool keyboard = l->io[0] == IO_KEYBOARD || l->io[1] == IO_KEYBOARD;
	bool passkey = mitm && keyboard && l->io[0] != IO_NONE && l->io[1] != IO_NONE;
	uint32_t value = ++l->end[0]->air->keys * 271829u % 1000000u;
	l->answered[0] = l->answered[1] = false;
	l->passkey = value;
	l->authenticated = passkey || (mitm && l->io[0] == IO_DISPLAY_YESNO && l->io[1] == IO_DISPLAY_YESNO);
	wait_reply(l, passkey ? SEC_PASSKEY : SEC_CONFIRM, now);
	for (unsigned side = 0; side < 2; side++) {
		uint8_t m[10];
		memcpy(m, addr_across(l, side), 6);
		put32(m + 6, value);
		if (!passkey) { // 7.7.42
			send_over(l, side, M_EVENT, EV_CONFIRM_REQUEST, m, sizeof m, now);
		} else if (l->io[side] == IO_KEYBOARD) { // 7.7.43
			send_over(l, side, M_EVENT, EV_PASSKEY_REQUEST, m, 6, now);
		} else { // 7.7.48; nothing is asked of this one
			l->answered[side] = true;
			send_over(l, side, M_EVENT, BH_EV_USER_PASSKEY_NOTIFICATION, m, sizeof m, now);
		}
	}
}

static void io_reply(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.29
{
	if (BH_BOUND(BH_B_SIM_IO_PARAM, a[6] > IO_NONE || a[7] > 3 || a[8] > 5)) {
		addr_done(s, op, ST_INVALID, a);
		return;
	}
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_IO_INIT, SEC_IO_RESP, &side);
	if (!l)
		return;
	l->io[side] = a[6];
	l->authreq[side] = a[8];
	io_response(l, side, a, s->now);
	if (side == l->init) { // Vol 2 Part F 4.2.7: the response, then the request
		wait_reply(l, SEC_IO_RESP, s->now);
		send_over(l, !side, M_EVENT, EV_IO_CAP_REQUEST, s->cfg.addr, 6, s->now);
	} else {
		stage_one(l, s->now);
	}
}

static void io_negative(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.36: address, reason
{
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_IO_INIT, SEC_IO_RESP, &side);
	if (!l)
		return;
	pairing_complete(l, l->init, a[6], s->now);
	if (side != l->init)
		pairing_complete(l, side, a[6], s->now);
	auth_complete(l, a[6], s->now);
}

static void confirm_reply(struct btsim *s, uint16_t op, const uint8_t *a, bool yes) // 7.1.30, 7.1.31
{
	unsigned side;
	struct btsim_link *l = replying(s, op, a, SEC_CONFIRM, SEC_CONFIRM, &side);
	if (!l)
		return;
	if (!yes) {
		pairing_failed(l, ST_AUTH_FAIL, s->now);
		return;
	}
	l->answered[side] = true;
	if (BH_BOUND(BH_B_SIM_CONFIRM_BOTH, !l->answered[!side]))
		return;
	pairing_done(l, s->now);
}

static void passkey_reply(struct btsim *s, uint16_t op, const uint8_t *a, bool yes) // 7.1.32, 7.1.33
{
	if (yes && BH_BOUND(BH_B_SIM_PASSKEY_RANGE, get32(a + 6) > 999999)) {
		addr_done(s, op, ST_INVALID, a);
		return;
	}
	unsigned side;
	struct btsim_link *l = by_addr(s, a, &side);
	// One who was only shown the passkey has nothing to say.
	if (l && l->sec == SEC_PASSKEY && BH_BOUND(BH_B_SIM_PASSKEY_KEYBOARD, l->io[side] != IO_KEYBOARD || l->answered[side])) {
		addr_done(s, op, ST_DISALLOWED, a);
		return;
	}
	l = replying(s, op, a, SEC_PASSKEY, SEC_PASSKEY, &side);
	if (!l)
		return;
	if (!yes) {
		pairing_failed(l, ST_AUTH_FAIL, s->now);
		return;
	}
	l->entered[side] = get32(a + 6);
	l->answered[side] = true;
	if (!l->answered[!side])
		return;
	// Two keyboards must type the same; otherwise what was shown.
	uint32_t want = l->io[!side] == IO_KEYBOARD ? l->entered[!side] : l->passkey;
	if (BH_BOUND(BH_B_SIM_PASSKEY_MATCH, l->entered[side] != want))
		pairing_failed(l, ST_AUTH_FAIL, s->now);
	else
		pairing_done(l, s->now);
}

// ---- classic encryption ----
static void encryption_change(struct btsim_link *l, unsigned side, uint8_t status, uint8_t on, uint64_t now) // 7.7.8
{
	uint8_t m[4] = { status };
	put16(m + 1, handle_of(l, side));
	m[3] = on;
	send_over(l, side, M_EVENT, BH_EV_ENCRYPTION_CHANGE, m, sizeof m, now);
}

static void set_encryption(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.16
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	if (BH_BOUND(BH_B_SIM_ENC_HANDLE, !c || c->le)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	if (BH_BOUND(BH_B_SIM_ENC_VALUE, a[2] > 1)) {
		btsim_cs(s, op, ST_INVALID);
		return;
	}
	if (!c)
		return;
	struct btsim_link *l = c->link;
	if (!l) {
		btsim_cs(s, op, ST_UNSUPPORTED_REMOTE);
		return;
	}
	bool on = a[2] != 0;
	if (!l->end[!c->side]) {
		btsim_cs(s, op, ST_OK);
		return;
	}
	if (BH_BOUND(BH_B_SIM_ENC_OFF, !on && secure_connections(l))) {
		btsim_cs(s, op, ST_MODE_NOT_ACCEPTABLE);
		return;
	}
	btsim_cs(s, op, ST_OK);
	// Vol 2 Part C 4.2.5: only after an authentication.
	if (BH_BOUND(BH_B_SIM_ENC_UNAUTH, !l->authed)) {
		encryption_change(l, c->side, ST_KEY_MISSING, 0, s->now);
		return;
	}
	l->encrypted = on;
	uint8_t value = on ? (secure_connections(l) ? 2 : 1) : 0; // AES-CCM or E0
	encryption_change(l, 0, ST_OK, value, s->now);
	encryption_change(l, 1, ST_OK, value, s->now);
}

static void key_size(struct btsim *s, uint16_t op, const uint8_t *a) // 7.5.7
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	uint8_t r[3] = { a[0], a[1], 0 };
	if (BH_BOUND(BH_B_SIM_KEY_SIZE_HANDLE, !c || c->le)) {
		btsim_cc(s, op, ST_UNKNOWN_CONN, r, sizeof r);
		return;
	}
	if (!c)
		return;
	struct btsim_link *l = c->link;
	if (BH_BOUND(BH_B_SIM_KEY_SIZE_PLAIN, !l || !l->encrypted)) {
		btsim_cc(s, op, ST_INSUFFICIENT, r, sizeof r);
		return;
	}
	r[2] = 16;
	for (unsigned side = 0; l && side < 2; side++)
		if (l->end[side] && l->end[side]->cfg.key_size && l->end[side]->cfg.key_size < r[2])
			r[2] = l->end[side]->cfg.key_size;
	btsim_cc(s, op, ST_OK, r, sizeof r);
}

// ---- LE encryption ----
static void drop_both(struct btsim_link *l, uint8_t reason, uint64_t now)
{
	for (unsigned side = 0; side < 2; side++)
		if (l->end[side])
			btsim_post(l->end[side], l->end[side], l->id, M_DROP, 0, &reason, 1, now + BTSIM_AIR_DELAY_NS);
	l->sec = SEC_IDLE;
	l->deadline = 0;
}

static void le_enable(struct btsim *s, uint16_t op, const uint8_t *a) // 7.8.24: handle, random, EDIV, key
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	if (BH_BOUND(BH_B_SIM_LE_ENC_HANDLE, !c || !c->le)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	if (BH_BOUND(BH_B_SIM_LE_ENC_ROLE, !c->central)) {
		btsim_cs(s, op, ST_DISALLOWED);
		return;
	}
	if (!c)
		return;
	struct btsim_link *l = c->link;
	if (!l) { // Vol 6 Part D 6.9
		btsim_cs(s, op, ST_UNSUPPORTED_REMOTE);
		return;
	}
	if (BH_BOUND(BH_B_SIM_LE_ENC_BUSY, l->sec == SEC_LTK)) {
		btsim_cs(s, op, ST_DISALLOWED);
		return;
	}
	btsim_cs(s, op, ST_OK);
	struct btsim *p = l->end[!c->side];
	if (!p)
		return;
	l->init = c->side;
	// Vol 6 Part D 6.8: a peripheral whose host cannot be asked has no key.
	if (BH_BOUND(BH_B_SIM_LTK_MASKED, !(p->le_event_mask[0] & 0x10))) {
		if (l->encrypted)
			drop_both(l, ST_KEY_MISSING, s->now);
		else
			encryption_change(l, c->side, ST_KEY_MISSING, 0, s->now);
		return;
	}
	memcpy(l->key, a + 12, 16);
	l->sec = SEC_LTK;
	l->deadline = s->now + LL_TIMEOUT;
	uint8_t m[12]; // 7.7.65.5: handle, random number, diversifier
	put16(m, handle_of(l, !c->side));
	memcpy(m + 2, a + 2, 10);
	send_over(l, !c->side, M_LE, BH_LE_EV_LONG_TERM_KEY_REQUEST, m, sizeof m, s->now);
}

// 7.8.25 and 7.8.26: handle, and the key in the first.
static void ltk_reply(struct btsim *s, uint16_t op, const uint8_t *a, const uint8_t *ltk)
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	if (BH_BOUND(BH_B_SIM_LTK_HANDLE, !c || !c->le)) {
		btsim_cc(s, op, ST_UNKNOWN_CONN, a, 2);
		return;
	}
	if (!c)
		return;
	struct btsim_link *l = c->link;
	if (BH_BOUND(BH_B_SIM_LTK_UNASKED, !l || l->sec != SEC_LTK || c->central)) {
		btsim_cc(s, op, ST_DISALLOWED, a, 2);
		return;
	}
	if (!l)
		return;
	btsim_cc(s, op, ST_OK, a, 2);
	l->sec = SEC_IDLE;
	l->deadline = 0;
	if (!l->end[!c->side])
		return;
	if (!ltk) { // Vol 6 Part B 5.1.3.1: a restart without a key ends the connection
		if (l->encrypted)
			drop_both(l, ST_KEY_MISSING, s->now);
		else
			encryption_change(l, l->init, ST_KEY_MISSING, 0, s->now);
	} else if (BH_BOUND(BH_B_SIM_LTK_MATCH, memcmp(l->key, ltk, 16))) {
		drop_both(l, ST_MIC_FAILURE, s->now);
	} else if (l->encrypted) { // 7.7.39
		for (unsigned side = 0; side < 2; side++) {
			uint8_t m[3] = { ST_OK };
			put16(m + 1, handle_of(l, side));
			send_over(l, side, M_EVENT, BH_EV_ENCRYPTION_KEY_REFRESH, m, sizeof m, s->now);
		}
	} else {
		l->encrypted = true;
		encryption_change(l, 0, ST_OK, 1, s->now);
		encryption_change(l, 1, ST_OK, 1, s->now);
	}
}

bool btsim_sec_cmd(struct btsim *s, uint16_t op, const uint8_t *a)
{
	switch (op) {
	case OP(0x01, 0x0011):
		authentication_requested(s, op, a);
		break;
	case OP(0x01, 0x0013):
		set_encryption(s, op, a);
		break;
	case BH_OP_READ_ENCRYPTION_KEY_SIZE:
		key_size(s, op, a);
		break;
	case BH_OP_LINK_KEY_REPLY:
		link_key_reply(s, op, a);
		break;
	case OP(0x01, 0x000C):
		link_key_negative(s, op, a);
		break;
	case BH_OP_PIN_CODE_REPLY:
		pin_reply(s, op, a);
		break;
	case OP(0x01, 0x000E):
		pin_negative(s, op, a);
		break;
	case OP(0x01, 0x002B):
		io_reply(s, op, a);
		break;
	case OP(0x01, 0x0034):
		io_negative(s, op, a);
		break;
	case OP(0x01, 0x002C):
		confirm_reply(s, op, a, true);
		break;
	case OP(0x01, 0x002D):
		confirm_reply(s, op, a, false);
		break;
	case BH_OP_USER_PASSKEY_REPLY:
		passkey_reply(s, op, a, true);
		break;
	case OP(0x01, 0x002F):
		passkey_reply(s, op, a, false);
		break;
	case BH_OP_LE_ENABLE_ENCRYPTION:
		le_enable(s, op, a);
		break;
	case BH_OP_LE_LTK_REPLY:
		ltk_reply(s, op, a, a + 2);
		break;
	case BH_OP_LE_LTK_NEGATIVE_REPLY:
		ltk_reply(s, op, a, NULL);
		break;
	default:
		return false;
	}
	return true;
}

// Nobody answered: LMP response timeout (Vol 2 Part C 2.4.1) or LL procedure timeout
// (Vol 6 Part B 5.2).
void btsim_sec_timeout(struct btsim_link *l, uint64_t now)
{
	uint8_t was = l->sec;
	l->sec = SEC_IDLE;
	l->deadline = 0;
	if (!l->end[0] || !l->end[1])
		return;
	if (was == SEC_LTK)
		drop_both(l, ST_LMP_TIMEOUT, now);
	else if (was == SEC_IO_INIT || was == SEC_IO_RESP || was == SEC_CONFIRM || was == SEC_PASSKEY)
		pairing_failed(l, ST_LMP_TIMEOUT, now);
	else if (was != SEC_IDLE)
		auth_complete(l, ST_LMP_TIMEOUT, now);
}
