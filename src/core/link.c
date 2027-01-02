// Connections: see include/bluehen/link.h. Every connection, made, coming or being ended,
// has a slot. A slot can owe the controller a command (a cancel, a disconnect, a key size
// read); pump() sends what is owed and tries again when the command queue had no room.
// Everything from the controller is hostile input. Section numbers are Core 6.0 Vol 4
// Part E.
#include "bluehen/link.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include <string.h>

// what a slot is
enum {
	L_FREE,
	L_CALLING,   // we asked for a connection
	L_ACCEPTING, // we took a call
	L_UP,        // up() was called
	L_DROPPING,  // a connection that was never reported, being ended
};
enum { OWE_NOTHING, OWE_WANTED, OWE_SENT };

// cookie: a tag, what the command was, and the slot's serial number
#define TAG 0xC1000000u
enum {
	K_SCAN = 1,
	K_CREATE,
	K_ACCEPT,
	K_REJECT,
	K_CANCEL,
	K_DISCONNECT,
	K_KEY_SIZE,
	K_ENCRYPT,
	K_LTK,
	K_UPDATE,
	K_ADDRESS
};

#define KEY_SIZE 16
#define PACKET_TYPES 0xCC18 // 7.1.5: DM1 DH1 DM3 DH3 DM5 DH5, and no EDR type ruled out
#define SCAN_INQUIRY 1      // 7.3.18
#define SCAN_PAGE 2
#define ROLE_CENTRAL 0      // 7.1.8 and 7.7.65.1
#define ROLE_PERIPHERAL 1

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static void put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static bool ready(const struct bh_links *l) { return l->hci->state == BH_HCI_READY; }

static int command(struct bh_links *l, int kind, uint16_t serial, uint16_t op, const void *p, size_t n)
{
	return bh_hci_cmd(l->hci, op, p, n, TAG | (uint32_t)kind << 16 | serial);
}

// ---- slots ----
static struct bh_link_slot *slot_new(struct bh_links *l)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (l->slots[i].state == L_FREE)
			return &l->slots[i];
	return NULL;
}

static void slot_take(struct bh_links *l, struct bh_link_slot *s, uint8_t state)
{
	memset(s, 0, sizeof *s);
	s->state = state;
	s->serial = ++l->serial;
	// the address links are made with: the controller's, or without one the owner's
	if (l->hci->have_bdaddr) {
		memcpy(s->pub.own_addr, l->hci->bdaddr, 6);
	} else if (l->hci->have_own_static) {
		memcpy(s->pub.own_addr, l->hci->own_static, 6);
		s->pub.own_random = true;
	}
}

static void slot_free(struct bh_link_slot *s) { memset(s, 0, sizeof *s); }

static struct bh_link_slot *by_handle(struct bh_links *l, uint16_t handle, bool hidden_too)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_link_slot *s = &l->slots[i];
		if ((s->state == L_UP || (hidden_too && s->state == L_DROPPING)) && s->pub.handle == handle)
			return s;
	}
	return NULL;
}

// The link that is up on the handle named in two bytes of an event.
static struct bh_link_slot *link_at(struct bh_links *l, const uint8_t *p)
{
	return by_handle(l, (uint16_t)(get16(p) & BH_ACL_HANDLE_MASK), false);
}

// A slot, in whatever state, for this device.
static struct bh_link_slot *by_addr(struct bh_links *l, enum bh_link_kind kind, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_link_slot *s = &l->slots[i];
		if (s->state != L_FREE && s->pub.kind == kind && s->pub.random == random && !memcmp(s->pub.addr, addr, 6))
			return s;
	}
	return NULL;
}

static struct bh_link_slot *calling(struct bh_links *l)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (l->slots[i].state == L_CALLING)
			return &l->slots[i];
	return NULL;
}

// The slot is done with calling: discovery may have the random address register again.
static void release(struct bh_links *l, const struct bh_link_slot *s)
{
	if (s->state == L_CALLING && s->pub.kind == BH_LE)
		l->hci->random_held = false;
}

// ---- telling the owner ----
// The slot is freed first: the callback may use it again.
static void fail(struct bh_links *l, struct bh_link_slot *s, int status)
{
	enum bh_link_kind kind = s->pub.kind;
	uint8_t addr[6];
	memcpy(addr, s->pub.addr, 6);
	release(l, s);
	slot_free(s);
	if (l->io.failed)
		l->io.failed(l->io.ctx, kind, addr, status);
}

static void end(struct bh_links *l, struct bh_link_slot *s, uint8_t reason)
{
	bool was_up = s->state == L_UP;
	struct bh_link was = s->pub;
	slot_free(s);
	if (was_up && l->io.down)
		l->io.down(l->io.ctx, &was, reason);
}

static void encrypted(struct bh_links *l, struct bh_link_slot *s, int status)
{
	if (l->io.encrypted)
		l->io.encrypted(l->io.ctx, &s->pub, status);
}

// ---- commands owed ----
static void owe_disconnect(struct bh_link_slot *s, uint8_t reason)
{
	if (s->drop != OWE_NOTHING)
		return;
	s->drop = OWE_WANTED;
	s->drop_reason = reason;
	s->deadline = 0;
}

// A link whose key, or encryption, is not to be relied on.
static void distrust(struct bh_link_slot *s)
{
	s->weak = true;
	s->keysize = OWE_NOTHING;
	s->pub.encrypted = s->pub.aes_ccm = false;
	s->pub.key_size = 0;
	owe_disconnect(s, BH_ST_AUTHENTICATION_FAILURE);
}

static void drop_send(struct bh_links *l, struct bh_link_slot *s)
{
	uint8_t p[3]; // 7.1.6: handle, reason
	put16(p, s->pub.handle);
	p[2] = s->drop_reason;
	uint16_t serial = s->serial;
	int rc = command(l, K_DISCONNECT, serial, BH_OP_DISCONNECT, p, sizeof p);
	if (s->serial != serial) // the transport broke and took the slot with it
		return;
	if (rc) {
		l->retry_at = l->now + BH_RETRY_NS;
		return;
	}
	s->drop = OWE_SENT;
	s->deadline = l->now + BH_DISCONNECT_TIMEOUT_NS;
}

static void cancel_send(struct bh_links *l, struct bh_link_slot *s)
{
	uint16_t serial = s->serial;
	int rc = s->pub.kind == BH_LE
			 ? command(l, K_CANCEL, serial, BH_OP_LE_CREATE_CONNECTION_CANCEL, NULL, 0)
			 : command(l, K_CANCEL, serial, BH_OP_CREATE_CONNECTION_CANCEL, s->pub.addr, 6);
	if (s->serial != serial)
		return;
	if (rc) {
		l->retry_at = l->now + BH_RETRY_NS;
		return;
	}
	s->cancel = OWE_SENT;
	s->deadline = l->now + BH_CANCEL_TIMEOUT_NS;
}

static void key_size_send(struct bh_links *l, struct bh_link_slot *s)
{
	uint8_t p[2];
	put16(p, s->pub.handle);
	uint16_t serial = s->serial;
	int rc = command(l, K_KEY_SIZE, serial, BH_OP_READ_ENCRYPTION_KEY_SIZE, p, sizeof p);
	if (s->serial != serial)
		return;
	if (rc) {
		l->retry_at = l->now + BH_RETRY_NS;
		return;
	}
	s->keysize = OWE_SENT;
}

static void scan_send(struct bh_links *l)
{
	uint8_t v = l->scan_want;
	int rc = command(l, K_SCAN, 0, BH_OP_WRITE_SCAN_ENABLE, &v, 1);
	if (rc) {
		l->retry_at = l->now + BH_RETRY_NS;
		return;
	}
	l->scan_busy = true;
	l->scan_sent = v;
}

static void pump(struct bh_links *l)
{
	if (l->pumping)
		return;
	l->pumping = true;
	l->retry_at = 0;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_link_slot *s = &l->slots[i];
		// no connection to cancel while the address is still being set
		if (ready(l) && s->cancel == OWE_WANTED && !BH_BOUND(BH_B_OWN_CANCEL_EARLY, s->addressing))
			cancel_send(l, s);
		if (ready(l) && s->drop == OWE_WANTED && l->now >= s->not_before)
			drop_send(l, s);
		if (ready(l) && s->keysize == OWE_WANTED)
			key_size_send(l, s);
	}
	if (ready(l) && !l->scan_busy && l->scan_want != l->scan_now && l->now >= l->scan_not_before)
		scan_send(l);
	l->pumping = false;
}

// A disconnect that was refused. A link that has to end and will not is worth a reset.
static void drop_refused(struct bh_links *l, struct bh_link_slot *s)
{
	if (BH_BOUND(BH_B_LINK_TRIES, ++s->tries >= BH_LINK_TRIES)) {
		bh_hci_lost(l->hci, l->now);
		return;
	}
	s->drop = OWE_WANTED;
	s->deadline = 0;
	s->not_before = l->now + BH_RETRY_NS;
}

// ---- the owner's requests ----
void bh_links_init(struct bh_links *l, struct bh_hci *hci, const struct bh_link_io *io)
{
	memset(l, 0, sizeof *l);
	l->hci = hci;
	l->io = *io;
}

// Core 6.0 Vol 6 Part B 1.3.2.1: the two most significant bits set, and the other 46 not
// all zeros nor all ones.
static bool static_random(const uint8_t a[6])
{
	unsigned zeros = 0, ones = 0;
	for (int i = 0; i < 6; i++) {
		uint8_t random = i == 5 ? 0x3F : 0xFF;
		zeros += !(a[i] & random);
		ones += (a[i] & random) == random;
	}
	return (a[5] & 0xC0) == 0xC0 && zeros < 6 && ones < 6;
}

int bh_link_own_address(struct bh_links *l, const uint8_t addr[6])
{
	if (addr && BH_BOUND(BH_B_OWN_STATIC, !static_random(addr)))
		return -BH_E_INVAL;
	const struct bh_link_slot *s = calling(l);
	if (s && BH_BOUND(BH_B_OWN_CHANGE_BUSY, s->pub.kind == BH_LE))
		return -BH_E_AGAIN;
	memset(l->hci->own_static, 0, sizeof l->hci->own_static);
	if (addr)
		memcpy(l->hci->own_static, addr, sizeof l->hci->own_static);
	l->hci->have_own_static = addr != NULL;
	return 0;
}

// Whether LE connections are made from the owner's static address.
static bool from_static(const struct bh_hci *h)
{
	return !BH_BOUND(BH_B_OWN_PUBLIC, h->have_bdaddr) && h->have_own_static;
}

static bool register_is_ours(const struct bh_hci *h)
{
	return h->random_known && !memcmp(h->random_addr, h->own_static, sizeof h->own_static);
}

// 7.8.12: scan interval and window, no accept list, peer type and address, own address
// type, intervals, latency, timeout, event lengths.
static int le_create_send(struct bh_links *l, uint16_t serial, const uint8_t addr[6], bool random)
{
	uint8_t p[25] = { 0 };
	put16(p, BH_LE_CONNECT_SCAN_INTERVAL);
	put16(p + 2, BH_LE_CONNECT_SCAN_WINDOW);
	p[5] = random;
	memcpy(p + 6, addr, 6);
	p[12] = from_static(l->hci);
	put16(p + 13, BH_LE_INTERVAL_MIN);
	put16(p + 15, BH_LE_INTERVAL_MAX);
	put16(p + 17, BH_LE_LATENCY);
	put16(p + 19, BH_LE_SUPERVISION);
	return command(l, K_CREATE, serial, BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
}

int bh_link_connect(struct bh_links *l, enum bh_link_kind kind, const uint8_t addr[6], bool random, uint64_t now)
{
	l->now = now;
	if (BH_BOUND(BH_B_LINK_NOTREADY, !ready(l)))
		return -BH_E_NODEV;
	if (BH_BOUND(BH_B_LINK_RADIO, !(kind == BH_LE ? l->hci->le : l->hci->bredr)))
		return -BH_E_INVAL;
	random = kind == BH_LE && random;
	if (BH_BOUND(BH_B_LINK_ONE, calling(l) != NULL))
		return -BH_E_AGAIN;
	const struct bh_link_slot *have = by_addr(l, kind, addr, random);
	if (BH_BOUND(BH_B_LINK_BEING_MADE, have && have->state == L_ACCEPTING))
		return -BH_E_AGAIN;
	if (BH_BOUND(BH_B_LINK_EXISTS, have != NULL))
		return -BH_E_EXIST;
	struct bh_link_slot *s = slot_new(l);
	if (BH_BOUND(BH_B_LINK_FULL, !s))
		return -BH_E_NOBUFS;
	uint16_t serial = (uint16_t)(l->serial + 1);
	int rc;
	bool addressing = false;
	if (kind == BH_CLASSIC) { // 7.1.5: address, packet types, repetition mode R2, reserved,
				  // no clock offset, role switch allowed
		uint8_t p[13] = { 0 };
		memcpy(p, addr, 6);
		put16(p + 6, PACKET_TYPES);
		p[8] = 2;
		p[12] = 1;
		rc = command(l, K_CREATE, serial, BH_OP_CREATE_CONNECTION, p, sizeof p);
	} else if (from_static(l->hci)) {
		// A scan under another address has the register, and it cannot be changed now.
		if (BH_BOUND(BH_B_OWN_SCANNING, l->hci->random_scanning && !register_is_ours(l->hci)))
			return -BH_E_AGAIN;
		// The address first; the connection when the controller has taken it.
		addressing = BH_BOUND(BH_B_OWN_ADDRESS_FIRST, !register_is_ours(l->hci));
		rc = addressing ? command(l, K_ADDRESS, serial, BH_OP_LE_SET_RANDOM_ADDRESS, l->hci->own_static, 6)
				: le_create_send(l, serial, addr, random);
	} else {
		rc = le_create_send(l, serial, addr, random);
	}
	if (rc)
		return rc;
	slot_take(l, s, L_CALLING);
	s->pub.kind = kind;
	s->pub.outgoing = true;
	s->pub.random = random;
	memcpy(s->pub.addr, addr, 6);
	s->deadline = now + BH_CONNECT_TIMEOUT_NS;
	s->addressing = addressing;
	if (kind == BH_LE && from_static(l->hci))
		l->hci->random_held = true;
	return 0;
}

void bh_link_cancel(struct bh_links *l, uint64_t now)
{
	l->now = now;
	struct bh_link_slot *s = calling(l);
	if (!s || s->cancel != OWE_NOTHING)
		return;
	s->cancel = OWE_WANTED;
	pump(l);
}

// 7.1.6: the reasons a host may give.
static bool reason_allowed(uint8_t r)
{
	switch (r) {
	case BH_ST_AUTHENTICATION_FAILURE:
	case BH_ST_REMOTE_USER_TERMINATED:
	case BH_ST_REMOTE_LOW_RESOURCES:
	case BH_ST_REMOTE_POWER_OFF:
	case BH_ST_UNSUPPORTED_REMOTE_FEATURE:
	case BH_ST_UNIT_KEY_PAIRING:
	case BH_ST_BAD_CONNECTION_PARAMETERS:
		return true;
	}
	return false;
}

int bh_link_disconnect(struct bh_links *l, uint16_t handle, uint8_t reason, uint64_t now)
{
	l->now = now;
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s)
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_LINK_REASON, !reason_allowed(reason)))
		return -BH_E_INVAL;
	owe_disconnect(s, reason);
	pump(l);
	return 0;
}

int bh_link_encrypt_le(struct bh_links *l, uint16_t handle, const uint8_t rand[8], uint16_t ediv,
		       const uint8_t ltk[16])
{
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s || BH_BOUND(BH_B_LINK_ENC_ENDING, s->drop != OWE_NOTHING))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_LINK_ENC_ROLE, s->pub.kind != BH_LE || !s->pub.outgoing))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_LINK_ENC_BUSY, s->encrypting))
		return -BH_E_AGAIN;
	uint8_t p[28]; // 7.8.24: handle, random number, diversifier, key
	put16(p, handle);
	memcpy(p + 2, rand, 8);
	put16(p + 10, ediv);
	memcpy(p + 12, ltk, 16);
	uint16_t serial = s->serial;
	int rc = command(l, K_ENCRYPT, serial, BH_OP_LE_ENABLE_ENCRYPTION, p, sizeof p);
	bh_wipe(p, sizeof p);
	if (!rc && s->serial == serial)
		s->encrypting = true;
	return rc;
}

int bh_link_encrypt(struct bh_links *l, uint16_t handle, uint64_t now)
{
	l->now = now;
	if (BH_BOUND(BH_B_LINK_ON_NOTREADY, !ready(l)))
		return -BH_E_NODEV;
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s || BH_BOUND(BH_B_LINK_ON_ENDING, s->drop != OWE_NOTHING))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_LINK_ON_KIND, s->pub.kind != BH_CLASSIC))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_LINK_ON_ALREADY, s->pub.encrypted))
		return -BH_E_EXIST;
	if (BH_BOUND(BH_B_LINK_ON_BUSY, s->encrypting || s->keysize != OWE_NOTHING))
		return -BH_E_AGAIN;
	uint8_t p[3]; // 7.1.16: handle, on
	put16(p, handle);
	p[2] = 1;
	uint16_t serial = s->serial;
	int rc = command(l, K_ENCRYPT, serial, BH_OP_SET_CONNECTION_ENCRYPTION, p, sizeof p);
	if (!rc && s->serial == serial)
		s->encrypting = true;
	return rc;
}

void bh_link_distrust(struct bh_links *l, uint16_t handle, uint64_t now)
{
	l->now = now;
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s)
		return;
	distrust(s);
	pump(l);
}

int bh_link_require_sc(struct bh_links *l, uint16_t handle, uint64_t now)
{
	l->now = now;
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s)
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_LINK_SC_KIND, s->pub.kind != BH_CLASSIC))
		return -BH_E_INVAL;
	s->need_sc = true;
	// on already, or on its way on: aes_ccm says which kind
	if (BH_BOUND(BH_B_LINK_SC_LATE, (s->pub.encrypted || s->keysize != OWE_NOTHING) && !s->pub.aes_ccm)) {
		distrust(s);
		pump(l);
		return -BH_E_PIPE;
	}
	return 0;
}

const struct bh_link *bh_link_classic(const struct bh_links *l, const uint8_t addr[6])
{
	const struct bh_link_slot *s = by_addr((struct bh_links *)l, BH_CLASSIC, addr, false);
	return s && !BH_BOUND(BH_B_LINK_BY_ADDR, s->state == L_DROPPING) ? &s->pub : NULL;
}

int bh_link_ltk_reply(struct bh_links *l, uint16_t handle, const uint8_t ltk[16])
{
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s || BH_BOUND(BH_B_LINK_LTK_UNASKED, !s->ltk_asked))
		return -BH_E_NOENT;
	uint8_t p[18]; // 7.8.25 and 7.8.26: handle, and the key if there is one
	put16(p, handle);
	if (ltk)
		memcpy(p + 2, ltk, 16);
	uint16_t serial = s->serial;
	int rc = command(l, K_LTK, serial, ltk ? BH_OP_LE_LTK_REPLY : BH_OP_LE_LTK_NEGATIVE_REPLY, p, ltk ? 18 : 2);
	bh_wipe(p, sizeof p);
	if (!rc && s->serial == serial)
		s->ltk_asked = false;
	return rc;
}

int bh_link_connectable(struct bh_links *l, bool connectable, bool discoverable)
{
	if (BH_BOUND(BH_B_LINK_SCAN_NOTREADY,
		     l->hci->state == BH_HCI_DOWN || l->hci->state == BH_HCI_BLOCKED ||
			     ((connectable || discoverable) && !ready(l))))
		return -BH_E_NODEV;
	l->connectable = connectable;
	l->scan_want = (uint8_t)((discoverable ? SCAN_INQUIRY : 0) | (connectable ? SCAN_PAGE : 0));
	if (ready(l) && !l->hci->bredr) // nothing to page or inquire
		l->scan_want = 0;
	l->scan_tries = 0;
	l->scan_not_before = 0;
	pump(l);
	return 0;
}

const struct bh_link *bh_link_find(const struct bh_links *l, uint16_t handle)
{
	const struct bh_link_slot *s = by_handle((struct bh_links *)l, handle, false);
	return s ? &s->pub : NULL;
}

int bh_link_update_le(struct bh_links *l, uint16_t handle, uint16_t interval_min, uint16_t interval_max,
		      uint16_t latency, uint16_t timeout)
{
	if (BH_BOUND(BH_B_LINK_UPD_NOTREADY, !ready(l)))
		return -BH_E_NODEV;
	const struct bh_link_slot *s = by_handle(l, handle, false);
	if (BH_BOUND(BH_B_LINK_UPD_UNKNOWN, !s))
		return -BH_E_NOENT;
	if (!s || BH_BOUND(BH_B_LINK_UPD_ROLE, s->pub.kind != BH_LE || !s->pub.outgoing))
		return -BH_E_INVAL;
	uint8_t p[14] = { 0 }; // handle, interval min and max, latency, timeout, CE lengths
	put16(p, handle);
	put16(p + 2, interval_min);
	put16(p + 4, interval_max);
	put16(p + 6, latency);
	put16(p + 8, timeout);
	return command(l, K_UPDATE, s->serial, BH_OP_LE_CONNECTION_UPDATE, p, sizeof p);
}

// ---- command answers ----
static void scan_done(struct bh_links *l, int status)
{
	l->scan_busy = false;
	if (status == 0) {
		l->scan_now = l->scan_sent;
		l->scan_tries = 0;
		return;
	}
	if (BH_BOUND(BH_B_LINK_SCAN_TRIES, ++l->scan_tries >= BH_LINK_TRIES)) {
		l->scan_tries = 0;
		if (BH_BOUND(BH_B_LINK_SCAN_STUCK, l->scan_now & ~l->scan_want))
			bh_hci_lost(l->hci, l->now); // it stays visible: start over
		else
			l->scan_want = l->scan_now;
		return;
	}
	l->scan_not_before = l->now + BH_RETRY_NS;
}

// A classic link whose key is not 16 bytes long, or that stopped being encrypted.
static void too_weak(struct bh_links *l, struct bh_link_slot *s)
{
	distrust(s);
	encrypted(l, s, BH_ST_INSUFFICIENT_SECURITY);
}

// 7.5.7: handle and key size follow the status.
static void key_size_done(struct bh_links *l, struct bh_link_slot *s, int status, const uint8_t *ret, size_t len)
{
	if (s->keysize != OWE_SENT)
		return;
	s->keysize = OWE_NOTHING;
	if (BH_BOUND(BH_B_KEY_STATUS, status != 0) || BH_BOUND(BH_B_KEY_RETLEN, len != 3) ||
	    len < 3 || // a mutated build may get here: never read past the answer
	    BH_BOUND(BH_B_KEY_HANDLE, (get16(ret) & BH_ACL_HANDLE_MASK) != s->pub.handle) ||
	    BH_BOUND(BH_B_KEY_SIZE, ret[2] != KEY_SIZE)) {
		too_weak(l, s);
		return;
	}
	s->pub.encrypted = true;
	s->pub.key_size = KEY_SIZE;
	encrypted(l, s, 0);
}

static void slot_done(struct bh_links *l, struct bh_link_slot *s, int kind, int status, const uint8_t *ret,
		      size_t len)
{
	switch (kind) {
	case K_ADDRESS: {
		if (s->state != L_CALLING || !s->addressing)
			break;
		s->addressing = false;
		if (BH_BOUND(BH_B_OWN_REFUSED, status != 0)) {
			fail(l, s, status);
			break;
		}
		if (BH_BOUND(BH_B_OWN_CANCELLED, s->cancel != OWE_NOTHING)) {
			fail(l, s, BH_ST_UNKNOWN_CONNECTION);
			break;
		}
		uint16_t serial = s->serial;
		int rc = le_create_send(l, serial, s->pub.addr, s->pub.random);
		// there is room, the answered command's: only a broken transport is left
		if (rc && s->serial == serial)
			fail(l, s, BH_R_RESET);
		break;
	}
	case K_CREATE:
		if (s->state == L_CALLING && status != 0)
			fail(l, s, status);
		break;
	case K_ACCEPT:
		if (s->state == L_ACCEPTING && status != 0)
			fail(l, s, status);
		break;
	case K_DISCONNECT:
		if (status != 0 && s->drop == OWE_SENT)
			drop_refused(l, s);
		break;
	case K_KEY_SIZE:
		key_size_done(l, s, status, ret, len);
		break;
	case K_ENCRYPT:
		if (status != 0 && s->encrypting) {
			s->encrypting = false;
			encrypted(l, s, status);
		}
		break;
	}
	// A cancel is answered by the connection's completion; its own answer says nothing new.
}

void bh_links_cmd_done(struct bh_links *l, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		       uint64_t now)
{
	(void)op;
	l->now = now;
	// A command dropped without an HCI status: the state callback follows and clears up.
	if (status < 0)
		return;
	if ((cookie & 0xFF000000u) == TAG) {
		int kind = (int)(cookie >> 16 & 0xFF);
		if (kind == K_SCAN)
			scan_done(l, status);
		for (unsigned i = 0; i < BH_CONN_MAX && kind != K_SCAN; i++) {
			struct bh_link_slot *s = &l->slots[i];
			if (s->state != L_FREE && !BH_BOUND(BH_B_LINK_STALE, s->serial != (cookie & 0xFFFF))) {
				slot_done(l, s, kind, status, ret, len);
				break;
			}
		}
	}
	pump(l); // any answer may have made room in the command queue
}

// ---- events ----
// Ends a connection that was not asked for, or that there is no room to keep.
static void unwanted(struct bh_links *l, uint16_t handle)
{
	struct bh_link_slot *s = slot_new(l);
	if (BH_BOUND(BH_B_LINK_UNWANTED_FULL, !s)) { // one try, with nowhere to remember it
		uint8_t p[3];
		put16(p, handle);
		p[2] = BH_ST_REMOTE_USER_TERMINATED;
		command(l, K_REJECT, 0, BH_OP_DISCONNECT, p, sizeof p);
		return;
	}
	slot_take(l, s, L_DROPPING);
	s->pub.handle = handle;
	owe_disconnect(s, BH_ST_REMOTE_USER_TERMINATED);
}

// The slot's connection came up on `handle`.
static void came_up(struct bh_links *l, struct bh_link_slot *s, uint16_t handle)
{
	s->pub.handle = handle;
	if (BH_BOUND(BH_B_LINK_CORE_FULL, !bh_hci_has_conn(l->hci, handle))) {
		// The core has no room for it: end it, and say that the connection failed.
		enum bh_link_kind kind = s->pub.kind;
		uint8_t addr[6];
		memcpy(addr, s->pub.addr, 6);
		slot_take(l, s, L_DROPPING);
		s->pub.handle = handle;
		owe_disconnect(s, BH_ST_REMOTE_LOW_RESOURCES);
		if (l->io.failed)
			l->io.failed(l->io.ctx, kind, addr, BH_ST_REJECTED_RESOURCES);
		return;
	}
	bool given_up = s->cancel != OWE_NOTHING;
	release(l, s);
	s->state = L_UP;
	s->pub.used = true;
	s->cancel = OWE_NOTHING;
	s->deadline = 0;
	uint16_t serial = s->serial;
	if (l->io.up)
		l->io.up(l->io.ctx, &s->pub);
	if (given_up && s->serial == serial) // too late to cancel: end it instead
		owe_disconnect(s, BH_ST_REMOTE_USER_TERMINATED);
}

static void refuse(struct bh_links *l, const uint8_t addr[6], uint16_t op, uint8_t reason)
{
	uint8_t p[7]; // 7.1.9 and 7.1.28: address, reason
	memcpy(p, addr, 6);
	p[6] = reason;
	command(l, K_REJECT, 0, op, p, sizeof p); // if it is lost, the controller's timer refuses
}

// 7.7.4: address, class of device, link type.
static void connection_request(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_REQ_LEN, len != 10))
		return;
	const uint8_t *addr = p;
	uint32_t cod = (uint32_t)p[6] | (uint32_t)p[7] << 8 | (uint32_t)p[8] << 16;
	uint8_t type = p[9];
	if (BH_BOUND(BH_B_LINK_REQ_TYPE, type != 1)) { // SCO (0) or eSCO (2): not yet
		if (BH_BOUND(BH_B_LINK_REQ_SYNC, type == 0 || type == 2))
			refuse(l, addr, BH_OP_REJECT_SYNC_CONNECTION, BH_ST_REJECTED_RESOURCES);
		return;
	}
	const struct bh_link_slot *have = by_addr(l, BH_CLASSIC, addr, false);
	if (BH_BOUND(BH_B_LINK_REQ_AGAIN, have && have->state == L_ACCEPTING))
		return; // answered already
	if (BH_BOUND(BH_B_LINK_REQ_HIDDEN, !l->connectable) || BH_BOUND(BH_B_LINK_REQ_HAVE, have != NULL) ||
	    BH_BOUND(BH_B_LINK_REQ_FULL, !slot_new(l))) {
		refuse(l, addr, BH_OP_REJECT_CONNECTION_REQUEST, BH_ST_REJECTED_RESOURCES);
		return;
	}
	if (BH_BOUND(BH_B_LINK_REQ_ASK, !l->io.accept || !l->io.accept(l->io.ctx, addr, cod))) {
		refuse(l, addr, BH_OP_REJECT_CONNECTION_REQUEST, BH_ST_REJECTED_ADDRESS);
		return;
	}
	struct bh_link_slot *s = slot_new(l); // accept() may have used one
	if (!s || !ready(l) || by_addr(l, BH_CLASSIC, addr, false))
		return;
	uint8_t q[7]; // 7.1.8: address, role
	memcpy(q, addr, 6);
	q[6] = ROLE_CENTRAL;
	if (command(l, K_ACCEPT, (uint16_t)(l->serial + 1), BH_OP_ACCEPT_CONNECTION_REQUEST, q, sizeof q))
		return;
	slot_take(l, s, L_ACCEPTING);
	s->pub.kind = BH_CLASSIC;
	memcpy(s->pub.addr, addr, 6);
	s->deadline = l->now + BH_CONNECT_TIMEOUT_NS;
}

// 7.7.3: status, handle (2), address (6), link type, encryption enabled.
static void connection_complete(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_CC_LEN, len != 11) || BH_BOUND(BH_B_LINK_CC_TYPE, p[9] != 1))
		return;
	uint8_t status = p[0];
	uint16_t handle = (uint16_t)(get16(p + 1) & BH_ACL_HANDLE_MASK);
	struct bh_link_slot *s = by_addr(l, BH_CLASSIC, p + 3, false);
	if (s && BH_BOUND(BH_B_LINK_CC_STATE, s->state != L_CALLING && s->state != L_ACCEPTING))
		s = NULL;
	if (status != 0) {
		if (s)
			fail(l, s, s->timed_out ? BH_R_TIMEOUT : status);
		return;
	}
	if (BH_BOUND(BH_B_LINK_CC_DUP, by_handle(l, handle, true) != NULL))
		return;
	if (BH_BOUND(BH_B_LINK_CC_UNASKED, !s)) {
		unwanted(l, handle);
		return;
	}
	if (s)
		came_up(l, s, handle);
}

// 7.7.65.1: subevent, status, handle (2), role, peer address type, peer address (6), ...
static void le_connection_complete(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_LE_LEN, len != 19))
		return;
	uint8_t status = p[1], role = p[4];
	uint16_t handle = (uint16_t)(get16(p + 2) & BH_ACL_HANDLE_MASK);
	bool random = p[5] == 1;
	const uint8_t *addr = p + 6;
	struct bh_link_slot *s = calling(l);
	if (s && BH_BOUND(BH_B_LINK_LE_RADIO, s->pub.kind != BH_LE))
		s = NULL;
	if (status != 0) { // the peer's address may be left out
		if (s)
			fail(l, s, s->timed_out ? BH_R_TIMEOUT : status);
		return;
	}
	if (BH_BOUND(BH_B_LINK_LE_DUP, by_handle(l, handle, true) != NULL))
		return;
	if (BH_BOUND(BH_B_LINK_LE_ROLE, role == ROLE_CENTRAL)) {
		if (s && !BH_BOUND(BH_B_LINK_LE_PEER, s->pub.random != random || memcmp(s->pub.addr, addr, 6))) {
			came_up(l, s, handle);
			return;
		}
	} else if (!BH_BOUND(BH_B_LINK_LE_ROLE_RANGE, role != ROLE_PERIPHERAL) &&
		   !BH_BOUND(BH_B_LINK_LE_HIDDEN, !l->connectable) &&
		   !BH_BOUND(BH_B_LINK_LE_HAVE, by_addr(l, BH_LE, addr, random) != NULL)) {
		// A central found us advertising.
		s = slot_new(l);
		if (s) {
			slot_take(l, s, L_ACCEPTING);
			s->pub.kind = BH_LE;
			s->pub.random = random;
			memcpy(s->pub.addr, addr, 6);
			came_up(l, s, handle);
			return;
		}
	}
	unwanted(l, handle);
}

// 7.7.5: status, handle (2), reason.
static void disconnection_complete(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_DISC_LEN, len != 4))
		return;
	struct bh_link_slot *s = by_handle(l, (uint16_t)(get16(p + 1) & BH_ACL_HANDLE_MASK), true);
	if (!s)
		return;
	if (BH_BOUND(BH_B_LINK_DISC_STATUS, p[0] != 0)) {
		if (s->drop == OWE_SENT)
			drop_refused(l, s);
		return;
	}
	end(l, s, p[3]);
}

// 7.7.8: status, handle (2), encryption enabled: 0 off, 1 on (E0 on BR/EDR, AES-CCM on
// LE), 2 AES-CCM on BR/EDR.
static void encryption_change(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_ENC_LEN, len != 4))
		return;
	struct bh_link_slot *s = link_at(l, p + 1);
	if (!s || BH_BOUND(BH_B_LINK_ENC_WEAK, s->weak))
		return;
	uint8_t status = p[0], on = p[3];
	s->encrypting = false;
	if (status != 0) {
		encrypted(l, s, status);
		return;
	}
	if (BH_BOUND(BH_B_LINK_ENC_VALUE, on > 2))
		return;
	if (on == 0) { // never turned off by us: an encrypted link that is not, ends
		if (BH_BOUND(BH_B_LINK_ENC_OFF, s->pub.encrypted || s->keysize != OWE_NOTHING))
			too_weak(l, s);
		return;
	}
	if (s->pub.kind == BH_LE) {
		s->pub.encrypted = s->pub.aes_ccm = true;
		encrypted(l, s, 0);
		return;
	}
	if (BH_BOUND(BH_B_LINK_NEED_SC, s->need_sc && on != 2)) {
		too_weak(l, s);
		return;
	}
	// A classic link counts as encrypted once its key size is known.
	s->pub.aes_ccm = on == 2;
	s->pub.encrypted = false;
	if (s->keysize == OWE_NOTHING)
		s->keysize = OWE_WANTED;
}

// 7.7.39: status, handle (2). For LE this is how encrypting again ends.
static void key_refresh(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_REFRESH_LEN, len != 3))
		return;
	struct bh_link_slot *s = link_at(l, p + 1);
	// A classic refresh keeps the key size; a failed one disconnects.
	if (!s || BH_BOUND(BH_B_LINK_REFRESH_KIND, s->pub.kind != BH_LE))
		return;
	// Only a link that is encrypted can have its key refreshed (7.8.24).
	if (BH_BOUND(BH_B_LINK_REFRESH_PLAIN, !s->pub.encrypted))
		return;
	s->encrypting = false;
	encrypted(l, s, p[0]);
}

// 7.7.65.5: subevent, handle (2), random number (8), diversifier (2).
static void ltk_request(struct bh_links *l, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_LINK_LTK_LEN, len != 13))
		return;
	struct bh_link_slot *s = link_at(l, p + 1);
	// Only a peripheral is asked (an LE link we did not make).
	if (!s || BH_BOUND(BH_B_LINK_LTK_ROLE, s->pub.kind != BH_LE || s->pub.outgoing))
		return;
	s->ltk_asked = true;
	if (l->io.ltk_wanted)
		l->io.ltk_wanted(l->io.ctx, &s->pub, p + 3, get16(p + 11));
	else
		bh_link_ltk_reply(l, s->pub.handle, NULL);
}

void bh_link_le_key_size(struct bh_links *l, uint16_t handle, uint8_t size)
{
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s || BH_BOUND(BH_B_LINK_SIZE_KIND, s->pub.kind != BH_LE) ||
	    BH_BOUND(BH_B_LINK_SIZE_CLEAR, !s->pub.encrypted))
		return;
	s->pub.key_size = size;
}

void bh_links_event(struct bh_links *l, uint8_t code, const uint8_t *p, size_t len, uint64_t now)
{
	l->now = now;
	// Nothing of ours is in a controller that is being initialized.
	if (!ready(l))
		return;
	switch (code) {
	case BH_EV_CONNECTION_REQUEST:
		connection_request(l, p, len);
		break;
	case BH_EV_CONNECTION_COMPLETE:
		connection_complete(l, p, len);
		break;
	case BH_EV_DISCONNECTION_COMPLETE:
		disconnection_complete(l, p, len);
		break;
	case BH_EV_ENCRYPTION_CHANGE:
		encryption_change(l, p, len);
		break;
	case BH_EV_ENCRYPTION_KEY_REFRESH:
		key_refresh(l, p, len);
		break;
	case BH_EV_LE_META:
		if (BH_BOUND(BH_B_LINK_META_SHORT, len < 1))
			return;
		if (p[0] == BH_LE_EV_CONNECTION_COMPLETE)
			le_connection_complete(l, p, len);
		else if (p[0] == BH_LE_EV_LONG_TERM_KEY_REQUEST)
			ltk_request(l, p, len);
		break;
	default:
		return;
	}
	pump(l);
}

void bh_links_acl(struct bh_links *l, uint16_t handle, uint16_t flags, const uint8_t *data, size_t len,
		  uint64_t now)
{
	l->now = now;
	struct bh_link_slot *s = by_handle(l, handle, false);
	if (!s || BH_BOUND(BH_B_LINK_ACL_WEAK, s->weak) || BH_BOUND(BH_B_LINK_ACL_BROADCAST, flags & BH_ACL_BC_MASK))
		return;
	if (l->io.acl)
		l->io.acl(l->io.ctx, &s->pub, (flags & BH_ACL_PB_MASK) != BH_ACL_PB_CONT, data, len);
}

// ---- state and time ----
void bh_links_hci_state(struct bh_links *l, enum bh_hci_state state, uint64_t now)
{
	l->now = now;
	if (state == BH_HCI_READY) {
		if (!l->hci->bredr)
			l->scan_want = 0;
		pump(l);
		return;
	}
	// A reset controller has no connections and is invisible.
	l->scan_busy = false;
	l->scan_now = l->scan_tries = 0;
	l->scan_not_before = l->retry_at = 0;
	if (BH_BOUND(BH_B_LINK_OFF_HIDES, state == BH_HCI_DOWN || state == BH_HCI_BLOCKED)) {
		l->scan_want = 0;
		l->connectable = false;
	}
	int status = state == BH_HCI_DOWN || state == BH_HCI_BLOCKED ? BH_R_OFF : BH_R_RESET;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_link_slot *s = &l->slots[i];
		if (s->state == L_CALLING || s->state == L_ACCEPTING)
			fail(l, s, status);
		else if (s->state != L_FREE)
			end(l, s, BH_ST_LOCAL_HOST_TERMINATED);
	}
}

void bh_links_tick(struct bh_links *l, uint64_t now)
{
	l->now = now;
	for (unsigned i = 0; i < BH_CONN_MAX && ready(l); i++) {
		struct bh_link_slot *s = &l->slots[i];
		if (!s->deadline || !BH_BOUND(BH_B_LINK_DEADLINE, now >= s->deadline))
			continue;
		s->deadline = 0;
		if (s->state == L_ACCEPTING) {
			fail(l, s, BH_R_TIMEOUT);
		} else if (s->state == L_CALLING && s->cancel == OWE_NOTHING) {
			s->timed_out = true;
			s->cancel = OWE_WANTED;
		} else { // no completion after a cancel or a disconnect: start over
			if (s->state == L_CALLING)
				fail(l, s, BH_R_TIMEOUT);
			bh_hci_lost(l->hci, now);
		}
	}
	pump(l);
}

// A time already reached counts: whatever it was for is still owed. Except while retry_at
// is set: then pump() has tried everything since, and a past time would spin the caller.
static bool still_due(const struct bh_links *l, uint64_t at) { return !l->retry_at || at > l->now; }

static void earlier(uint64_t *best, uint64_t at)
{
	if (at < *best)
		*best = at;
}

uint64_t bh_links_next(const struct bh_links *l)
{
	uint64_t best = UINT64_MAX;
	if (l->hci->state != BH_HCI_READY)
		return best;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_link_slot *s = &l->slots[i];
		if (s->deadline)
			earlier(&best, s->deadline);
		if (s->drop == OWE_WANTED && still_due(l, s->not_before))
			earlier(&best, s->not_before);
	}
	if (l->retry_at)
		earlier(&best, l->retry_at);
	if (!l->scan_busy && l->scan_want != l->scan_now && still_due(l, l->scan_not_before))
		earlier(&best, l->scan_not_before);
	return best;
}
