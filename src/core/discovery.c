// Discovery: see include/bluehen/discovery.h. One command of ours is unanswered at a
// time; pump() decides the next from what is wanted and what the controller is doing.
// Section numbers are Core 6.0 Vol 4 Part E.
#include "bluehen/discovery.h"
#include "core/adv.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include <string.h>

#define SEC UINT64_C(1000000000)
#define INQUIRY_UNITS 8                  // 10.24 s, 7.1.1
#define INQUIRY_TIMEOUT (15 * SEC)       // no Inquiry Complete by then: ask again
#define NAME_TIMEOUT (20 * SEC)          // no completion by then: cancel
#define NAME_END_TIMEOUT (2 * SEC)       // no completion after a cancel: take it as over
#define RETRY (1 * SEC)                  // after a command failed
#define GIAC 0x9E8B33u                   // general inquiry access code, Assigned Numbers 2.1
#define SCAN_INTERVAL 0x0012             // 11.25 ms, 7.8.10
// the kinds of LE scan: discovery's, and the one that waits for devices to come back
enum { SCAN_NONE, SCAN_ACTIVE, SCAN_PASSIVE };
#define RSSI_NOT_AVAILABLE 127           // 7.7.65.2

// cookie: a tag, the generation and what the command was
#define TAG 0xD1000000u
enum { K_NONE, K_RANDOM, K_PARAMS, K_ENABLE, K_DISABLE, K_INQUIRY, K_INQUIRY_CANCEL, K_NAME, K_NAME_CANCEL };

bool bh_disc_active(const struct bh_disc *d) { return d->want_classic || d->want_le; }

static bool ready(const struct bh_disc *d) { return d->hci->state == BH_HCI_READY; }
static bool want_classic(const struct bh_disc *d) { return d->want_classic && d->hci->bredr; }
static bool want_le(const struct bh_disc *d) { return d->want_le && d->hci->le; }
// The scan's own address type: the temporary one while discovering, and without a public
// address there is no other.
static bool scans_from_random(const struct bh_disc *d, int scan)
{
	return scan == SCAN_ACTIVE || !d->hci->have_bdaddr;
}
static bool register_holds(const struct bh_disc *d, const uint8_t addr[6])
{
	return d->hci->random_known && !BH_BOUND(BH_B_DISC_REGISTER, memcmp(d->hci->random_addr, addr, 6) != 0);
}
static bool watching(const struct bh_disc *d) { return d->watch && !bh_disc_active(d) && d->hci->le; }

static void report(struct bh_disc *d, const struct bh_device *dev, enum bh_dev_change c)
{
	if (d->io.device)
		d->io.device(d->io.ctx, dev, c);
}

// ---- commands ----
static bool command(struct bh_disc *d, int kind, uint16_t op, const void *p, size_t n)
{
	d->busy = (uint8_t)kind;
	if (bh_hci_cmd(d->hci, op, p, n, TAG | (uint32_t)d->generation << 8 | (uint32_t)kind) == 0)
		return true;
	d->busy = K_NONE;
	d->retry_at = d->now + RETRY;
	return false;
}

// The strongest classic device heard in this discovery that has no name yet.
static struct bh_disc_entry *name_candidate(struct bh_disc *d)
{
	struct bh_disc_entry *best = NULL;
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		struct bh_disc_entry *e = &d->entries[i];
		if (!e->used || e->name_tried || !e->d.classic || e->d.name_complete || e->d.seen < d->session_start)
			continue;
		if (!best || (e->d.has_rssi && (!best->d.has_rssi || e->d.rssi > best->d.rssi)))
			best = e;
	}
	return best;
}

// Vol 6 Part B 1.3.2.2: a non-resolvable private address has its two top bits clear,
// a random part that is neither all zeros nor all ones, and differs from the public one.
static bool address_usable(const struct bh_disc *d, const uint8_t a[6])
{
	bool zeros = a[5] == 0, ones = a[5] == 0x3F;
	for (int i = 0; i < 5; i++) {
		zeros = zeros && a[i] == 0;
		ones = ones && a[i] == 0xFF;
	}
	if (BH_BOUND(BH_B_DISC_RANDOM_PART, zeros || ones))
		return false;
	return !BH_BOUND(BH_B_DISC_RANDOM_PUBLIC, d->hci->have_bdaddr && !memcmp(a, d->hci->bdaddr, 6));
}

// Takes one step. False when there is nothing to send now.
static bool step(struct bh_disc *d)
{
	// Paused, nothing is wanted: what runs is ended and nothing is started.
	bool held = BH_BOUND(BH_B_DISC_PAUSED, d->paused);
	bool classic = !held && want_classic(d), le = !held && want_le(d);
	if (d->name_pending && !d->name_ending && !classic) {
		d->name_again = held;
		return command(d, K_NAME_CANCEL, BH_OP_REMOTE_NAME_CANCEL, d->name_addr, 6);
	}
	if (d->inquiring && !classic)
		return command(d, K_INQUIRY_CANCEL, BH_OP_INQUIRY_CANCEL, NULL, 0);

	struct bh_disc_entry *unnamed = NULL;
	if (classic && !d->inquiring && !d->name_pending)
		unnamed = name_candidate(d);
	// A controller that cannot do both takes turns: after an inquiry LE has its turn.
	bool turn_over = !d->alternate || !le || d->now >= d->turn_until;
	bool inquiry_due = classic && !d->inquiring && !d->name_pending && !unnamed && turn_over;
	int scan = SCAN_NONE;
	if (le && !(d->alternate && (d->inquiring || inquiry_due)))
		scan = SCAN_ACTIVE;
	else if (!held && watching(d))
		scan = SCAN_PASSIVE;

	// A new session has a new address: a scan under the old one ends.
	bool stale = (scan == SCAN_ACTIVE && !(d->have_addr && register_holds(d, d->addr))) ||
		     (scan == SCAN_PASSIVE && d->now >= d->renew_at);
	if (d->scanning && (scan != d->params || stale)) {
		const uint8_t off[2] = { 0, 0 };
		return command(d, K_DISABLE, BH_OP_LE_SET_SCAN_ENABLE, off, 2);
	}
	if (inquiry_due) { // 7.1.1: access code, length, number of responses (0: no limit)
		const uint8_t p[5] = { (uint8_t)GIAC, (uint8_t)(GIAC >> 8), (uint8_t)(GIAC >> 16), INQUIRY_UNITS, 0 };
		return command(d, K_INQUIRY, BH_OP_INQUIRY, p, sizeof p);
	}
	if (unnamed) { // 7.1.19: address, page scan repetition mode R2, reserved, no clock offset
		uint8_t p[10] = { 0 };
		memcpy(p, unnamed->d.addr, 6);
		p[6] = 2;
		unnamed->name_tried = true;
		memcpy(d->name_addr, unnamed->d.addr, 6);
		return command(d, K_NAME, BH_OP_REMOTE_NAME_REQUEST, p, sizeof p);
	}
	if (!scan || d->scanning)
		return false;
	bool own_random = scans_from_random(d, scan);
	if (own_random) {
		const uint8_t *from = d->hci->own_static; // a passive scan sends nothing: be ourselves
		if (scan == SCAN_ACTIVE || !d->hci->have_own_static) {
			if (!d->have_addr) {
				if (d->random_asked || !d->io.random)
					return false;
				d->random_asked = true;
				d->io.random(d->io.ctx, 6); // may call bh_disc_random() before it returns
				return d->have_addr;
			}
			from = d->addr;
		}
		if (!register_holds(d, from)) {
			// a connection is being made from what is there
			if (BH_BOUND(BH_B_DISC_HELD, d->hci->random_held)) {
				d->retry_at = d->now + RETRY;
				return false;
			}
			return command(d, K_RANDOM, BH_OP_LE_SET_RANDOM_ADDRESS, from, 6);
		}
	}
	if (d->params != scan) { // 7.8.10: type, interval, window, own address type, accept all
		static const uint8_t active[7] = { 1, SCAN_INTERVAL, 0, SCAN_INTERVAL, 0, 1, 0 };
		uint8_t passive[7] = { 0,
						    (uint8_t)BH_LE_WATCH_INTERVAL,
						    (uint8_t)(BH_LE_WATCH_INTERVAL >> 8),
						    (uint8_t)BH_LE_WATCH_WINDOW,
						    (uint8_t)(BH_LE_WATCH_WINDOW >> 8),
						    own_random,
						    0 };
		d->params_sent = (uint8_t)scan;
		return command(d, K_PARAMS, BH_OP_LE_SET_SCAN_PARAMETERS, scan == SCAN_ACTIVE ? active : passive, 7);
	}
	// 7.8.11: discovery keeps duplicates, for the signal strength; the watch wants each once
	const uint8_t on[2] = { 1, scan == SCAN_PASSIVE };
	if (own_random)
		d->hci->random_scanning = true; // from now: the command is on its way
	bool sent = command(d, K_ENABLE, BH_OP_LE_SET_SCAN_ENABLE, on, 2);
	if (!sent && own_random)
		d->hci->random_scanning = false;
	return sent;
}

static struct bh_disc_entry *lookup(struct bh_disc *, const uint8_t addr[6], bool random);

static void pump(struct bh_disc *d)
{
	if (d->pumping)
		return;
	d->pumping = true;
	while (ready(d) && !d->busy && d->now >= d->retry_at && step(d))
		;
	d->pumping = false;
}

// ---- the session ----
void bh_disc_init(struct bh_disc *d, struct bh_hci *hci, const struct bh_disc_io *io)
{
	memset(d, 0, sizeof *d);
	d->hci = hci;
	d->io = *io;
}

static void wish(struct bh_disc *d, bool classic, bool le)
{
	bool was = bh_disc_active(d);
	d->want_classic = classic;
	d->want_le = le;
	if (was != bh_disc_active(d) && d->io.active)
		d->io.active(d->io.ctx, !was);
}

int bh_disc_start(struct bh_disc *d, bool classic, bool le, uint64_t now)
{
	d->now = now;
	if (!ready(d))
		return -BH_E_NODEV;
	if (!(classic && d->hci->bredr) && !(le && d->hci->le))
		return -BH_E_INVAL;
	if (!bh_disc_active(d)) { // a new discovery: new address, names asked again
		d->session_start = now;
		d->have_addr = d->random_asked = false;
		d->retry_at = d->turn_until = 0;
		for (unsigned i = 0; i < BH_DEVICES_MAX; i++)
			d->entries[i].name_tried = false;
	}
	wish(d, classic, le);
	pump(d);
	return 0;
}

void bh_disc_stop(struct bh_disc *d, uint64_t now)
{
	d->now = now;
	if (!bh_disc_active(d))
		return;
	wish(d, false, false);
	d->random_asked = false;
	d->retry_at = 0;
	pump(d);
}

void bh_disc_pause(struct bh_disc *d, bool paused, uint64_t now)
{
	d->now = now;
	if (d->paused == paused)
		return;
	d->paused = paused;
	d->retry_at = 0; // what has to end, ends now
	if (!paused)
		d->resumed_at = now;
	pump(d);
}

void bh_disc_watch(struct bh_disc *d, bool on, uint64_t now)
{
	d->now = now;
	if (d->watch == on)
		return;
	d->watch = on;
	d->retry_at = 0;
	pump(d);
}

bool bh_disc_quiet(const struct bh_disc *d) { return !d->busy && !d->inquiring && !d->scanning && !d->name_pending; }

void bh_disc_random(struct bh_disc *d, const void *buf, size_t len, uint64_t now)
{
	d->now = now;
	if (!d->random_asked)
		return;
	d->random_asked = false;
	uint8_t a[6] = { 0 };
	if (!BH_BOUND(BH_B_DISC_RANDOM_LEN, len < 6)) {
		memcpy(a, buf, 6);
		a[5] &= 0x3F;
		if (address_usable(d, a)) {
			memcpy(d->addr, a, 6);
			d->have_addr = true;
		}
	}
	if (!d->have_addr)
		d->retry_at = now + RETRY; // and ask again then
	pump(d);
}

void bh_disc_cmd_done(struct bh_disc *d, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		      uint64_t now)
{
	(void)op, (void)ret, (void)len;
	d->now = now;
	if (!d->busy || cookie != (TAG | (uint32_t)d->generation << 8 | d->busy))
		return;
	int kind = d->busy;
	d->busy = K_NONE;
	if (status < 0) { // dropped by the core; its state callback follows
		d->retry_at = now + RETRY;
		return;
	}
	bool ok = status == 0, retry = !ok;
	switch (kind) {
	case K_RANDOM:
		// the core knows what the register holds
		break;
	case K_PARAMS:
		d->params = ok ? d->params_sent : SCAN_NONE;
		break;
	case K_ENABLE:
		d->scanning = ok;
		d->renew_at = now + BH_LE_WATCH_RENEW_NS;
		if (!ok)
			d->hci->random_scanning = false;
		if (status == BH_ST_COMMAND_DISALLOWED && d->inquiring && d->params == SCAN_ACTIVE) {
			d->alternate = true;
			retry = false;
		}
		break;
	case K_DISABLE:
		d->scanning = false;
		d->hci->random_scanning = false;
		d->params = SCAN_NONE;
		retry = false;
		break;
	case K_INQUIRY:
		d->inquiring = ok;
		d->inquiry_deadline = now + INQUIRY_TIMEOUT;
		if (status == BH_ST_COMMAND_DISALLOWED && d->scanning) {
			d->alternate = true;
			d->turn_until = 0;
			retry = false;
		}
		break;
	case K_INQUIRY_CANCEL:
		d->inquiring = false;
		retry = false;
		break;
	case K_NAME:
		d->name_pending = ok;
		d->name_ending = d->name_again = false;
		d->name_deadline = now + NAME_TIMEOUT;
		retry = false;
		break;
	case K_NAME_CANCEL:
		// 7.1.20: the request is over when its completion comes, after this answer. A
		// refusal means there was nothing left to cancel.
		if (!ok) {
			d->name_pending = false;
		} else if (d->name_pending) {
			d->name_ending = true;
			d->name_deadline = now + NAME_END_TIMEOUT;
			struct bh_disc_entry *e = lookup(d, d->name_addr, false);
			if (d->name_again && e)
				e->name_tried = false;
		}
		retry = false;
		break;
	}
	if (retry)
		d->retry_at = now + RETRY;
	pump(d);
}

// The controller was reset or went away: nothing of ours runs in it any more.
static void forget(struct bh_disc *d)
{
	d->generation++;
	d->busy = K_NONE;
	d->scanning = d->inquiring = d->name_pending = d->name_ending = false;
	d->params = SCAN_NONE;
	d->retry_at = d->turn_until = 0;
}

void bh_disc_hci_state(struct bh_disc *d, enum bh_hci_state state, uint64_t now)
{
	d->now = now;
	forget(d);
	if (state == BH_HCI_READY)
		pump(d);
}

void bh_disc_reset(struct bh_disc *d)
{
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		if (d->entries[i].used) {
			report(d, &d->entries[i].d, BH_DEV_REMOVED);
			d->entries[i].used = false;
		}
	}
	wish(d, false, false);
	forget(d);
	d->paused = d->watch = false;
	d->have_addr = d->random_asked = d->alternate = false;
}

// ---- the device table ----
static struct bh_disc_entry *lookup(struct bh_disc *d, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		struct bh_disc_entry *e = &d->entries[i];
		if (e->used && e->d.random == random && !memcmp(e->d.addr, addr, 6))
			return e;
	}
	return NULL;
}

// A free slot; else the longest-unseen device that is neither bonded nor connected.
static struct bh_disc_entry *slot(struct bh_disc *d)
{
	struct bh_disc_entry *oldest = NULL;
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		struct bh_disc_entry *e = &d->entries[i];
		if (!e->used)
			return e;
		if (BH_BOUND(BH_B_DISC_KEEP, e->d.bonded || e->d.connected))
			continue;
		if (!oldest || e->d.seen < oldest->d.seen)
			oldest = e;
	}
	if (oldest) {
		report(d, &oldest->d, BH_DEV_REMOVED);
		oldest->used = false;
	}
	return oldest;
}

// The entry for this address, new if need be; NULL when the table has no room.
static struct bh_disc_entry *heard(struct bh_disc *d, const uint8_t addr[6], bool random, bool *added)
{
	struct bh_disc_entry *e = lookup(d, addr, random);
	*added = false;
	if (!e) {
		e = slot(d);
		if (BH_BOUND(BH_B_DISC_FULL, !e))
			return NULL;
		memset(e, 0, sizeof *e);
		e->used = true;
		memcpy(e->d.addr, addr, 6);
		e->d.random = random;
		*added = true;
	}
	e->d.seen = d->now;
	return e;
}

// Takes the signal strength and reports the device if there is something to say.
static void update(struct bh_disc *d, struct bh_disc_entry *e, bool added, bool changed, int rssi)
{
	if (!BH_BOUND(BH_B_DISC_RSSI_NA, rssi == RSSI_NOT_AVAILABLE)) {
		e->d.rssi = (int8_t)rssi;
		e->d.has_rssi = true;
		int diff = rssi - e->reported_rssi;
		if (!e->has_reported || !BH_BOUND(BH_B_DISC_RSSI_STEP, diff < BH_RSSI_STEP && diff > -BH_RSSI_STEP))
			changed = true;
	}
	if (!added && !changed)
		return;
	e->has_reported = e->d.has_rssi;
	e->reported_rssi = e->d.rssi;
	report(d, &e->d, added ? BH_DEV_ADDED : BH_DEV_CHANGED);
}

// One inquiry response: address, class of device, signal strength, extended response.
static void classic_heard(struct bh_disc *d, const uint8_t *addr, const uint8_t *cod, int rssi, const uint8_t *eir,
			  size_t eir_len)
{
	bool added;
	struct bh_disc_entry *e = heard(d, addr, false, &added);
	if (!e)
		return;
	uint32_t c = (uint32_t)cod[0] | (uint32_t)cod[1] << 8 | (uint32_t)cod[2] << 16;
	bool changed = !e->d.classic || !e->d.has_cod || e->d.cod != c;
	e->d.classic = e->d.has_cod = true;
	e->d.cod = c;
	if (eir)
		changed |= bh_adv_parse(&e->d, eir, eir_len) == 1;
	update(d, e, added, changed, rssi);
}

static void to_table(struct bh_disc *d, uint8_t addr_type, const uint8_t *addr, const uint8_t *data, size_t len,
		     int rssi)
{
	bool added, random = addr_type & 1;
	// Address types 1 and 3 are random ones, 0 and 2 public (identity) ones.
	uint8_t as[6];
	memcpy(as, addr, 6);
	if (d->io.identity && !d->io.identity(d->io.ctx, as, &random))
		return;
	struct bh_disc_entry *e = heard(d, as, random, &added);
	if (!e)
		return;
	bool changed = !e->d.le;
	e->d.le = true;
	changed |= bh_adv_parse(&e->d, data, len) == 1;
	update(d, e, added, changed, rssi);
}

// One advertising report: into the table while discovering, and to whoever waits for a
// device to come back. `type` (7.7.65.2): 0 ADV_IND, 1 ADV_DIRECT_IND, 2 ADV_SCAN_IND,
// 3 ADV_NONCONN_IND, 4 SCAN_RSP.
static void le_heard(struct bh_disc *d, uint8_t type, uint8_t addr_type, const uint8_t *addr, const uint8_t *data,
		     size_t len, int rssi)
{
	// What a passive scan hears is nobody's business while nobody is looking.
	bool passive = d->scanning && d->params == SCAN_PASSIVE;
	if (want_le(d) && !BH_BOUND(BH_B_DISC_PASSIVE, passive))
		to_table(d, addr_type, addr, data, len, rssi);
	if (d->io.heard && !BH_BOUND(BH_B_DISC_HEARD_PAUSED, d->paused) && !BH_BOUND(BH_B_DISC_HEARD_TYPE, type > 3))
		d->io.heard(d->io.ctx, addr, addr_type & 1, type <= 1, (int8_t)rssi);
}

// 7.7.65.2: subevent, number of reports, then per report {event type, address type,
// address (6), data length, data, RSSI} (5.2: arrayed parameters are interleaved).
static void le_reports(struct bh_disc *d, const uint8_t *p, size_t len)
{
	if (BH_BOUND(BH_B_DISC_LE_SHORT, len < 2))
		return;
	unsigned count = p[1];
	if (BH_BOUND(BH_B_DISC_LE_COUNT, count < 1 || count > 0x19))
		return;
	// The whole event is checked before any of it is used.
	size_t at = 2;
	for (unsigned i = 0; i < count; i++) {
		if (BH_BOUND(BH_B_DISC_LE_HEAD, len - at < 10))
			return;
		size_t dlen = p[at + 8];
		if (BH_BOUND(BH_B_DISC_LE_DLEN, dlen > 31) || BH_BOUND(BH_B_DISC_LE_DATA, dlen + 10 > len - at))
			return;
		at += dlen + 10;
	}
	if (BH_BOUND(BH_B_DISC_LE_TRAIL, at != len))
		return;
	at = 2;
	for (unsigned i = 0; i < count; i++) {
		size_t dlen = p[at + 8];
		le_heard(d, p[at], p[at + 1], p + at + 2, p + at + 9, dlen, (int8_t)p[at + 9 + dlen]);
		at += dlen + 10;
	}
}

void bh_disc_event(struct bh_disc *d, uint8_t code, const uint8_t *p, size_t len, uint64_t now)
{
	d->now = now;
	bool classic = want_classic(d);
	switch (code) {
	case BH_EV_INQUIRY_COMPLETE: // 7.7.1: status
		if (BH_BOUND(BH_B_DISC_COMPLETE_LEN, len < 1))
			return;
		d->inquiring = false;
		d->turn_until = now + BH_LE_TURN_NS;
		break;
	case BH_EV_INQUIRY_RESULT:        // 7.7.2
	case BH_EV_INQUIRY_RESULT_RSSI: { // 7.7.33
		// count, then {address (6), repetition mode, reserved (2 or 1), class (3),
		// clock offset (2), RSSI in the second form}: 14 bytes each
		if (BH_BOUND(BH_B_DISC_RESULT_LEN, len < 1 || len != 1 + 14u * p[0]))
			return;
		bool with_rssi = code == BH_EV_INQUIRY_RESULT_RSSI;
		for (size_t i = 0; classic && i < p[0]; i++) {
			const uint8_t *r = p + 1 + 14 * i;
			classic_heard(d, r, r + (with_rssi ? 8 : 9), with_rssi ? (int8_t)r[13] : RSSI_NOT_AVAILABLE, NULL,
				      0);
		}
		break;
	}
	case BH_EV_EXTENDED_INQUIRY_RESULT: // 7.7.38: count (1), the above, RSSI, 240 bytes
		if (BH_BOUND(BH_B_DISC_EIR_LEN, len != 255) || BH_BOUND(BH_B_DISC_EIR_COUNT, p[0] != 1))
			return;
		if (classic)
			classic_heard(d, p + 1, p + 9, (int8_t)p[14], p + 15, 240);
		break;
	case BH_EV_REMOTE_NAME_COMPLETE: { // 7.7.7: status, address, name (248)
		if (BH_BOUND(BH_B_DISC_NAME_LEN, len != 255))
			return;
		if (d->name_pending && !memcmp(p + 1, d->name_addr, 6))
			d->name_pending = d->name_ending = false;
		struct bh_disc_entry *e = lookup(d, p + 1, false);
		if (p[0] == 0 && e && e->d.classic && bh_device_set_name(&e->d, p + 7, 248, true))
			report(d, &e->d, BH_DEV_CHANGED);
		break;
	}
	case BH_EV_LE_META:
		if ((want_le(d) || watching(d)) && len >= 1 && p[0] == BH_LE_EV_ADVERTISING_REPORT)
			le_reports(d, p, len);
		return;
	default:
		return;
	}
	pump(d);
}

// ---- time ----
static bool expires(const struct bh_disc *d, const struct bh_disc_entry *e, uint64_t *at)
{
	if (!e->used || !bh_disc_active(d) || e->d.bonded || e->d.connected)
		return false;
	// Nothing is heard while paused, so nothing is missed then.
	if (BH_BOUND(BH_B_DISC_EXPIRE_PAUSED, d->paused))
		return false;
	uint64_t from = e->d.seen > d->session_start ? e->d.seen : d->session_start;
	if (d->resumed_at > from)
		from = d->resumed_at;
	*at = from + BH_DEVICE_TTL_NS + 1;
	return true;
}

void bh_disc_tick(struct bh_disc *d, uint64_t now)
{
	d->now = now;
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		uint64_t at;
		struct bh_disc_entry *e = &d->entries[i];
		if (expires(d, e, &at) && BH_BOUND(BH_B_DISC_EXPIRE, now >= at)) {
			report(d, &e->d, BH_DEV_REMOVED);
			e->used = false;
		}
	}
	if (d->inquiring && now >= d->inquiry_deadline)
		d->inquiring = false;
	if (d->name_pending && d->name_ending && now >= d->name_deadline)
		d->name_pending = d->name_ending = false;
	if (d->name_pending && !d->name_ending && now >= d->name_deadline && !d->busy && ready(d))
		command(d, K_NAME_CANCEL, BH_OP_REMOTE_NAME_CANCEL, d->name_addr, 6);
	pump(d);
}

static void earlier(uint64_t *best, uint64_t at)
{
	if (at < *best)
		*best = at;
}

uint64_t bh_disc_next(const struct bh_disc *d)
{
	uint64_t best = UINT64_MAX, at;
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++)
		if (expires(d, &d->entries[i], &at))
			earlier(&best, at);
	if (d->inquiring)
		earlier(&best, d->inquiry_deadline);
	if (d->name_pending && !d->busy)
		earlier(&best, d->name_deadline);
	// Times already reached would spin a caller while something else holds us back.
	bool running = d->scanning || d->inquiring || d->name_pending;
	if (d->retry_at > d->now && (running || ((bh_disc_active(d) || watching(d)) && !d->paused)))
		earlier(&best, d->retry_at);
	if (d->scanning && d->params == SCAN_PASSIVE && !d->busy && !d->paused && watching(d) && d->renew_at > d->now)
		earlier(&best, d->renew_at);
	if (d->alternate && d->want_classic && d->want_le && d->turn_until > d->now)
		earlier(&best, d->turn_until);
	return best;
}

// ---- for the owner ----
void bh_disc_each(struct bh_disc *d, void (*fn)(void *, const struct bh_device *), void *ctx)
{
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++)
		if (d->entries[i].used)
			fn(ctx, &d->entries[i].d);
}

struct bh_device *bh_disc_find(struct bh_disc *d, const uint8_t addr[6], bool random)
{
	struct bh_disc_entry *e = lookup(d, addr, random);
	return e ? &e->d : NULL;
}

int bh_disc_remove(struct bh_disc *d, const uint8_t addr[6], bool random)
{
	struct bh_disc_entry *e = lookup(d, addr, random);
	if (!e)
		return -BH_E_NOENT;
	report(d, &e->d, BH_DEV_REMOVED);
	e->used = false;
	return 0;
}

int bh_disc_put(struct bh_disc *d, const uint8_t addr[6], bool random, void (*edit)(void *ctx, struct bh_device *),
		void *ctx, uint64_t now)
{
	d->now = now;
	bool added;
	uint8_t a[6];
	memcpy(a, addr, 6); // it may be part of an entry that edit() changes
	struct bh_disc_entry *e = heard(d, a, random, &added);
	if (!e)
		return -BH_E_NOBUFS;
	edit(ctx, &e->d);
	memcpy(e->d.addr, a, 6);
	e->d.random = random;
	report(d, &e->d, added ? BH_DEV_ADDED : BH_DEV_CHANGED);
	return 0;
}
