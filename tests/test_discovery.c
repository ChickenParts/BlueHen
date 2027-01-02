// Discovery against the virtual controller, with the real controller core between, and
// against hand-made events a controller could lie with.
#include "check.h"
#include "btsim.h"
#include "bluehen/discovery.h"
#include "core/adv.h"
#include "core/hci_wire.h"
#include <stdlib.h>

#define MS UINT64_C(1000000)
#define SEC UINT64_C(1000000000)

static struct bh_hci H;
static struct bh_disc D;
static struct btsim S;
static struct btsim_cfg C;
static uint64_t now;

// ---- the wire ----
#define QN 512
static struct pkt {
	bool to_host;
	size_t n;
	uint8_t b[260];
} q[QN];
static unsigned qh, qt;
static struct {
	uint16_t op;
	uint8_t n, p[32];
} sent[4000];
static int n_sent;
static uint16_t fail_op; // the harness answers this command itself with fail_status
static uint8_t fail_status;
static int fail_left;

static void push(bool to_host, const uint8_t *p, size_t n)
{
	struct pkt *e = &q[qt++ % QN];
	e->to_host = to_host;
	e->n = n;
	memcpy(e->b, p, n);
}
static int sim_out(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	push(true, h4, len);
	return 0;
}
static bool status_command(uint16_t op)
{
	return op == BH_OP_INQUIRY || op == BH_OP_REMOTE_NAME_REQUEST;
}
static int host_out(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	uint16_t op = (uint16_t)(h4[1] | h4[2] << 8);
	if (n_sent < 4000) {
		sent[n_sent].op = op;
		sent[n_sent].n = h4[3] < 32 ? h4[3] : 32;
		memcpy(sent[n_sent].p, h4 + 4, sent[n_sent].n);
		n_sent++;
	}
	if (op == fail_op && fail_left > 0) {
		fail_left--;
		uint8_t st[7] = { 4, 0x0F, 4, fail_status, 1, (uint8_t)op, (uint8_t)(op >> 8) };
		uint8_t cc[7] = { 4, 0x0E, 4, 1, (uint8_t)op, (uint8_t)(op >> 8), fail_status };
		push(true, status_command(op) ? st : cc, 7);
		return 0;
	}
	push(false, h4, len);
	return 0;
}

// ---- what the callbacks report ----
static struct {
	enum bh_dev_change change;
	struct bh_device d;
} ev[1200];
static int n_ev, n_added, n_changed, n_removed;
static int active_on, active_off;
static int random_mode; // 0: answer at once, 1: never
static int random_asked;
static uint8_t random_bytes[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };

static void on_device(void *ctx, const struct bh_device *d, enum bh_dev_change c)
{
	(void)ctx;
	n_added += c == BH_DEV_ADDED;
	n_changed += c == BH_DEV_CHANGED;
	n_removed += c == BH_DEV_REMOVED;
	if (n_ev < 1200) {
		ev[n_ev].change = c;
		ev[n_ev++].d = *d;
	}
}
static void on_active(void *ctx, bool on)
{
	(void)ctx;
	if (on)
		active_on++;
	else
		active_off++;
}
static void on_random(void *ctx, size_t len)
{
	(void)ctx;
	random_asked++;
	random_bytes[0]++;
	if (random_mode == 0 && len == 6)
		bh_disc_random(&D, random_bytes, len, now);
}

static void h_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	(void)ctx;
	bh_disc_cmd_done(&D, cookie, op, status, ret, len, now);
}
static void h_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	bh_disc_event(&D, code, p, len, now);
}
static void h_state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	bh_disc_hci_state(&D, s, now);
}

static void deliver(void)
{
	for (int guard = 0; qh != qt && guard < 5000; guard++) {
		struct pkt e = q[qh++ % QN];
		if (e.to_host)
			bh_hci_rx(&H, e.b, e.n, now);
		else
			btsim_rx(&S, e.b, e.n, now);
	}
}
static void run_for(uint64_t ns)
{
	uint64_t end = now + ns;
	for (int i = 0; i < 100000; i++) {
		deliver();
		uint64_t next = bh_disc_next(&D), a = bh_hci_next(&H), b = btsim_next(&S);
		next = a < next ? a : next;
		next = b < next ? b : next;
		if (next > end)
			break;
		if (next > now)
			now = next;
		btsim_tick(&S, now);
		bh_hci_tick(&H, now);
		bh_disc_tick(&D, now);
	}
	now = end;
	deliver();
}

static struct btsim_peer *add_peer(uint8_t id, bool classic, bool le, const char *name, int8_t rssi)
{
	struct btsim_peer *p = &C.peers[C.n_peers++];
	memset(p, 0, sizeof *p);
	uint8_t a[6] = { id, 0x22, 0x33, 0x44, 0x55, 0x66 };
	memcpy(p->addr, a, 6);
	p->classic = classic;
	p->le = le;
	p->rssi = rssi;
	p->cod = 0x240404;
	if (name)
		strncpy(p->name, name, BTSIM_NAME_LEN);
	return p;
}
static void adv_name(struct btsim_peer *p, const char *name)
{
	size_t n = strlen(name);
	p->adv[0] = (uint8_t)(n + 1);
	p->adv[1] = 0x09;
	memcpy(p->adv + 2, name, n);
	p->adv_len = (uint8_t)(n + 2);
}

// A fresh controller, brought up, with the peers already in C.
static void bring_up(void)
{
	qh = qt = 0;
	n_sent = n_ev = n_added = n_changed = n_removed = active_on = active_off = random_asked = 0;
	random_mode = 0;
	fail_op = 0;
	fail_left = 0;
	now = 1000 * SEC;
	btsim_init(&S, &C, sim_out, NULL);
	struct bh_hci_io hio = { .send = host_out, .cmd_done = h_done, .event = h_event, .state = h_state };
	bh_hci_init(&H, &hio);
	struct bh_disc_io io = { .device = on_device, .active = on_active, .random = on_random };
	bh_disc_init(&D, &H, &io);
	bh_hci_link(&H, true, now);
	deliver();
	n_sent = 0;
}
static void no_peers(void)
{
	memset(&C, 0, sizeof C);
	memcpy(C.addr, (const uint8_t[]){ 1, 2, 3, 4, 5, 6 }, 6);
}

static int count_sent(uint16_t op)
{
	int n = 0;
	for (int i = 0; i < n_sent; i++)
		n += sent[i].op == op;
	return n;
}
static int find_sent(uint16_t op, int from)
{
	for (int i = from; i < n_sent; i++)
		if (sent[i].op == op)
			return i;
	return -1;
}
static int count_scan(int enable)
{
	int n = 0;
	for (int i = 0; i < n_sent; i++)
		n += sent[i].op == BH_OP_LE_SET_SCAN_ENABLE && sent[i].p[0] == enable;
	return n;
}
static int n_devices;
static void count_dev(void *ctx, const struct bh_device *d)
{
	(void)ctx, (void)d;
	n_devices++;
}
static int devices(void)
{
	n_devices = 0;
	bh_disc_each(&D, count_dev, NULL);
	return n_devices;
}
static struct bh_device *dev(uint8_t id, bool random)
{
	uint8_t a[6] = { id, 0x22, 0x33, 0x44, 0x55, 0x66 };
	return bh_disc_find(&D, a, random);
}

static void t_both(void)
{
	no_peers();
	struct btsim_peer *p = add_peer(1, true, false, "Old Speaker", -60); // name only on request
	p = add_peer(2, false, true, NULL, -50);
	p->random = true;
	adv_name(p, "Keyboard");
	p = add_peer(3, true, true, "Headphones", -40); // one public address on both
	adv_name(p, "Headphones");
	p->rsp_len = 4;
	memcpy(p->rsp, (const uint8_t[]){ 3, 0x19, 0x41, 0x09 }, 4);
	p = add_peer(4, false, true, NULL, -70);
	p->adv_len = 3;
	memcpy(p->adv, (const uint8_t[]){ 2, 1, 6 }, 3);
	bring_up();
	CHECK(!bh_disc_active(&D) && bh_disc_next(&D) == UINT64_MAX);
	CHECK(bh_disc_start(&D, false, false, now) == -BH_E_INVAL);
	CHECK(bh_disc_start(&D, true, true, now) == 0 && bh_disc_active(&D) && active_on == 1);
	run_for(100 * MS);
	CHECK(devices() == 4 && n_added == 4);
	CHECK(dev(3, false) && dev(3, false)->classic && dev(3, false)->le);
	CHECK(dev(2, true) && !dev(2, false) && dev(2, true)->le && !dev(2, true)->classic && dev(2, true)->random);
	CHECK(!strcmp(dev(2, true)->name, "Keyboard") && dev(2, true)->rssi == -50 && dev(2, true)->has_rssi);
	CHECK(dev(3, false)->has_appearance && dev(3, false)->appearance == 0x0941); // from the scan response
	CHECK(dev(1, false)->has_cod && dev(1, false)->cod == 0x240404 && dev(1, false)->rssi == -60);
	// the inquiry: general access code, 8 units, no limit on responses
	int i = find_sent(BH_OP_INQUIRY, 0);
	CHECK(i >= 0 && !memcmp(sent[i].p, (const uint8_t[]){ 0x33, 0x8B, 0x9E, 8, 0 }, 5));
	// active scan under a random non-resolvable address, never the real one
	i = find_sent(BH_OP_LE_SET_SCAN_PARAMETERS, 0);
	CHECK(i >= 0 && !memcmp(sent[i].p, (const uint8_t[]){ 1, 0x12, 0, 0x12, 0, 1, 0 }, 7));
	i = find_sent(BH_OP_LE_SET_RANDOM_ADDRESS, 0);
	CHECK(i >= 0 && (sent[i].p[5] & 0xC0) == 0 && memcmp(sent[i].p, C.addr, 6) != 0 && sent[i].p[0] == random_bytes[0]);
	CHECK(count_sent(BH_OP_WRITE_SCAN_ENABLE) == 0);
	// no names are asked while the inquiry runs
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 0 && !dev(1, false)->name[0]);
	run_for(10300 * MS);
	CHECK(!strcmp(dev(1, false)->name, "Old Speaker") && dev(1, false)->name_complete);
	// Headphones told its name in the inquiry response, so only one device is asked
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 1);
	// and the inquiry is repeated
	run_for(25 * SEC);
	CHECK(count_sent(BH_OP_INQUIRY) >= 3 && count_sent(BH_OP_REMOTE_NAME_REQUEST) == 1);
	CHECK(count_scan(1) == 1 && count_scan(0) == 0); // scanning runs beside it
	CHECK(count_sent(BH_OP_LE_SET_RANDOM_ADDRESS) == 1 && random_asked == 1);
	CHECK(n_added == 4 && n_removed == 0);
	// stop: the inquiry is cancelled, scanning off, and nothing is reported any more
	int before = n_ev;
	int cancels = count_sent(BH_OP_INQUIRY_CANCEL), offs = count_scan(0);
	bh_disc_stop(&D, now);
	CHECK(!bh_disc_active(&D) && active_off == 1);
	deliver();
	CHECK(count_sent(BH_OP_INQUIRY_CANCEL) == cancels + 1 && count_scan(0) == offs + 1);
	CHECK(!S.scan.enabled && !S.inquiry.running);
	int quiet = n_sent;
	run_for(30 * SEC);
	CHECK(n_ev == before && n_sent == quiet && bh_disc_next(&D) == UINT64_MAX && devices() == 4);
	bh_disc_stop(&D, now); // again: nothing
	CHECK(active_off == 1);
	// a new start uses a new address
	uint8_t first = random_bytes[0];
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(100 * MS);
	CHECK(random_asked == 2 && S.random_addr[0] != first && S.scan.enabled && !S.inquiry.running);
	// changing what is wanted keeps the session
	CHECK(bh_disc_start(&D, true, false, now) == 0);
	run_for(100 * MS);
	CHECK(!S.scan.enabled && S.inquiry.running && random_asked == 2 && active_on == 2);
	CHECK(bh_disc_start(&D, true, true, now) == 0);
	run_for(100 * MS);
	CHECK(S.scan.enabled && S.inquiry.running && active_on == 2);
	// remove and reset
	int removed = n_removed;
	uint8_t a1[6] = { 1, 0x22, 0x33, 0x44, 0x55, 0x66 };
	CHECK(bh_disc_remove(&D, a1, false) == 0 && n_removed == removed + 1 && bh_disc_remove(&D, a1, false) == -BH_E_NOENT);
	int left = devices();
	bh_disc_reset(&D);
	CHECK(n_removed == removed + 1 + left && devices() == 0 && !bh_disc_active(&D) && active_off == 2);
	CHECK(bh_disc_next(&D) == UINT64_MAX);
}

static void t_names_order(void)
{
	no_peers();
	add_peer(1, true, false, "far", -80);
	add_peer(2, true, false, "near", -30);
	add_peer(3, true, false, "mid", -55);
	bring_up();
	bh_disc_start(&D, true, false, now);
	run_for(11 * SEC);
	int a = find_sent(BH_OP_REMOTE_NAME_REQUEST, 0), b = find_sent(BH_OP_REMOTE_NAME_REQUEST, a + 1),
	    c = find_sent(BH_OP_REMOTE_NAME_REQUEST, b + 1);
	CHECK(a >= 0 && b >= 0 && c >= 0 && sent[a].p[0] == 2 && sent[b].p[0] == 3 && sent[c].p[0] == 1);
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 3 && !strcmp(dev(1, false)->name, "far"));
	// a device that does not answer is asked once per discovery
	no_peers();
	add_peer(1, true, false, "x", -50);
	bring_up();
	fail_op = BH_OP_REMOTE_NAME_REQUEST;
	fail_status = 0x04;
	fail_left = 100;
	bh_disc_start(&D, true, false, now);
	run_for(35 * SEC);
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 1 && count_sent(BH_OP_INQUIRY) >= 3);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	bh_disc_start(&D, true, false, now);
	run_for(15 * SEC);
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 2);
	// a name request with no completion is given up
	no_peers();
	add_peer(1, true, false, "a", -40);
	add_peer(2, true, false, "b", -50);
	bring_up();
	bh_disc_start(&D, true, false, now);
	run_for(10250 * MS); // the first request is out
	CHECK(count_sent(BH_OP_REMOTE_NAME_REQUEST) == 1);
	S.name_req.pending = false; // the controller forgets it
	run_for(25 * SEC);
	CHECK(count_sent(BH_OP_REMOTE_NAME_CANCEL) == 1 && count_sent(BH_OP_REMOTE_NAME_REQUEST) == 2);
	// stop while a name is being asked cancels it
	no_peers();
	add_peer(1, true, false, "a", -40);
	bring_up();
	bh_disc_start(&D, true, false, now);
	run_for(10250 * MS);
	CHECK(D.name_pending);
	bh_disc_stop(&D, now);
	deliver();
	CHECK(count_sent(BH_OP_REMOTE_NAME_CANCEL) == 1);
	// an inquiry that never completes is given up and started again
	no_peers();
	bring_up();
	bh_disc_start(&D, true, false, now);
	run_for(1 * SEC);
	S.inquiry.running = false;
	run_for(20 * SEC);
	CHECK(count_sent(BH_OP_INQUIRY) == 2);
}

static void t_alternate(void)
{
	no_peers();
	add_peer(1, true, false, "c", -40);
	add_peer(2, false, true, NULL, -50);
	C.refuse_scan_during_inquiry = true;
	bring_up();
	bh_disc_start(&D, true, true, now);
	run_for(100 * MS);
	CHECK(S.inquiry.running && !S.scan.enabled && devices() == 1); // refused once
	CHECK(count_scan(1) == 1);
	run_for(10300 * MS);
	CHECK(!S.inquiry.running && S.scan.enabled && devices() == 2); // its turn
	CHECK(count_scan(1) == 2 && count_sent(BH_OP_INQUIRY) == 1);
	run_for(10300 * MS);
	CHECK(S.inquiry.running && !S.scan.enabled && count_sent(BH_OP_INQUIRY) == 2 && count_scan(0) == 1);
	run_for(41 * SEC);
	CHECK(count_sent(BH_OP_INQUIRY) >= 3 && count_scan(1) >= 3);
	// stopping during the LE turn
	run_for(100 * MS);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(!S.scan.enabled && !S.inquiry.running && bh_disc_next(&D) == UINT64_MAX);
	// the controller refuses the other way round: inquiry while a scan runs
	no_peers();
	C.refuse_scan_during_inquiry = true;
	bring_up();
	bh_disc_start(&D, false, true, now);
	run_for(100 * MS);
	CHECK(S.scan.enabled);
	bh_disc_start(&D, true, true, now);
	run_for(100 * MS);
	CHECK(S.inquiry.running && !S.scan.enabled);
	// a controller that allows both: no turns
	no_peers();
	bring_up();
	bh_disc_start(&D, true, true, now);
	run_for(45 * SEC);
	CHECK(count_scan(1) == 1 && count_scan(0) == 0 && count_sent(BH_OP_INQUIRY) >= 4);
}

static void t_failures(void)
{
	static const uint16_t ops[] = { BH_OP_INQUIRY, BH_OP_LE_SET_RANDOM_ADDRESS, BH_OP_LE_SET_SCAN_PARAMETERS,
					BH_OP_LE_SET_SCAN_ENABLE };
	for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		no_peers();
		bring_up();
		fail_op = ops[i];
		fail_status = 0x1F;
		fail_left = 1;
		bh_disc_start(&D, true, true, now);
		run_for(500 * MS);
		CHECK(count_sent(ops[i]) == 1); // not at once
		run_for(1 * SEC);
		CHECK(count_sent(ops[i]) == 2 && S.scan.enabled && S.inquiry.running);
	}
	// the controller is switched off and on: discovery goes on, devices stay
	no_peers();
	add_peer(1, false, true, NULL, -50);
	bring_up();
	bh_disc_start(&D, true, true, now);
	run_for(1 * SEC);
	bh_hci_block(&H, true, now);
	deliver();
	run_for(5 * SEC);
	CHECK(bh_disc_active(&D) && devices() == 1 && n_removed == 0);
	bh_hci_block(&H, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.inquiry.running);
	bh_disc_stop(&D, now);
	bh_hci_block(&H, true, now);
	run_for(1 * SEC);
	CHECK(bh_disc_start(&D, true, true, now) == -BH_E_NODEV && !bh_disc_active(&D));
	// a controller with one of the two radios
	bring_up();
	H.bredr = false;
	CHECK(bh_disc_start(&D, true, false, now) == -BH_E_INVAL);
	CHECK(bh_disc_start(&D, true, true, now) == 0);
	run_for(1 * SEC);
	CHECK(count_sent(BH_OP_INQUIRY) == 0 && S.scan.enabled);
	bring_up();
	H.le = false;
	CHECK(bh_disc_start(&D, false, true, now) == -BH_E_INVAL && bh_disc_start(&D, true, true, now) == 0);
	run_for(1 * SEC);
	CHECK(count_sent(BH_OP_LE_SET_RANDOM_ADDRESS) == 0 && S.inquiry.running && random_asked == 0);
}

static void t_random(void)
{
	no_peers();
	bring_up();
	random_mode = 1;
	bh_disc_start(&D, false, true, now);
	run_for(5 * SEC);
	CHECK(random_asked == 1 && count_sent(BH_OP_LE_SET_RANDOM_ADDRESS) == 0 && count_scan(1) == 0);
	bh_disc_random(&D, random_bytes, 6, now);
	deliver();
	CHECK(count_sent(BH_OP_LE_SET_RANDOM_ADDRESS) == 1 && S.scan.enabled);
	// an answer after stop, and one nobody asked for, are ignored
	bring_up();
	random_mode = 1;
	bh_disc_start(&D, false, true, now);
	bh_disc_stop(&D, now);
	bh_disc_random(&D, random_bytes, 6, now);
	run_for(1 * SEC);
	CHECK(n_sent == 0);
	// unusable answers are asked for again: too short, random part all zeros or all ones,
	// equal to the public address (Vol 6 Part B 1.3.2.2)
	static const uint8_t zeros[6] = { 0, 0, 0, 0, 0, 0xC0 }, ones[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F };
	static const uint8_t pub[6] = { 1, 2, 3, 4, 5, 6 };
	const uint8_t *bad[4] = { random_bytes, zeros, ones, pub };
	for (int i = 0; i < 4; i++) {
		bring_up();
		random_mode = 1;
		bh_disc_start(&D, false, true, now);
		uint8_t *e = malloc(i == 0 ? 5 : 6);
		memcpy(e, bad[i], i == 0 ? 5 : 6);
		bh_disc_random(&D, e, i == 0 ? 5 : 6, now);
		free(e);
		deliver();
		CHECK(n_sent == 0 && random_asked == 1);
		run_for(1500 * MS);
		CHECK(random_asked == 2 && n_sent == 0);
	}
}

// ---- pausing ----
// Nothing of discovery's runs in the controller, and it says so.
static bool idle(void)
{
	return bh_disc_quiet(&D) && !S.inquiry.running && !S.scan.enabled && !S.name_req.pending;
}
static void two_classic_one_le(void)
{
	no_peers();
	add_peer(1, true, false, "near", -30);
	add_peer(2, true, false, "far", -80);
	add_peer(3, false, true, NULL, -50);
	bring_up();
}
static int names_asked(uint8_t id)
{
	int n = 0;
	for (int i = 0; i < n_sent; i++)
		n += sent[i].op == BH_OP_REMOTE_NAME_REQUEST && sent[i].p[0] == id;
	return n;
}

static void t_pause(void)
{
	two_classic_one_le();
	bh_disc_start(&D, true, true, now);
	run_for(10250 * MS); // the inquiry is over and the first name is being asked
	CHECK(D.name_pending && S.scan.enabled && !bh_disc_quiet(&D));
	bh_disc_pause(&D, true, now);
	CHECK(!bh_disc_quiet(&D)); // its commands are not answered yet
	deliver();
	run_for(100 * MS);
	CHECK(idle() && bh_disc_next(&D) == UINT64_MAX);
	// discovery is still on for those who asked for it
	CHECK(bh_disc_active(&D) && active_on == 1 && active_off == 0 && devices() == 3 && n_removed == 0);
	int quiet = n_sent;
	bh_disc_pause(&D, true, now); // twice
	run_for(2 * BH_DEVICE_TTL_NS);
	CHECK(n_sent == quiet && idle() && devices() == 3 && n_removed == 0);
	bh_disc_pause(&D, false, now);
	CHECK(devices() == 3);
	run_for(100 * MS);
	CHECK(S.scan.enabled && active_on == 1);
	// the same address, and the name that was cut off is asked again
	CHECK(random_asked == 1 && devices() == 3 && n_removed == 0);
	run_for(25 * SEC);
	CHECK(count_sent(BH_OP_INQUIRY) >= 2 && names_asked(1) == 2 && names_asked(2) == 1);
	CHECK(!strcmp(dev(1, false)->name, "near") && !strcmp(dev(2, false)->name, "far"));
	bh_disc_pause(&D, false, now); // not paused: nothing
	run_for(30 * SEC);
	CHECK(names_asked(1) == 2 && names_asked(2) == 1);
	// what was not heard through the pause is given its full time again, and then removed
	two_classic_one_le();
	bh_disc_start(&D, false, true, now);
	run_for(1 * SEC);
	bh_disc_pause(&D, true, now);
	run_for(2 * BH_DEVICE_TTL_NS);
	C.n_peers = 0;
	S.cfg.n_peers = 0;
	bh_disc_pause(&D, false, now);
	run_for(BH_DEVICE_TTL_NS - SEC);
	CHECK(devices() == 1 && n_removed == 0);
	run_for(2 * SEC);
	CHECK(devices() == 0 && n_removed == 1);
}

static void t_pause_early(void)
{
	// paused before the first command is answered
	two_classic_one_le();
	bh_disc_start(&D, true, true, now);
	bh_disc_pause(&D, true, now);
	CHECK(!bh_disc_quiet(&D));
	run_for(1 * SEC);
	CHECK(idle() && count_sent(BH_OP_INQUIRY) == 1 && count_sent(BH_OP_INQUIRY_CANCEL) == 1 && count_scan(1) == 0);
	// paused before anything was started: nothing goes out at all
	two_classic_one_le();
	bh_disc_pause(&D, true, now);
	CHECK(bh_disc_quiet(&D));
	CHECK(bh_disc_start(&D, true, true, now) == 0 && bh_disc_active(&D) && active_on == 1);
	run_for(30 * SEC);
	CHECK(n_sent == 0 && random_asked == 0 && bh_disc_next(&D) == UINT64_MAX);
	// stopped and started while paused
	bh_disc_stop(&D, now);
	CHECK(!bh_disc_active(&D) && active_off == 1);
	CHECK(bh_disc_start(&D, false, true, now) == 0 && active_on == 2);
	run_for(1 * SEC);
	CHECK(n_sent == 0);
	bh_disc_pause(&D, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && !S.inquiry.running && random_asked == 1);
	bh_disc_pause(&D, true, now);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	int quiet = n_sent;
	bh_disc_pause(&D, false, now);
	run_for(30 * SEC);
	CHECK(n_sent == quiet && idle());
	// paused and unpaused with nothing answered in between
	two_classic_one_le();
	bh_disc_start(&D, true, true, now);
	run_for(1 * SEC);
	bh_disc_pause(&D, true, now);
	bh_disc_pause(&D, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.inquiry.running);
}

static void t_pause_reset(void)
{
	// the controller is initialized again while discovery is paused: it stays paused
	two_classic_one_le();
	bh_disc_start(&D, true, true, now);
	run_for(1 * SEC);
	bh_disc_pause(&D, true, now);
	bh_hci_lost(&H, now); // in the middle of ending things
	run_for(5 * SEC);
	CHECK(H.state == BH_HCI_READY && bh_disc_active(&D));
	CHECK(count_sent(BH_OP_INQUIRY) == 1 && count_scan(1) == 1 && idle());
	bh_disc_pause(&D, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.inquiry.running);
	// the controller went away: a pause is over with everything else
	bh_disc_pause(&D, true, now);
	bh_disc_reset(&D);
	run_for(1 * SEC);
	bh_disc_start(&D, false, true, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled);
}

// Whatever the controller refuses while things are being ended, it becomes quiet.
static void t_pause_refused(void)
{
	// the inquiry has just ended, so Inquiry Cancel fails
	two_classic_one_le();
	bh_disc_start(&D, true, false, now);
	run_for(1 * SEC);
	S.inquiry.running = false;
	bh_disc_pause(&D, true, now);
	deliver();
	CHECK(count_sent(BH_OP_INQUIRY_CANCEL) == 1 && idle());
	// the name has just arrived, or the controller forgot: Remote Name Request Cancel fails
	two_classic_one_le();
	bh_disc_start(&D, true, false, now);
	run_for(10250 * MS);
	CHECK(D.name_pending);
	S.name_req.pending = false;
	bh_disc_pause(&D, true, now);
	deliver();
	CHECK(count_sent(BH_OP_REMOTE_NAME_CANCEL) == 1 && idle());
	// a cancel is not over until the request it cancels has completed (7.1.20)
	two_classic_one_le();
	bh_disc_start(&D, true, false, now);
	run_for(10250 * MS);
	S.name_req.pending = false;
	fail_op = BH_OP_REMOTE_NAME_CANCEL; // answered "success" with no completion
	fail_status = 0;
	fail_left = 1;
	bh_disc_pause(&D, true, now);
	deliver();
	CHECK(!bh_disc_quiet(&D));
	uint8_t nmc[255] = { 0x02, 1, 0x22, 0x33, 0x44, 0x55, 0x66 };
	bh_disc_event(&D, BH_EV_REMOTE_NAME_COMPLETE, nmc, 255, now);
	CHECK(bh_disc_quiet(&D) && count_sent(BH_OP_REMOTE_NAME_CANCEL) == 1);
	// and one that never completes is given up
	two_classic_one_le();
	bh_disc_start(&D, true, false, now);
	run_for(10250 * MS);
	S.name_req.pending = false;
	fail_op = BH_OP_REMOTE_NAME_CANCEL;
	fail_status = 0;
	fail_left = 1;
	bh_disc_pause(&D, true, now);
	deliver();
	CHECK(!bh_disc_quiet(&D) && bh_disc_next(&D) != UINT64_MAX);
	run_for(3 * SEC);
	CHECK(bh_disc_quiet(&D) && count_sent(BH_OP_REMOTE_NAME_CANCEL) == 1 && bh_disc_next(&D) == UINT64_MAX);
	// scanning cannot be switched off, or on
	two_classic_one_le();
	bh_disc_start(&D, false, true, now);
	run_for(1 * SEC);
	fail_op = BH_OP_LE_SET_SCAN_ENABLE;
	fail_status = 0x1F;
	fail_left = 1;
	bh_disc_pause(&D, true, now);
	deliver();
	CHECK(bh_disc_quiet(&D));
	run_for(5 * SEC);
	CHECK(bh_disc_quiet(&D));
	static const uint16_t ops[] = { BH_OP_INQUIRY, BH_OP_LE_SET_RANDOM_ADDRESS, BH_OP_LE_SET_SCAN_PARAMETERS,
					BH_OP_LE_SET_SCAN_ENABLE };
	for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		two_classic_one_le();
		fail_op = ops[i];
		fail_status = 0x1F;
		fail_left = 100;
		bh_disc_start(&D, true, true, now);
		bh_disc_pause(&D, true, now);
		run_for(5 * SEC);
		CHECK(idle() && bh_disc_next(&D) == UINT64_MAX);
	}
}

// ---- the watch for devices that come back ----
static struct {
	uint8_t addr[6];
	bool random, connectable;
	int rssi;
} hv[256];
static int n_heard;
static bool pause_when_heard;
static void on_heard(void *ctx, const uint8_t addr[6], bool random, bool connectable, int8_t rssi)
{
	(void)ctx;
	if (n_heard < 256) {
		memcpy(hv[n_heard].addr, addr, 6);
		hv[n_heard].random = random;
		hv[n_heard].connectable = connectable;
		hv[n_heard].rssi = rssi;
	}
	n_heard++;
	if (pause_when_heard)
		bh_disc_pause(&D, true, now);
}
static int heard_from(uint8_t id)
{
	int n = 0;
	for (int i = 0; i < n_heard && i < 256; i++)
		n += hv[i].addr[0] == id && hv[i].addr[5] == 0x66;
	return n;
}
static void bring_up_listening(void)
{
	bring_up();
	const struct bh_disc_io io = { .device = on_device, .active = on_active, .random = on_random,
				       .heard = on_heard };
	bh_disc_init(&D, &H, &io);
	n_heard = 0;
	pause_when_heard = false;
}
static void two_le(void)
{
	no_peers();
	struct btsim_peer *p = add_peer(1, false, true, NULL, -50);
	p->random = true;
	adv_name(p, "Keyboard");
	add_peer(2, false, true, NULL, -60);
	add_peer(3, true, false, "classic", -40);
	bring_up_listening();
}
// The last command with this opcode had these parameters.
static bool last_params(uint16_t op, const uint8_t *p, size_t n)
{
	for (int i = n_sent - 1; i >= 0; i--)
		if (sent[i].op == op)
			return sent[i].n == n && !memcmp(sent[i].p, p, n);
	return false;
}
// 1.28 s and 11.25 ms in 0.625 ms units: passive, our public address, everyone.
static const uint8_t PASSIVE[7] = { 0, 0x00, 0x08, 0x12, 0x00, 0, 0 };
static const uint8_t ACTIVE[7] = { 1, 0x12, 0x00, 0x12, 0x00, 1, 0 };

static void t_watch(void)
{
	two_le();
	bh_disc_watch(&D, true, now);
	run_for(2 * SEC);
	CHECK(last_params(BH_OP_LE_SET_SCAN_PARAMETERS, PASSIVE, 7));
	CHECK(last_params(BH_OP_LE_SET_SCAN_ENABLE, (const uint8_t[]){ 1, 1 }, 2)); // duplicates filtered
	CHECK(S.scan.enabled && S.scan.type == 0 && S.scan.filter_dup);
	// passive sends nothing: no random address is needed, and no inquiry is made
	CHECK(random_asked == 0 && count_sent(BH_OP_LE_SET_RANDOM_ADDRESS) == 0 && count_sent(BH_OP_INQUIRY) == 0);
	CHECK(heard_from(1) == 1 && heard_from(2) == 1 && heard_from(3) == 0);
	for (int i = 0; i < n_heard; i++)
		CHECK(hv[i].connectable && hv[i].random == (hv[i].addr[0] == 1) &&
		      hv[i].rssi == (hv[i].addr[0] == 1 ? -50 : -60));
	// strangers passing by are nobody's business
	CHECK(devices() == 0 && n_ev == 0 && !bh_disc_active(&D) && active_on == 0);
	// the controller reports a device once a scan: the scan is started afresh now and then
	int commands = n_sent;
	run_for(BH_LE_WATCH_RENEW_NS - 3 * SEC);
	CHECK(n_sent == commands && heard_from(1) == 1);
	run_for(2 * SEC);
	CHECK(heard_from(1) == 2 && heard_from(2) == 2 && count_scan(0) == 1 && count_scan(1) == 2);
	run_for(10 * BH_LE_WATCH_RENEW_NS);
	CHECK(heard_from(1) >= 11 && heard_from(1) <= 13);
	bh_disc_watch(&D, true, now); // again: nothing
	deliver();
	bh_disc_watch(&D, false, now);
	run_for(1 * SEC);
	CHECK(!S.scan.enabled && bh_disc_quiet(&D) && bh_disc_next(&D) == UINT64_MAX);
	commands = n_sent;
	run_for(60 * SEC);
	CHECK(n_sent == commands);
}

static void t_watch_and_discovery(void)
{
	two_le();
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	// discovery takes over; what the passive scan still says is not for the list
	bh_disc_start(&D, true, true, now);
	const uint8_t one[] = { BH_LE_EV_ADVERTISING_REPORT, 1, 0, 0, 9, 0x22, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-45 };
	int before = n_heard;
	bh_disc_event(&D, BH_EV_LE_META, one, sizeof one, now);
	CHECK(devices() == 0 && n_heard == before + 1);
	run_for(1 * SEC);
	CHECK(last_params(BH_OP_LE_SET_SCAN_PARAMETERS, ACTIVE, 7) && S.scan.type == 1 && !S.scan.filter_dup);
	CHECK(random_asked == 1 && devices() == 3);
	// and the daemon still hears who comes back
	before = heard_from(2);
	run_for(1 * SEC);
	CHECK(heard_from(2) > before);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0 && !S.inquiry.running &&
	      last_params(BH_OP_LE_SET_SCAN_PARAMETERS, PASSIVE, 7));
	// bonded or not, a passive scan changes nothing in the table
	struct bh_device was = *dev(2, false);
	dev(2, false)->bonded = true;
	was.bonded = true;
	int events = n_ev;
	run_for(30 * SEC);
	CHECK(!memcmp(dev(2, false), &was, sizeof was) && n_ev == events);
	// any discovery takes precedence, even one that does not scan LE
	bh_disc_start(&D, true, false, now);
	before = n_heard;
	run_for(30 * SEC);
	CHECK(!S.scan.enabled && n_heard == before && S.inquiry.running);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0);
	// without a watch discovery ends with nothing running, as before
	bh_disc_watch(&D, false, now);
	bh_disc_start(&D, false, true, now);
	run_for(1 * SEC);
	bh_disc_watch(&D, true, now); // wished for during discovery: nothing changes
	int commands = n_sent;
	run_for(1 * SEC);
	CHECK(n_sent == commands && S.scan.type == 1);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0);
}

static void t_watch_paused(void)
{
	two_le();
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	bh_disc_pause(&D, true, now);
	const uint8_t one[] = { BH_LE_EV_ADVERTISING_REPORT, 1, 0, 0, 9, 0x22, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-45 };
	int before = n_heard;
	bh_disc_event(&D, BH_EV_LE_META, one, sizeof one, now); // on its way when we paused
	CHECK(n_heard == before && !bh_disc_quiet(&D));
	run_for(30 * SEC);
	CHECK(bh_disc_quiet(&D) && !S.scan.enabled && n_heard == before && bh_disc_next(&D) == UINT64_MAX);
	bh_disc_pause(&D, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0 && n_heard == before + 2);
	// pausing from within heard(), as one who wants to connect does: the scan ends
	pause_when_heard = true;
	const uint8_t two[] = { BH_LE_EV_ADVERTISING_REPORT, 2, 0, 0, 9, 0x22, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-45,
				0, 0, 8, 0x22, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-46 };
	before = n_heard;
	bh_disc_event(&D, BH_EV_LE_META, two, sizeof two, now);
	CHECK(n_heard == before + 1);
	run_for(1 * SEC);
	CHECK(bh_disc_quiet(&D) && !S.scan.enabled);
	// stopping discovery while paused leaves the watch to resume
	pause_when_heard = false;
	bh_disc_start(&D, false, true, now);
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(!S.scan.enabled);
	bh_disc_pause(&D, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0);
}

static void t_watch_controller(void)
{
	// switched off and on: the watch goes on
	two_le();
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	bh_hci_block(&H, true, now);
	run_for(5 * SEC);
	CHECK(bh_disc_next(&D) == UINT64_MAX);
	bh_hci_block(&H, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0);
	// gone: over, like discovery
	bh_disc_reset(&D);
	bh_hci_lost(&H, now);
	run_for(5 * SEC);
	CHECK(H.state == BH_HCI_READY && !S.scan.enabled);
	// asked for before the controller is there
	two_le();
	bh_hci_block(&H, true, now);
	deliver();
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	bh_hci_block(&H, false, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled);
	// a controller without LE
	two_le();
	H.le = false;
	bh_disc_watch(&D, true, now);
	run_for(30 * SEC);
	CHECK(n_sent == 0 && bh_disc_next(&D) == UINT64_MAX);
	// refused commands are tried again, later
	static const uint16_t ops[] = { BH_OP_LE_SET_SCAN_PARAMETERS, BH_OP_LE_SET_SCAN_ENABLE };
	for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		two_le();
		fail_op = ops[i];
		fail_status = 0x1F;
		fail_left = 1;
		bh_disc_watch(&D, true, now);
		run_for(500 * MS);
		CHECK(count_sent(ops[i]) == 1);
		run_for(1 * SEC);
		CHECK(count_sent(ops[i]) == 2 && S.scan.enabled);
	}
}

// What of the reports is an advertisement, and which of those can be connected to
// (7.7.65.2: 0 and 1 connectable, 2 and 3 not, 4 a scan response).
static void t_watch_reports(void)
{
	two_le();
	bh_disc_watch(&D, true, now);
	deliver();
	n_heard = 0;
	for (uint8_t type = 0; type <= 5; type++) {
		const uint8_t p[] = { BH_LE_EV_ADVERTISING_REPORT, 1, type, 1, type, 0x22, 0x33, 0x44, 0x55, 0x66, 0,
				      (uint8_t)-45 };
		bh_disc_event(&D, BH_EV_LE_META, p, sizeof p, now);
	}
	CHECK(n_heard == 4 && devices() == 0);
	for (int i = 0; i < 4; i++)
		CHECK(hv[i].addr[0] == i && hv[i].random && hv[i].connectable == (i <= 1) && hv[i].rssi == -45);
	// nothing is heard once neither a watch nor an LE discovery is wanted
	bh_disc_watch(&D, false, now);
	const uint8_t one[] = { BH_LE_EV_ADVERTISING_REPORT, 1, 0, 0, 9, 0x22, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-45 };
	bh_disc_event(&D, BH_EV_LE_META, one, sizeof one, now);
	CHECK(n_heard == 4);
	// with nobody to tell, a watch costs nothing and breaks nothing
	no_peers();
	add_peer(1, false, true, NULL, -50);
	bring_up();
	bh_disc_watch(&D, true, now);
	run_for(30 * SEC);
	CHECK(S.scan.enabled && devices() == 0);
}

// ---- events by hand ----
static void event(uint8_t code, const uint8_t *p, size_t len)
{
	uint8_t *e = malloc(len ? len : 1);
	if (len)
		memcpy(e, p, len);
	bh_disc_event(&D, code, e, len, now);
	free(e);
}
static void adv_from(uint32_t id, uint8_t atype, int8_t rssi, const uint8_t *data, uint8_t dlen)
{
	uint8_t p[64] = { BH_LE_EV_ADVERTISING_REPORT, 1, 0, atype, (uint8_t)id, (uint8_t)(id >> 8), 0x33, 0x44, 0x55, 0x66,
			  dlen };
	if (dlen)
		memcpy(p + 11, data, dlen);
	p[11 + dlen] = (uint8_t)rssi;
	event(BH_EV_LE_META, p, 12u + dlen);
}
static void listening(void)
{
	no_peers();
	bring_up();
	bh_disc_start(&D, true, true, now);
	deliver();
}
static struct bh_device *hand(uint32_t id, bool random)
{
	uint8_t a[6] = { (uint8_t)id, (uint8_t)(id >> 8), 0x33, 0x44, 0x55, 0x66 };
	return bh_disc_find(&D, a, random);
}

static void t_events(void)
{
	listening();
	// LE address types 0 and 2 are public, 1 and 3 random (7.7.65.2)
	for (uint8_t t = 0; t < 4; t++)
		adv_from(10u + t, t, -50, NULL, 0);
	CHECK(hand(10, false) && hand(11, true) && hand(12, false) && hand(13, true) && devices() == 4);
	adv_from(20, 0, -50, NULL, 0);
	adv_from(20, 1, -50, NULL, 0); // the same bytes as a random address are another device
	CHECK(devices() == 6);
	// a small signal change alone is not news
	int c = n_changed;
	adv_from(20, 0, -57, NULL, 0);
	CHECK(n_changed == c && hand(20, false)->rssi == -57);
	adv_from(20, 0, -58, NULL, 0);
	CHECK(n_changed == c + 1);
	adv_from(20, 0, -50, NULL, 0); // 8 up from what was reported
	CHECK(n_changed == c + 2);
	adv_from(20, 0, 127, NULL, 0); // not available
	CHECK(n_changed == c + 2 && hand(20, false)->rssi == -50);
	adv_from(21, 0, 127, NULL, 0);
	CHECK(hand(21, false) && !hand(21, false)->has_rssi);
	adv_from(21, 0, -90, NULL, 0); // the first signal is news
	CHECK(n_changed == c + 3);
	static const uint8_t nm[] = { 2, 0x09, 'z' };
	adv_from(20, 0, -50, nm, 3);
	CHECK(n_changed == c + 4 && !strcmp(hand(20, false)->name, "z"));
	adv_from(20, 0, -50, nm, 3);
	CHECK(n_changed == c + 4);
	// a block that overruns leaves the rest of the report usable
	static const uint8_t broken[] = { 9, 0x09, 'z' };
	adv_from(22, 0, -50, broken, 3);
	CHECK(hand(22, false) && !hand(22, false)->name[0]);
	// two reports in one event, each with its own length
	listening();
	const uint8_t two[] = { 2, 2, 0, 0, 1, 0, 0x33, 0x44, 0x55, 0x66, 3, 2, 0x09, 'a', (uint8_t)-40,
				4, 1, 2, 0, 0x33, 0x44, 0x55, 0x66, 0, (uint8_t)-41 };
	event(BH_EV_LE_META, two, sizeof two);
	CHECK(hand(1, false) && hand(2, true) && !strcmp(hand(1, false)->name, "a") && hand(2, true)->rssi == -41);
	// malformed events are dropped whole
	listening();
	for (size_t n = 0; n < sizeof two; n++)
		event(BH_EV_LE_META, two, n);
	CHECK(devices() == 0);
	uint8_t bad[sizeof two + 1];
	memcpy(bad, two, sizeof two);
	bad[sizeof two] = 0;
	event(BH_EV_LE_META, bad, sizeof bad); // a byte left over
	bad[1] = 0;
	event(BH_EV_LE_META, bad, 2); // no reports
	CHECK(devices() == 0);
	uint8_t many[2 + 26 * 10] = { 2, 26 };
	for (int i = 0; i < 26; i++)
		many[2 + 10 * i + 2] = (uint8_t)(i + 1);
	event(BH_EV_LE_META, many, sizeof many); // more than 0x19 reports
	CHECK(devices() == 0);
	many[1] = 25;
	event(BH_EV_LE_META, many, 2 + 25 * 10);
	CHECK(devices() == 25);
	listening();
	uint8_t longdata[2 + 10 + 32] = { 2, 1, 0, 0, 9, 9, 9, 9, 9, 9, 32 };
	event(BH_EV_LE_META, longdata, 11 + 32 + 1); // more than 31 bytes of data
	const uint8_t other[] = { 0x0B, 1, 0 };
	event(BH_EV_LE_META, other, 3);
	CHECK(devices() == 0);
	// inquiry results: 14 bytes each, as many as the count says
	const uint8_t r[] = { 2, 1, 0, 0x33, 0x44, 0x55, 0x66, 1, 0, 0, 0x04, 0x04, 0x24, 0, 0,
			      2, 0, 0x33, 0x44, 0x55, 0x66, 1, 0, 0, 0x08, 0x05, 0x00, 0, 0 };
	event(BH_EV_INQUIRY_RESULT, r, sizeof r);
	CHECK(devices() == 2 && hand(1, false)->cod == 0x240404 && hand(2, false)->cod == 0x000508 && !hand(1, false)->has_rssi);
	listening();
	const uint8_t rr[] = { 2, 1, 0, 0x33, 0x44, 0x55, 0x66, 1, 0, 0x04, 0x04, 0x24, 0, 0, (uint8_t)-42,
			       2, 0, 0x33, 0x44, 0x55, 0x66, 1, 0, 0x08, 0x05, 0x00, 0, 0, (uint8_t)-77 };
	event(BH_EV_INQUIRY_RESULT_RSSI, rr, sizeof rr);
	CHECK(devices() == 2 && hand(1, false)->rssi == -42 && hand(2, false)->rssi == -77 && hand(2, false)->cod == 0x000508);
	listening();
	for (size_t n = 0; n < sizeof r; n++) {
		event(BH_EV_INQUIRY_RESULT, r, n);
		event(BH_EV_INQUIRY_RESULT_RSSI, rr, n);
	}
	uint8_t over[sizeof r + 1] = { 0 };
	memcpy(over, r, sizeof r);
	event(BH_EV_INQUIRY_RESULT, over, sizeof over);
	CHECK(devices() == 0);
	// extended inquiry result: 255 bytes, one response
	uint8_t x[255] = { 1, 7, 0, 0x33, 0x44, 0x55, 0x66, 1, 0, 0x04, 0x04, 0x24, 0, 0, (uint8_t)-33, 5, 0x09, 'E', 'I', 'R', '!' };
	event(BH_EV_EXTENDED_INQUIRY_RESULT, x, 254);
	x[0] = 2;
	event(BH_EV_EXTENDED_INQUIRY_RESULT, x, 255);
	CHECK(devices() == 0);
	x[0] = 1;
	event(BH_EV_EXTENDED_INQUIRY_RESULT, x, 255);
	CHECK(hand(7, false) && !strcmp(hand(7, false)->name, "EIR!") && hand(7, false)->rssi == -33 && hand(7, false)->classic);
	// remote name: 255 bytes, for a device we know
	uint8_t nmc[255] = { 0, 7, 0, 0x33, 0x44, 0x55, 0x66, 'N', 'e', 'w' };
	event(BH_EV_REMOTE_NAME_COMPLETE, nmc, 254);
	CHECK(!strcmp(hand(7, false)->name, "EIR!"));
	event(BH_EV_REMOTE_NAME_COMPLETE, nmc, 255);
	CHECK(!strcmp(hand(7, false)->name, "New"));
	nmc[0] = 0x04;
	nmc[7] = 'X';
	event(BH_EV_REMOTE_NAME_COMPLETE, nmc, 255);
	CHECK(!strcmp(hand(7, false)->name, "New"));
	nmc[0] = 0;
	nmc[1] = 99; // nobody we know
	event(BH_EV_REMOTE_NAME_COMPLETE, nmc, 255);
	CHECK(devices() == 1);
	// inquiry complete without a status is ignored
	D.inquiring = true;
	event(BH_EV_INQUIRY_COMPLETE, x, 0);
	CHECK(D.inquiring);
	event(0x99, x, 10);
	// nothing is taken for a transport that is not wanted, or when not discovering
	listening();
	bh_disc_start(&D, true, false, now);
	adv_from(1, 0, -50, NULL, 0);
	CHECK(devices() == 0);
	bh_disc_start(&D, false, true, now);
	event(BH_EV_EXTENDED_INQUIRY_RESULT, x, 255);
	CHECK(devices() == 0);
	bh_disc_stop(&D, now);
	adv_from(1, 0, -50, NULL, 0);
	CHECK(devices() == 0);
}

static void t_table(void)
{
	listening();
	for (uint32_t i = 0; i < BH_DEVICES_MAX; i++) {
		now += MS;
		adv_from(100 + i, 0, -50, NULL, 0);
	}
	CHECK(devices() == BH_DEVICES_MAX && n_removed == 0);
	hand(100, false)->bonded = true;
	hand(101, false)->connected = true;
	now += MS;
	adv_from(9000, 0, -50, NULL, 0);
	CHECK(devices() == BH_DEVICES_MAX && n_removed == 1);
	CHECK(hand(9000, false) && hand(100, false) && hand(101, false) && !hand(102, false) && hand(103, false));
	now += MS;
	adv_from(103, 0, -50, NULL, 0); // heard again: no longer the oldest
	adv_from(9001, 0, -50, NULL, 0);
	CHECK(hand(103, false) && !hand(104, false) && n_removed == 2);
	// nothing can be replaced: the newcomer is dropped
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++)
		D.entries[i].d.bonded = true;
	adv_from(9002, 0, -50, NULL, 0);
	CHECK(!hand(9002, false) && n_removed == 2);
}

static void t_expiry(void)
{
	listening();
	adv_from(1, 0, -50, NULL, 0);
	adv_from(2, 0, -50, NULL, 0);
	hand(2, false)->bonded = true;
	run_for(BH_DEVICE_TTL_NS - SEC);
	CHECK(devices() == 2);
	adv_from(3, 0, -50, NULL, 0);
	run_for(2 * SEC);
	CHECK(!hand(1, false) && hand(2, false) && hand(3, false) && n_removed == 1);
	// not while discovery is off, and not at once when it starts again
	bh_disc_stop(&D, now);
	run_for(2 * BH_DEVICE_TTL_NS);
	CHECK(hand(3, false) && n_removed == 1);
	bh_disc_start(&D, false, true, now);
	run_for(BH_DEVICE_TTL_NS - SEC);
	CHECK(hand(3, false));
	run_for(2 * SEC);
	CHECK(!hand(3, false));
}

// The owner's devices: put into the table, changed, and an address on the air shown
// under another one.
static void edit_bonded(void *ctx, struct bh_device *d)
{
	d->bonded = *(bool *)ctx;
	d->le = true;
	d->addr[0] ^= 0xFF; // which device it is cannot be edited
	d->random = !d->random;
}
static void t_put(void)
{
	listening();
	const uint8_t a[6] = { 9, 0x00, 0x33, 0x44, 0x55, 0x66 };
	bool bonded = true;
	CHECK(bh_disc_put(&D, a, true, edit_bonded, &bonded, now) == 0);
	CHECK(devices() == 1 && n_added == 1 && hand(9, true) && hand(9, true)->bonded && hand(9, true)->le);
	CHECK(bh_disc_put(&D, a, true, edit_bonded, &bonded, now) == 0); // told again, even if nothing differs
	CHECK(devices() == 1 && n_added == 1 && n_changed == 1);
	run_for(BH_DEVICE_TTL_NS + SEC);
	CHECK(hand(9, true)); // bonded: it stays
	bonded = false;
	CHECK(bh_disc_put(&D, a, true, edit_bonded, &bonded, now) == 0);
	run_for(BH_DEVICE_TTL_NS - SEC);
	CHECK(hand(9, true)); // from now on it ages, not from when it was last heard
	run_for(2 * SEC);
	CHECK(!hand(9, true));
	for (uint32_t i = 0; i < BH_DEVICES_MAX; i++)
		adv_from(100 + i, 0, -50, NULL, 0);
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++)
		D.entries[i].d.bonded = true;
	CHECK(bh_disc_put(&D, a, true, edit_bonded, &bonded, now) == -BH_E_NOBUFS);
}

static uint8_t shown_as[6] = { 0x77, 0x22, 0x33, 0x44, 0x55, 0x66 };
static bool on_identity(void *ctx, uint8_t addr[6], bool *random)
{
	(void)ctx;
	if (addr[0] == 2)
		return false; // not known yet: not shown
	if (addr[0] == 1) {
		memcpy(addr, shown_as, 6);
		*random = false;
	}
	return true;
}
static void t_identity(void)
{
	two_le();
	const struct bh_disc_io io = { .device = on_device, .random = on_random, .heard = on_heard,
				       .identity = on_identity };
	bh_disc_init(&D, &H, &io);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(SEC);
	struct bh_device *d = bh_disc_find(&D, shown_as, false);
	CHECK(d && !strcmp(d->name, "Keyboard"));
	const uint8_t one[6] = { 1, 0x22, 0x33, 0x44, 0x55, 0x66 }, two[6] = { 2, 0x22, 0x33, 0x44, 0x55, 0x66 };
	CHECK(!bh_disc_find(&D, one, true) && !bh_disc_find(&D, two, false));
	// whoever waits for a device hears the address that is on the air
	CHECK(heard_from(1) && heard_from(2) && !heard_from(0x77));
}

int main(void)
{
	t_both();
	t_names_order();
	t_alternate();
	t_failures();
	t_random();
	t_pause();
	t_pause_early();
	t_pause_reset();
	t_pause_refused();
	t_watch();
	t_watch_and_discovery();
	t_watch_paused();
	t_watch_controller();
	t_watch_reports();
	t_events();
	t_table();
	t_expiry();
	t_put();
	t_identity();
	return check_done();
}
