// A controller has one random address register (Core 6.0 Vol 4 Part E 7.8.4). Discovery
// puts its temporary address there to scan under, and a controller without a public
// address connects from the owner's static one. Discovery and connections on one
// controller core, against btsim: every command is looked at as it reaches the
// controller, so that neither can ever connect or scan with the other's address. Time is
// made up: nothing here waits.
#include "check.h"
#include "air.h"
#include "bluehen/discovery.h"
#include "bluehen/link.h"
#include "core/hci_wire.h"

#define MS UINT64_C(1000000)
#define SEC (1000 * MS)
#define OP_SET_RANDOM BH_OP_LE_SET_RANDOM_ADDRESS
#define OP_SCAN_PARAMS BH_OP_LE_SET_SCAN_PARAMETERS
#define OP_SCAN BH_OP_LE_SET_SCAN_ENABLE
#define OP_CREATE BH_OP_LE_CREATE_CONNECTION

static struct bh_hci H;
static struct bh_links L;
static struct bh_disc D;
static struct btsim S, P; // ours, and another controller that only advertises
static struct btsim_cfg C;
static struct btsim_air air;
static uint64_t now = 1000 * SEC;

static const uint8_t STATIC[6] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0xD6 };
static const uint8_t PUBLIC[6] = { 1, 2, 3, 4, 5, 6 };
static const uint8_t PEER[6] = { 7, 0x22, 0x33, 0x44, 0x55, 0x66 };     // a scripted LE peer
static const uint8_t NOBODY[6] = { 9, 0x22, 0x33, 0x44, 0x55, 0x66 };   // never there
static const uint8_t TEMP[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x26 };  // what random() gives
static uint8_t temp[6];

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
} sent[2000];
static int n_sent;
static uint16_t fail_op; // the harness answers this command itself
static uint8_t fail_status;
static int fail_left;
// what must never happen
static int changed_while_used, connected_from_other, scanned_as_ourselves, refused;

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
	if (len >= 7 && h4[1] == BH_EV_COMMAND_COMPLETE && h4[6])
		refused++;
	if (len >= 7 && h4[1] == BH_EV_COMMAND_STATUS && h4[3])
		refused++;
	push(true, h4, len);
	return 0;
}
static int nowhere(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx, (void)h4, (void)len;
	return 0;
}
static int host_out(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	uint16_t op = (uint16_t)(h4[1] | h4[2] << 8);
	if (h4[0] == BH_H4_COMMAND && n_sent < 2000) {
		sent[n_sent].op = op;
		sent[n_sent].n = h4[3] < 32 ? h4[3] : 32;
		memcpy(sent[n_sent].p, h4 + 4, sent[n_sent].n);
		n_sent++;
	}
	bool scan_off = op == OP_SCAN && !h4[4]; // never refused: the scan would go on unknown to us
	if (h4[0] == BH_H4_COMMAND && op == fail_op && fail_left > 0 && !scan_off) {
		fail_left--;
		uint8_t st[7] = { 4, 0x0F, 4, fail_status, 1, (uint8_t)op, (uint8_t)(op >> 8) };
		uint8_t cc[7] = { 4, 0x0E, 4, 1, (uint8_t)op, (uint8_t)(op >> 8), fail_status };
		push(true, op == OP_CREATE ? st : cc, 7);
		return 0;
	}
	push(false, h4, len);
	return 0;
}
static bool ours(const uint8_t *a) { return !memcmp(a, STATIC, 6); }
static void look(const uint8_t *h4)
{
	if (h4[0] != BH_H4_COMMAND)
		return;
	uint16_t op = (uint16_t)(h4[1] | h4[2] << 8);
	// 7.8.4: not to be asked while scanning or initiating. (With a public address nothing
	// depends on the register while connecting: discovery is refused, and asks again.)
	if (op == OP_SET_RANDOM && (S.scan.enabled || (S.creating.pending && S.cfg.no_public_addr)))
		changed_while_used++;
	// from the public address, or from the static one
	if (op == OP_CREATE && h4[4 + 12] && !(S.random_set && ours(S.random_addr)))
		connected_from_other++;
	if (op == OP_SCAN && h4[4] && S.scan.type == 1 && (S.scan.own_type != 1 || ours(S.random_addr)))
		scanned_as_ourselves++;
}
static void deliver(void)
{
	for (int guard = 0; qh != qt && guard < 5000; guard++) {
		struct pkt e = q[qh++ % QN];
		if (e.to_host) {
			bh_hci_rx(&H, e.b, e.n, now);
		} else {
			look(e.b);
			btsim_rx(&S, e.b, e.n, now);
		}
		// an active scan sends scan requests for as long as it runs
		if (S.scan.enabled && S.scan.type == 1 && (S.scan.own_type != 1 || ours(S.random_addr)))
			scanned_as_ourselves++;
	}
}
static void run_for(uint64_t ns)
{
	uint64_t end = now + ns;
	int i = 0;
	for (; i < 100000; i++) {
		deliver();
		uint64_t next = bh_disc_next(&D);
		const uint64_t others[] = { bh_hci_next(&H), bh_links_next(&L), btsim_next(&S), btsim_next(&P) };
		for (unsigned k = 0; k < 4; k++)
			if (others[k] < next)
				next = others[k];
		if (next > end)
			break;
		if (next > now)
			now = next;
		btsim_tick(&S, now);
		btsim_tick(&P, now);
		bh_hci_tick(&H, now);
		bh_links_tick(&L, now);
		bh_disc_tick(&D, now);
	}
	CHECK(i < 100000);
	now = end;
	btsim_tick(&S, now);
	btsim_tick(&P, now);
	deliver();
}

// ---- callbacks ----
static struct bh_link up_link;
static int n_up, n_failed, n_down, last_status, n_heard_p;
static void on_up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	up_link = *l;
	n_up++;
}
static void on_failed(void *ctx, enum bh_link_kind kind, const uint8_t addr[6], int status)
{
	(void)ctx, (void)kind, (void)addr;
	last_status = status;
	n_failed++;
}
static void on_down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	(void)ctx, (void)l, (void)reason;
	n_down++;
}
static void on_random(void *ctx, size_t len)
{
	(void)ctx;
	bh_disc_random(&D, TEMP, len, now);
	memcpy(temp, TEMP, 6);
}
static void on_heard(void *ctx, const uint8_t addr[6], bool random, bool connectable, int8_t rssi)
{
	(void)ctx, (void)random, (void)rssi;
	n_heard_p += connectable && addr[0] == 0x70;
}
static void h_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	(void)ctx;
	bh_links_cmd_done(&L, cookie, op, status, ret, len, now);
	bh_disc_cmd_done(&D, cookie, op, status, ret, len, now);
}
static void h_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	bh_links_event(&L, code, p, len, now);
	bh_disc_event(&D, code, p, len, now);
}
static void h_state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	bh_links_hci_state(&L, s, now);
	bh_disc_hci_state(&D, s, now);
}

// A fresh controller without a public address, or with one, brought up.
static void bring_up(bool public, bool with_static)
{
	memset(&C, 0, sizeof C);
	memcpy(C.addr, PUBLIC, 6);
	C.no_public_addr = !public;
	C.n_peers = 1;
	memcpy(C.peers[0].addr, PEER, 6);
	C.peers[0].le = true;
	C.peers[0].rssi = -50;
	qh = qt = 0;
	n_sent = n_up = n_failed = n_down = n_heard_p = 0;
	changed_while_used = connected_from_other = scanned_as_ourselves = refused = 0;
	fail_left = 0;
	memset(temp, 0, sizeof temp);
	btsim_air_init(&air);
	btsim_init(&S, &C, sim_out, NULL);
	struct btsim_cfg other = { .addr = { 0x70, 2, 3, 4, 5, 6 } };
	btsim_init(&P, &other, nowhere, NULL);
	btsim_air_join(&air, &S);
	btsim_air_join(&air, &P);
	const struct bh_hci_io hio = { .send = host_out, .cmd_done = h_done, .event = h_event, .state = h_state };
	bh_hci_init(&H, &hio);
	const struct bh_link_io lio = { .up = on_up, .failed = on_failed, .down = on_down };
	bh_links_init(&L, &H, &lio);
	const struct bh_disc_io dio = { .random = on_random, .heard = on_heard };
	bh_disc_init(&D, &H, &dio);
	bh_hci_link(&H, true, now);
	deliver();
	CHECK(H.state == BH_HCI_READY && H.have_bdaddr == public);
	if (with_static)
		CHECK(bh_link_own_address(&L, STATIC) == 0);
	n_sent = 0;
	refused = 0;
}
static bool honest(void) { return !changed_while_used && !connected_from_other && !scanned_as_ourselves; }

static int count_sent(uint16_t op)
{
	int n = 0;
	for (int i = 0; i < n_sent; i++)
		n += sent[i].op == op;
	return n;
}
static const uint8_t *last(uint16_t op)
{
	static const uint8_t none[32] = { 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE };
	for (int i = n_sent - 1; i >= 0; i--)
		if (sent[i].op == op)
			return sent[i].p;
	return none;
}
static int connect_to(const uint8_t *a) { return bh_link_connect(&L, BH_LE, a, false, now); }
static bool own_is(const uint8_t *a, bool random)
{
	return up_link.own_random == random && !memcmp(up_link.own_addr, a, 6);
}
static void hang_up(void)
{
	CHECK(bh_link_disconnect(&L, up_link.handle, 0x13, now) == 0);
	run_for(500 * MS);
}
static void connects_from_static(void)
{
	int ups = n_up;
	CHECK(connect_to(PEER) == 0);
	run_for(500 * MS);
	CHECK(n_up == ups + 1 && last(OP_CREATE)[12] == 1 && own_is(STATIC, true));
}
static bool scans_actively(void)
{
	return S.scan.enabled && S.scan.type == 1 && S.scan.own_type == 1 && !memcmp(S.random_addr, TEMP, 6);
}

// 1.3.2.1: the two top bits set, and a random part that is neither all zeros nor all ones.
static void t_static_addresses(void)
{
	static const struct {
		uint8_t a[6];
		int rc;
	} k[] = {
		{ { 1, 0, 0, 0, 0, 0xC0 }, 0 },
		{ { 0, 0, 0, 0, 0, 0xC1 }, 0 },
		{ { 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, 0 },
		{ { 1, 2, 3, 4, 5, 0x06 }, -BH_E_INVAL }, // non-resolvable private
		{ { 1, 2, 3, 4, 5, 0x46 }, -BH_E_INVAL }, // resolvable private
		{ { 1, 2, 3, 4, 5, 0x86 }, -BH_E_INVAL }, // reserved
		{ { 0, 0, 0, 0, 0, 0xC0 }, -BH_E_INVAL },
		{ { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, -BH_E_INVAL },
	};
	for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
		bring_up(false, false);
		CHECK(bh_link_own_address(&L, k[i].a) == k[i].rc);
		CHECK(connect_to(PEER) == 0);
		run_for(500 * MS);
		// one that is not accepted is not used
		CHECK((n_up == 1) == !k[i].rc);
	}
	bring_up(false, true);
	CHECK(bh_link_own_address(&L, NULL) == 0);
	CHECK(connect_to(PEER) == 0);
	run_for(500 * MS);
	// none: as before, and the controller says no
	CHECK(n_up == 0 && n_failed == 1 && last_status == 0x12 && count_sent(OP_SET_RANDOM) == 0);
	// not changed under a connection being made
	bring_up(false, true);
	CHECK(connect_to(NOBODY) == 0);
	CHECK(bh_link_own_address(&L, NULL) == -BH_E_AGAIN && bh_link_own_address(&L, STATIC) == -BH_E_AGAIN);
	run_for(500 * MS);
	CHECK(bh_link_own_address(&L, NULL) == -BH_E_AGAIN);
	bh_link_cancel(&L, now);
	run_for(500 * MS);
	CHECK(bh_link_own_address(&L, STATIC) == 0);
}

static void t_public_address_wins(void)
{
	bring_up(true, true);
	CHECK(connect_to(PEER) == 0);
	run_for(500 * MS);
	CHECK(n_up == 1 && own_is(PUBLIC, false) && last(OP_CREATE)[12] == 0 && count_sent(OP_SET_RANDOM) == 0);
	// classic links have it too
	bring_up(true, true);
	CHECK(bh_link_connect(&L, BH_CLASSIC, NOBODY, false, now) == 0);
	const struct bh_link *l = bh_link_classic(&L, NOBODY);
	CHECK(l && !l->own_random && !memcmp(l->own_addr, PUBLIC, 6));
	// and scanning and connecting go on side by side, as they did
	bring_up(true, true);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(500 * MS);
	CHECK(connect_to(PEER) == 0);
	run_for(500 * MS);
	CHECK(n_up == 1 && scans_actively() && !refused && !changed_while_used && !scanned_as_ourselves);
	// the watch scans with the public address
	bring_up(true, true);
	bh_disc_watch(&D, true, now);
	run_for(500 * MS);
	CHECK(last(OP_SCAN_PARAMS)[0] == 0 && last(OP_SCAN_PARAMS)[5] == 0 && count_sent(OP_SET_RANDOM) == 0);
}

static void t_from_static(void)
{
	bring_up(false, true);
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == 1 && !memcmp(last(OP_SET_RANDOM), STATIC, 6) && !memcmp(S.random_addr, STATIC, 6));
	hang_up();
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == 1); // it is still there
	hang_up();
	CHECK(honest() && !refused);
}

static void t_after_a_scan(void)
{
	bring_up(false, true);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	CHECK(connect_to(PEER) == 0); // nothing of discovery's is on the way to the scan yet
	run_for(2 * SEC);
	CHECK(n_up == 1 && own_is(STATIC, true) && scans_actively() && honest() && !refused);
	hang_up();
	// while it scans, no connection can be made from the other address
	int commands = n_sent;
	CHECK(connect_to(PEER) == -BH_E_AGAIN && n_sent == commands);
	// nor while the scan is being ended
	bh_disc_pause(&D, true, now);
	CHECK(connect_to(PEER) == -BH_E_AGAIN);
	deliver();
	CHECK(bh_disc_quiet(&D));
	connects_from_static();
	// and afterwards discovery scans under its own again, the same one
	bh_disc_pause(&D, false, now);
	run_for(2 * SEC);
	CHECK(scans_actively() && honest() && !refused);
	// nor while it is being switched on
	hang_up();
	bh_disc_stop(&D, now);
	run_for(1 * SEC);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	for (int i = 0; i < 100 && !(n_sent && sent[n_sent - 1].op == OP_SCAN && sent[n_sent - 1].p[0]); i++) {
		struct pkt e = q[qh++ % QN];
		if (e.to_host)
			bh_hci_rx(&H, e.b, e.n, now);
		else
			btsim_rx(&S, e.b, e.n, now);
	}
	CHECK(connect_to(PEER) == -BH_E_AGAIN);
}

// Discovery resumed, or started, while a connection is still being made.
static void t_scan_waits(void)
{
	for (int passive_too = 0; passive_too < 2; passive_too++) {
		bring_up(false, true);
		CHECK(connect_to(NOBODY) == 0);
		CHECK(bh_disc_start(&D, false, true, now) == 0);
		bh_disc_watch(&D, passive_too, now);
		run_for(5 * SEC);
		CHECK(S.creating.pending && !S.scan.enabled && honest() && !refused && bh_disc_next(&D) != UINT64_MAX);
		bh_link_cancel(&L, now);
		run_for(3 * SEC);
		CHECK(n_failed == 1 && scans_actively() && honest() && !refused);
	}
	// a connection asked for between discovery's address and its scan
	bring_up(false, true);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	CHECK(count_sent(OP_SET_RANDOM) == 1);
	CHECK(connect_to(NOBODY) == 0);
	run_for(5 * SEC);
	CHECK(S.creating.pending && !S.scan.enabled && honest() && !refused);
	CHECK(!memcmp(S.random_addr, STATIC, 6));
	// the same when the controller has the scan's parameters already (the scan was
	// refused once), so that nothing else comes between the address and the scan
	bring_up(false, true);
	fail_op = OP_SCAN;
	fail_status = 0x1F;
	fail_left = 1;
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(500 * MS);
	CHECK(count_sent(OP_SCAN) == 1 && !S.scan.enabled);
	bh_disc_pause(&D, true, now);
	connects_from_static();
	hang_up();
	int sets = count_sent(OP_SET_RANDOM);
	bh_disc_pause(&D, false, now);
	CHECK(count_sent(OP_SET_RANDOM) == sets + 1); // discovery's address is on its way
	CHECK(connect_to(NOBODY) == 0);
	run_for(5 * SEC);
	CHECK(S.creating.pending && !S.scan.enabled && honest() && !refused);
	// the watch sends nothing: it runs beside the connection, under our own address
	bring_up(false, true);
	CHECK(connect_to(NOBODY) == 0);
	bh_disc_watch(&D, true, now);
	run_for(5 * SEC);
	CHECK(S.creating.pending && S.scan.enabled && S.scan.type == 0 && honest() && !refused);
}

static void t_watch(void)
{
	// under the static address, so that directed advertising to it is heard
	bring_up(false, true);
	const uint8_t params[15] = { 0x20, 0, 0x30, 0, 1, 0, 1, 0x51, 0x52, 0x53, 0x54, 0x55, 0xD6, 7 };
	const uint8_t cmd[4] = { BH_H4_COMMAND, 0x06, 0x20, 15 }, on[5] = { BH_H4_COMMAND, 0x0A, 0x20, 1, 1 };
	uint8_t all[19];
	memcpy(all, cmd, 4);
	memcpy(all + 4, params, 15);
	btsim_rx(&P, all, sizeof all, now);
	btsim_rx(&P, on, sizeof on, now);
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0 && S.scan.own_type == 1 && !memcmp(S.random_addr, STATIC, 6));
	CHECK(last(OP_SCAN_PARAMS)[5] == 1 && n_heard_p == 1 && honest() && !refused);
	// a connection from it needs nothing stopped and nothing changed
	int sets = count_sent(OP_SET_RANDOM);
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == sets && !refused);
	// without one, the watch scans under a temporary address, and moves to the static one
	bring_up(false, false);
	bh_disc_watch(&D, true, now);
	run_for(1 * SEC);
	CHECK(S.scan.enabled && S.scan.own_type == 1 && !memcmp(S.random_addr, TEMP, 6));
	CHECK(bh_link_own_address(&L, STATIC) == 0);
	CHECK(connect_to(PEER) == -BH_E_AGAIN); // that scan holds the register
	run_for(BH_LE_WATCH_RENEW_NS + SEC);
	CHECK(S.scan.enabled && !memcmp(S.random_addr, STATIC, 6) && honest() && !refused);
	connects_from_static();
	// discovery takes over from the watch under its own address, and hands back
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(2 * SEC);
	CHECK(scans_actively() && honest() && !refused);
	bh_disc_stop(&D, now);
	run_for(2 * SEC);
	CHECK(S.scan.enabled && S.scan.type == 0 && !memcmp(S.random_addr, STATIC, 6) && honest() && !refused);
}

static void t_refused_address(void)
{
	// ours: the connection fails, and nothing is asked of the controller from another's
	bring_up(false, true);
	fail_op = OP_SET_RANDOM;
	fail_status = 0x0C;
	fail_left = 1;
	CHECK(connect_to(PEER) == 0);
	run_for(500 * MS);
	CHECK(n_failed == 1 && last_status == 0x0C && n_up == 0 && count_sent(OP_CREATE) == 0);
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == 2);
	// discovery's: no scan until the controller takes it
	bring_up(false, true);
	fail_op = OP_SET_RANDOM;
	fail_left = 1;
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(500 * MS);
	CHECK(!S.scan.enabled && honest());
	run_for(1 * SEC);
	CHECK(scans_actively() && honest());
	// refused after ours was there: what the register holds is not taken for granted
	bring_up(false, true);
	connects_from_static();
	hang_up();
	fail_op = OP_SET_RANDOM;
	fail_left = 1;
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(500 * MS);
	CHECK(!S.scan.enabled);
	int sets = count_sent(OP_SET_RANDOM);
	bh_disc_pause(&D, true, now);
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == sets + 1 && honest());
}

static void t_cancel_and_reset(void)
{
	// given up before the connection was even asked for
	bring_up(false, true);
	CHECK(connect_to(PEER) == 0);
	bh_link_cancel(&L, now);
	run_for(500 * MS);
	CHECK(n_failed == 1 && last_status == 0x02 && n_up == 0 && count_sent(OP_CREATE) == 0);
	CHECK(count_sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 0);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(1 * SEC);
	CHECK(scans_actively()); // nothing holds the register back
	// a controller reset empties the register
	bring_up(false, true);
	connects_from_static();
	bh_hci_lost(&H, now);
	run_for(5 * SEC);
	CHECK(H.state == BH_HCI_READY);
	int sets = count_sent(OP_SET_RANDOM);
	connects_from_static();
	CHECK(count_sent(OP_SET_RANDOM) == sets + 1 && honest() && !refused);
	// in the middle of a connection being made: discovery is not held back by it
	bring_up(false, true);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	bh_disc_pause(&D, true, now);
	run_for(500 * MS);
	CHECK(connect_to(NOBODY) == 0);
	run_for(500 * MS);
	bh_hci_lost(&H, now);
	bh_disc_pause(&D, false, now);
	run_for(5 * SEC);
	CHECK(n_failed == 1 && scans_actively() && honest());
	// and during a scan
	bh_hci_lost(&H, now);
	run_for(5 * SEC);
	CHECK(scans_actively() && honest());
	// switched off while connecting
	bring_up(false, true);
	CHECK(connect_to(NOBODY) == 0);
	bh_hci_block(&H, true, now);
	run_for(500 * MS);
	bh_hci_block(&H, false, now);
	run_for(500 * MS);
	CHECK(bh_disc_start(&D, false, true, now) == 0);
	run_for(1 * SEC);
	CHECK(scans_actively() && honest());
}

// A central that finds us advertising: the link is made with our identity.
static void t_incoming(void)
{
	for (int public = 0; public < 2; public++) {
		bring_up(public, true);
		CHECK(bh_link_connectable(&L, true, false) == 0);
		CHECK(bh_hci_cmd(&H, OP_SET_RANDOM, STATIC, 6, 0x100) == 0);
		const uint8_t adv[15] = { 0x20, 0, 0x30, 0, 0, (uint8_t)!public, 0, 0, 0, 0, 0, 0, 0, 7 }, on = 1;
		CHECK(bh_hci_cmd(&H, 0x2006, adv, sizeof adv, 0x100) == 0);
		CHECK(bh_hci_cmd(&H, 0x200A, &on, 1, 0x100) == 0);
		run_for(500 * MS);
		uint8_t p[4 + 25] = { BH_H4_COMMAND, 0x0D, 0x20, 25, 0x60, 0, 0x30, 0, 0, (uint8_t)!public };
		memcpy(p + 10, public ? PUBLIC : STATIC, 6);
		p[4 + 13] = 0x18;
		p[4 + 15] = 0x28;
		p[4 + 19] = 100;
		btsim_rx(&P, p, sizeof p, now);
		run_for(500 * MS);
		CHECK(n_up == 1 && !up_link.outgoing && own_is(public ? PUBLIC : STATIC, !public));
	}
}

// Everything above in any order, packets passing one at a time: whatever is asked when,
// neither side uses the other's address, and afterwards everything still works.
static uint32_t dice_state;
static unsigned dice(unsigned n)
{
	dice_state ^= dice_state << 13;
	dice_state ^= dice_state >> 17;
	dice_state ^= dice_state << 5;
	return dice_state % n;
}
static void deliver_one(void)
{
	if (qh == qt)
		return;
	struct pkt e = q[qh++ % QN];
	if (e.to_host) {
		bh_hci_rx(&H, e.b, e.n, now);
	} else {
		look(e.b);
		btsim_rx(&S, e.b, e.n, now);
	}
	if (S.scan.enabled && S.scan.type == 1 && (S.scan.own_type != 1 || ours(S.random_addr)))
		scanned_as_ourselves++;
}
static void any_step(void)
{
	static const uint16_t ops[] = { OP_SET_RANDOM, OP_SCAN_PARAMS, OP_SCAN, OP_CREATE, BH_OP_INQUIRY,
					BH_OP_INQUIRY_CANCEL, BH_OP_REMOTE_NAME_REQUEST, BH_OP_REMOTE_NAME_CANCEL };
	switch (dice(16)) {
	case 0: {
		unsigned k = 1 + dice(3);
		bh_disc_start(&D, k & 1, k & 2, now);
		break;
	}
	case 1: bh_disc_stop(&D, now); break;
	case 2: bh_disc_pause(&D, true, now); break;
	case 3: bh_disc_pause(&D, false, now); break;
	case 4: bh_disc_watch(&D, dice(2), now); break;
	case 5: case 6: connect_to(dice(3) ? PEER : NOBODY); break;
	case 7: bh_link_cancel(&L, now); break;
	case 8:
		for (unsigned i = 0; i < BH_CONN_MAX; i++)
			if (L.slots[i].pub.used)
				bh_link_disconnect(&L, L.slots[i].pub.handle, 0x13, now);
		break;
	case 9: run_for(dice(30) * 100 * MS); break;
	case 10: run_for(dice(15) * SEC); break;
	case 11:
		if (!dice(6)) {
			fail_op = ops[dice(8)];
			fail_status = dice(2) ? 0x0C : 0x1F;
			fail_left = 1;
		}
		break;
	case 12:
		if (!dice(10))
			bh_hci_lost(&H, now);
		break;
	case 13: bh_link_own_address(&L, dice(4) ? STATIC : NULL); break;
	default:
		for (unsigned n = dice(4); n; n--)
			deliver_one();
	}
}
#ifndef ORDERS
#define ORDERS 60 // another number with -D, to look longer
#endif
static void t_any_order(void)
{
	for (uint32_t seed = 1; seed <= ORDERS; seed++) {
		int before = fails;
		dice_state = seed * 2654435761u | 1;
		bring_up(seed & 1, true);
		// the classic peer and the controller that cannot do both, for the radio's other uses
		S.cfg.n_peers = 2;
		memcpy(S.cfg.peers[1].addr, NOBODY, 6);
		S.cfg.peers[1].addr[0] = 0x0A;
		S.cfg.peers[1].classic = true;
		S.cfg.peers[1].rssi = -40;
		snprintf(S.cfg.peers[1].name, sizeof S.cfg.peers[1].name, "x");
		S.cfg.refuse_scan_during_inquiry = seed & 2;
		for (int i = 0; i < 300; i++) {
			any_step();
			if (n_sent > 1500)
				n_sent = 0;
		}
		CHECK(honest());
		// and now in order
		fail_left = 0;
		bh_link_cancel(&L, now);
		run_for(60 * SEC);
		for (unsigned i = 0; i < BH_CONN_MAX; i++)
			if (L.slots[i].pub.used)
				bh_link_disconnect(&L, L.slots[i].pub.handle, 0x13, now);
		run_for(30 * SEC);
		CHECK(H.state == BH_HCI_READY && !H.random_held);
		CHECK(bh_link_own_address(&L, STATIC) == 0);
		bh_disc_watch(&D, true, now);
		CHECK(bh_disc_start(&D, true, true, now) == 0);
		bh_disc_pause(&D, true, now);
		run_for(5 * SEC);
		CHECK(bh_disc_quiet(&D) && !S.scan.enabled && !S.inquiry.running);
		int ups = n_up;
		CHECK(connect_to(PEER) == 0);
		run_for(1 * SEC);
		CHECK(n_up == ups + 1 && own_is(seed & 1 ? PUBLIC : STATIC, !(seed & 1)));
		bh_disc_pause(&D, false, now);
		bool active = false;
		for (int i = 0; i < 40 && !active; i++) {
			run_for(1 * SEC);
			active = scans_actively();
		}
		CHECK(active);
		bh_disc_stop(&D, now);
		run_for(5 * SEC);
		CHECK(S.scan.enabled && S.scan.type == 0 && S.scan.own_type == !(seed & 1));
		CHECK((seed & 1) || ours(S.random_addr));
		CHECK(honest());
		if (fails != before) {
			printf("  order %u\n", (unsigned)seed);
			break;
		}
	}
}

int main(void)
{
	t_static_addresses();
	t_public_address_wins();
	t_from_static();
	t_after_a_scan();
	t_scan_waits();
	t_watch();
	t_refused_address();
	t_cancel_and_reset();
	t_incoming();
	t_any_order();
	return check_done();
}
