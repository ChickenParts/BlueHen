// Two controllers on one air: paging, connections of both kinds, data, names and
// scanning between them, every way of pairing, link keys and LE encryption, range,
// time limits, and what is refused. Event order is that of Core 6.0 Vol 2 Part F and
// Vol 6 Part D. Time is made up: nothing here waits.
#include "check.h"
#include "air.h"
#include "core/hci_wire.h"

#define MS UINT64_C(1000000)
#define NDEV 10
#define NPK 400
#define ACL 0x100         // in a sequence: an ACL packet
#define LE(sub) (0x200 | (sub))
#define CS 0x0F
#define CC 0x0E

static struct dev {
	struct btsim s;
	uint8_t pk[NPK][260];
	size_t n[NPK];
	int count;
} D[NDEV];
static struct btsim_air air;
static struct btsim_cfg C;
static uint64_t now = 1000 * MS;

static int keep(void *ctx, const uint8_t *h4, size_t len)
{
	struct dev *d = ctx;
	if (d->count < NPK && len <= sizeof d->pk[0]) {
		memcpy(d->pk[d->count], h4, len);
		d->n[d->count++] = len;
	}
	return 0;
}
static void clear(void)
{
	for (int i = 0; i < NDEV; i++)
		D[i].count = 0;
}
static void feed(int d, const void *pkt, size_t len)
{
	uint8_t *e = malloc(len ? len : 1);
	memcpy(e, pkt, len);
	btsim_rx(&D[d].s, e, len, now);
	free(e);
}
static void cmd(int d, uint16_t op, const void *p, size_t n)
{
	uint8_t b[4 + 255] = { BH_H4_COMMAND, (uint8_t)op, (uint8_t)(op >> 8), (uint8_t)n };
	if (p && n)
		memcpy(b + 4, p, n);
	feed(d, b, 4 + n);
}
#define CMD(d, op, ...) cmd(d, op, (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))

static void run_for(uint64_t ns)
{
	uint64_t end = now + ns;
	for (int turn = 0; turn < 20000; turn++) {
		uint64_t next = UINT64_MAX;
		for (unsigned i = 0; i < air.n; i++)
			if (btsim_next(air.dev[i]) < next)
				next = btsim_next(air.dev[i]);
		if (next > end)
			break;
		if (next > now)
			now = next;
		for (unsigned i = 0; i < air.n; i++)
			btsim_tick(air.dev[i], now);
	}
	now = end;
	for (unsigned i = 0; i < air.n; i++) // the air knows the time it was last told
		btsim_tick(air.dev[i], now);
}
static void settle(void) { run_for(100 * MS); }

// ---- what came out ----
static int kind(const struct dev *d, int i)
{
	if (d->pk[i][0] == BH_H4_ACL)
		return ACL;
	return d->pk[i][1] == BH_EV_LE_META ? LE(d->pk[i][3]) : d->pk[i][1];
}
// Device d has put out exactly these, in this order, since the last clear().
static bool seq_is(int d, const int *want, int n)
{
	bool ok = D[d].count == n;
	for (int i = 0; ok && i < n; i++)
		ok = kind(&D[d], i) == want[i];
	if (!ok) {
		printf("  device %d put out:", d);
		for (int i = 0; i < D[d].count; i++)
			printf(" %02X", kind(&D[d], i));
		printf("\n");
	}
	return ok;
}
#define SEQ(d, ...) CHECK(seq_is(d, (const int[]){ __VA_ARGS__ }, sizeof((const int[]){ __VA_ARGS__ }) / sizeof(int)))
#define NONE(d) CHECK(D[d].count == 0)

// The parameters of the last one of a kind (for LE, after the subevent code); all 0xEE
// if there is none.
static const uint8_t *ev(int d, int k)
{
	static uint8_t nothing[260];
	for (int i = D[d].count - 1; i >= 0; i--)
		if (kind(&D[d], i) == k)
			return D[d].pk[i] + (k == ACL ? 1 : k >= 0x200 ? 4 : 3);
	memset(nothing, 0xEE, sizeof nothing);
	return nothing;
}
static int count(int d, int k)
{
	int n = 0;
	for (int i = 0; i < D[d].count; i++)
		n += kind(&D[d], i) == k;
	return n;
}
static int status_of(int d, uint16_t op)
{
	for (int i = D[d].count - 1; i >= 0; i--) {
		const uint8_t *p = D[d].pk[i];
		if (p[0] != BH_H4_EVENT)
			continue;
		if (p[1] == CC && (p[4] | p[5] << 8) == op)
			return p[6];
		if (p[1] == CS && (p[5] | p[6] << 8) == op)
			return p[3];
	}
	return -1;
}
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

// ---- setting up ----
static const uint8_t *addr(int d) { return D[d].s.cfg.addr; }
static void init_dev(int d)
{
	C.addr[0] = (uint8_t)(0x10 + d);
	D[d].count = 0;
	btsim_init(&D[d].s, &C, keep, &D[d]);
}
static void host_up(int d)
{
	static const uint8_t all[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F };
	cmd(d, BH_OP_SET_EVENT_MASK, all, 8);
	cmd(d, BH_OP_LE_SET_EVENT_MASK, all, 8);
	CMD(d, BH_OP_WRITE_SIMPLE_PAIRING_MODE, 1);
	CMD(d, BH_OP_WRITE_SC_HOST_SUPPORT, 1);
	CMD(d, BH_OP_WRITE_SCAN_ENABLE, 3);
}
static void setup_n(int n)
{
	memset(&C, 0, sizeof C);
	memcpy(C.addr, (const uint8_t[]){ 0, 0x11, 0x22, 0x33, 0x44, 0x02 }, 6);
	btsim_air_init(&air);
	for (int i = 0; i < n; i++) {
		init_dev(i);
		btsim_air_join(&air, &D[i].s);
		host_up(i);
	}
	clear();
}
static void setup(void) { setup_n(2); }

static void create_cmd(int d, const uint8_t *to, uint8_t allow_switch)
{
	uint8_t p[13] = { 0 };
	memcpy(p, to, 6);
	p[6] = 0x18;
	p[7] = 0xCC;
	p[8] = 1;
	p[12] = allow_switch;
	cmd(d, BH_OP_CREATE_CONNECTION, p, sizeof p);
}
static void accept_cmd(int d, const uint8_t *from, uint8_t role)
{
	uint8_t p[7];
	memcpy(p, from, 6);
	p[6] = role;
	cmd(d, BH_OP_ACCEPT_CONNECTION_REQUEST, p, sizeof p);
}
static uint16_t H[2]; // the handles of the connection between 0 and 1
static void connect_classic(void)
{
	create_cmd(0, addr(1), 1);
	settle();
	accept_cmd(1, addr(0), 1);
	settle();
	H[0] = le16(ev(0, 0x03) + 1);
	H[1] = le16(ev(1, 0x03) + 1);
	CHECK(count(0, 0x03) == 1 && count(1, 0x03) == 1 && ev(0, 0x03)[0] == 0 && ev(1, 0x03)[0] == 0);
	clear();
}
static void setup_classic(void)
{
	setup();
	connect_classic();
}

static void adv_start(int d, uint8_t type, uint8_t own, const uint8_t *peer)
{
	uint8_t p[15] = { 0x20, 0, 0x30, 0, type, own, 0 };
	if (peer)
		memcpy(p + 7, peer, 6);
	p[13] = 7;
	cmd(d, 0x2006, p, sizeof p);
	uint8_t data[32] = { 3, 2, 0x01, 0x06 };
	cmd(d, 0x2008, data, sizeof data);
	CMD(d, 0x200A, 1);
}
static void le_create(int d, uint8_t policy, uint8_t type, const uint8_t *to)
{
	uint8_t p[25] = { 0x60, 0, 0x30, 0, policy, type };
	if (to)
		memcpy(p + 6, to, 6);
	p[13] = 0x18; // interval
	p[15] = 0x28;
	p[19] = 100;  // supervision timeout: 1 s
	cmd(d, BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
}
// 0 is central, 1 peripheral.
static void setup_le(void)
{
	setup();
	adv_start(1, 0, 0, NULL);
	le_create(0, 0, 0, addr(1));
	settle();
	CHECK(count(0, LE(1)) == 1 && count(1, LE(1)) == 1);
	H[0] = le16(ev(0, LE(1)) + 1);
	H[1] = le16(ev(1, LE(1)) + 1);
	clear();
}

static void handle_cmd(int d, uint16_t op, uint16_t h) { CMD(d, op, (uint8_t)h, (uint8_t)(h >> 8)); }
static void disconnect(int d, uint16_t h, uint8_t reason)
{
	CMD(d, BH_OP_DISCONNECT, (uint8_t)h, (uint8_t)(h >> 8), reason);
}
static void acl(int d, uint16_t h, size_t n, uint8_t first)
{
	uint8_t p[5 + 260] = { BH_H4_ACL, (uint8_t)h, (uint8_t)(h >> 8), (uint8_t)n, (uint8_t)(n >> 8), first };
	feed(d, p, 5 + n);
}

// ---- paging ----
static void t_connect_classic(void)
{
	setup();
	create_cmd(0, addr(1), 1);
	SEQ(0, CS);
	NONE(1);
	settle();
	SEQ(1, 0x04);
	CHECK(memcmp(ev(1, 0x04), addr(0), 6) == 0 && ev(1, 0x04)[9] == 1);
	clear();
	// the caller stays central
	accept_cmd(1, addr(0), 1);
	settle();
	SEQ(1, CS, 0x03);
	SEQ(0, 0x03);
	const uint8_t *r = ev(0, 0x03);
	CHECK(r[0] == 0 && memcmp(r + 3, addr(1), 6) == 0 && r[9] == 1 && r[10] == 0);
	CHECK(memcmp(ev(1, 0x03) + 3, addr(0), 6) == 0);
	CHECK(D[0].s.conn[0].central && !D[1].s.conn[0].central);
	clear();
	// twice to the same one
	create_cmd(0, addr(1), 1);
	CHECK(status_of(0, BH_OP_CREATE_CONNECTION) == 0x0B);
	// the one who answers becomes central: both are told before the connection is
	setup();
	create_cmd(0, addr(1), 1);
	settle();
	clear();
	accept_cmd(1, addr(0), 0);
	settle();
	SEQ(1, CS, 0x12, 0x03);
	SEQ(0, 0x12, 0x03);
	CHECK(ev(0, 0x12)[0] == 0 && ev(0, 0x12)[7] == 1 && memcmp(ev(0, 0x12) + 1, addr(1), 6) == 0);
	CHECK(ev(1, 0x12)[7] == 0 && !D[0].s.conn[0].central && D[1].s.conn[0].central);
	// unless the caller does not allow it
	setup();
	create_cmd(0, addr(1), 0);
	settle();
	clear();
	accept_cmd(1, addr(0), 0);
	settle();
	SEQ(0, 0x03);
	CHECK(D[0].s.conn[0].central);
}

static void reject_cmd(int d, const uint8_t *from, uint8_t reason)
{
	uint8_t p[7];
	memcpy(p, from, 6);
	p[6] = reason;
	cmd(d, BH_OP_REJECT_CONNECTION_REQUEST, p, sizeof p);
}

static void t_page_fails(void)
{
	setup();
	// nobody asked
	accept_cmd(1, addr(0), 1);
	CHECK(status_of(1, BH_OP_ACCEPT_CONNECTION_REQUEST) == 0x02);
	reject_cmd(1, addr(0), 0x0D);
	CHECK(status_of(1, BH_OP_REJECT_CONNECTION_REQUEST) == 0x02);
	// refused
	create_cmd(0, addr(1), 1);
	settle();
	reject_cmd(1, addr(0), 0x13);
	CHECK(status_of(1, BH_OP_REJECT_CONNECTION_REQUEST) == 0x12);
	clear();
	reject_cmd(1, addr(0), 0x0F);
	settle();
	SEQ(1, CS, 0x03);
	SEQ(0, 0x03);
	CHECK(ev(0, 0x03)[0] == 0x0F && ev(1, 0x03)[0] == 0x0F && !D[0].s.conn[0].used && !D[1].s.conn[0].used);
	// one page at a time
	create_cmd(0, addr(1), 1);
	create_cmd(0, addr(1), 1);
	CHECK(status_of(0, BH_OP_CREATE_CONNECTION) == 0x0C);
	// no answer: both are told after the accept timeout, 0x1FA0 slots
	clear();
	run_for(5000 * MS);
	SEQ(1, 0x04);
	NONE(0);
	run_for(100 * MS);
	SEQ(0, 0x03);
	SEQ(1, 0x04, 0x03);
	CHECK(ev(0, 0x03)[0] == 0x10 && ev(1, 0x03)[0] == 0x10);
	// nobody there: page timeout, 0x2000 slots
	setup();
	CMD(1, BH_OP_WRITE_SCAN_ENABLE, 1);
	clear();
	create_cmd(0, addr(1), 1);
	run_for(5100 * MS);
	SEQ(0, CS);
	run_for(30 * MS);
	SEQ(0, CS, 0x03);
	CHECK(ev(0, 0x03)[0] == 0x04);
	NONE(1);
	// one that starts page scanning in time is reached
	clear();
	create_cmd(0, addr(1), 1);
	run_for(2000 * MS);
	CMD(1, BH_OP_WRITE_SCAN_ENABLE, 2);
	settle();
	CHECK(count(1, 0x04) == 1);
}

static void cancel_cmd(int d, const uint8_t *to) { cmd(d, BH_OP_CREATE_CONNECTION_CANCEL, to, 6); }

static void t_page_cancel(void)
{
	setup();
	cancel_cmd(0, addr(1));
	CHECK(status_of(0, BH_OP_CREATE_CONNECTION_CANCEL) == 0x02);
	create_cmd(0, addr(1), 1);
	settle();
	clear();
	cancel_cmd(0, addr(0)); // not the one being paged
	CHECK(status_of(0, BH_OP_CREATE_CONNECTION_CANCEL) == 0x02);
	clear();
	cancel_cmd(0, addr(1));
	settle();
	SEQ(0, CC, 0x03);
	CHECK(ev(0, 0x03)[0] == 0x02);
	SEQ(1, 0x03);
	CHECK(ev(1, 0x03)[0] != 0);
	accept_cmd(1, addr(0), 1);
	CHECK(status_of(1, BH_OP_ACCEPT_CONNECTION_REQUEST) == 0x02);
	// too late
	setup_classic();
	cancel_cmd(0, addr(1));
	CHECK(status_of(0, BH_OP_CREATE_CONNECTION_CANCEL) == 0x0B);
}

static void t_slots(void)
{
	memset(&C, 0, sizeof C);
	C.n_peers = BTSIM_MAX_CONN + 1;
	for (unsigned i = 0; i < C.n_peers; i++) {
		C.peers[i].classic = true;
		C.peers[i].addr[0] = (uint8_t)(0x80 + i);
	}
	btsim_air_init(&air);
	for (int d = 0; d < 2; d++) {
		init_dev(d);
		btsim_air_join(&air, &D[d].s);
		host_up(d);
	}
	for (unsigned i = 0; i < BTSIM_MAX_CONN; i++) {
		create_cmd(1, C.peers[i].addr, 1);
		settle();
	}
	CHECK(count(1, 0x03) == BTSIM_MAX_CONN && ev(1, 0x03)[0] == 0);
	create_cmd(1, C.peers[BTSIM_MAX_CONN].addr, 1);
	settle();
	CHECK(ev(1, 0x03)[0] == 0x09);
	// a full one cannot take a call either
	create_cmd(0, addr(1), 1);
	settle();
	clear();
	accept_cmd(1, addr(0), 1);
	settle();
	CHECK(ev(0, 0x03)[0] == 0x09 && ev(1, 0x03)[0] == 0x09);
}

// ---- data and the end of a connection ----
static void t_data(bool le)
{
	if (le)
		setup_le();
	else
		setup_classic();
	acl(0, H[0], 20, 0xA5); // PB 00: first, not automatically flushable
	NONE(1);
	NONE(0);
	settle();
	SEQ(1, ACL);
	SEQ(0, 0x13);
	const uint8_t *p = ev(1, ACL);
	CHECK(le16(p) == (H[1] | 0x2000) && le16(p + 2) == 20 && p[4] == 0xA5);
	CHECK(le16(ev(0, 0x13) + 1) == H[0] && le16(ev(0, 0x13) + 3) == 1);
	clear();
	acl(1, H[1] | 0x1000, BTSIM_ACL_LEN, 0x5A); // a continuation stays one
	settle();
	CHECK(count(0, ACL) == 1 && le16(ev(0, ACL)) == (H[0] | 0x1000) && ev(0, ACL)[4] == 0x5A);
	clear();
	// the buffers
	for (unsigned i = 0; i <= BTSIM_ACL_PKTS; i++)
		acl(0, H[0], 10, (uint8_t)i);
	CHECK(D[0].s.st.acl_no_buffer == 1);
	settle();
	CHECK(count(1, ACL) == BTSIM_ACL_PKTS && count(0, 0x13) == BTSIM_ACL_PKTS && ev(1, ACL)[4] == BTSIM_ACL_PKTS - 1);
	clear();
	acl(0, H[0], 10, 1);
	settle();
	CHECK(count(1, ACL) == 1);
	clear();
	// a lossy air: every second one is gone, and still counted as sent
	air.drop_every = 2;
	for (uint8_t i = 0; i < 6; i++)
		acl(0, H[0], 10, i);
	settle();
	CHECK(count(1, ACL) == 3 && count(0, 0x13) == 6);
	air.drop_every = 0;
	clear();

	// what a host may give as a reason (7.1.6)
	disconnect(0, H[0], 0x08);
	CHECK(status_of(0, BH_OP_DISCONNECT) == 0x12);
	disconnect(0, 0x0123, 0x13);
	CHECK(status_of(0, BH_OP_DISCONNECT) == 0x02);
	clear();
	disconnect(0, H[0], 0x13);
	SEQ(0, CS, 0x05);
	CHECK(le16(ev(0, 0x05) + 1) == H[0] && ev(0, 0x05)[3] == 0x16);
	NONE(1);
	settle();
	SEQ(1, 0x05);
	CHECK(le16(ev(1, 0x05) + 1) == H[1] && ev(1, 0x05)[3] == 0x13);
	CHECK(!D[0].s.conn[0].used && !D[1].s.conn[0].used);
	clear();
	acl(1, H[1], 4, 0);
	settle();
	NONE(0);
	CHECK(D[1].s.st.acl_bad_handle == 1);
	// nothing of an old connection reaches a new one
	if (!le) {
		connect_classic();
		acl(0, H[0], 8, 1);
		disconnect(0, H[0], 0x15);
		disconnect(1, H[1], 0x13);
		clear();
		connect_classic();
		settle();
		NONE(0);
		NONE(1);
	}
}

// ---- range ----
static void t_range(bool le)
{
	uint64_t supervision = le ? 1000 * MS : 20000 * MS;
	if (le)
		setup_le();
	else
		setup_classic();
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	acl(0, H[0], 10, 7);
	run_for(supervision - 10 * MS);
	NONE(0);
	NONE(1);
	// back in time: the connection is there, and what was sent arrives
	btsim_air_restore(&air, &D[0].s, &D[1].s);
	settle();
	SEQ(1, ACL);
	SEQ(0, 0x13);
	run_for(supervision);
	CHECK(D[0].s.conn[0].used && D[1].s.conn[0].used);
	clear();
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	run_for(supervision - 10 * MS);
	NONE(0);
	NONE(1);
	run_for(20 * MS);
	SEQ(0, 0x05);
	SEQ(1, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x08 && ev(1, 0x05)[3] == 0x08);
	// too late to come back, and out of range nothing is found or paged
	btsim_air_restore(&air, &D[0].s, &D[1].s);
	settle();
	CHECK(!D[0].s.conn[0].used);
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	clear();
	create_cmd(0, addr(1), 1);
	run_for(6000 * MS);
	NONE(1);
	CHECK(ev(0, 0x03)[0] == 0x04);
}

// A controller that is reset or switched off goes without a word.
static void t_gone(void)
{
	setup_classic();
	cmd(1, BH_OP_RESET, NULL, 0);
	SEQ(1, CC);
	run_for(19900 * MS);
	NONE(0);
	run_for(200 * MS);
	SEQ(0, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x08);
	setup_le();
	btsim_power_off(&D[0].s);
	run_for(1100 * MS);
	NONE(0);
	SEQ(1, 0x05);
	CHECK(ev(1, 0x05)[3] == 0x08);
	// and can be used again
	host_up(0);
	adv_start(1, 0, 0, NULL);
	clear();
	le_create(0, 0, 0, addr(1));
	settle();
	CHECK(count(1, LE(1)) == 1);
	// switched off while being paged
	setup();
	create_cmd(0, addr(1), 1);
	settle();
	btsim_power_off(&D[1].s);
	run_for(6000 * MS);
	CHECK(count(0, 0x03) == 1 && ev(0, 0x03)[0] != 0);
	// the accept is not heard
	setup();
	create_cmd(0, addr(1), 1);
	settle();
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	clear();
	accept_cmd(1, addr(0), 1);
	run_for(6000 * MS);
	CHECK(ev(1, 0x03)[0] == 0x08 && count(0, 0x03) == 1 && ev(0, 0x03)[0] == 0x04);
	CHECK(!D[0].s.conn[0].used && !D[1].s.conn[0].used);
	// the refusal neither: one completion, not two
	setup();
	create_cmd(0, addr(1), 1);
	settle();
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	clear();
	reject_cmd(1, addr(0), 0x0D);
	run_for(6000 * MS);
	btsim_air_restore(&air, &D[0].s, &D[1].s);
	settle();
	CHECK(count(0, 0x03) == 1);
}

// ---- LE ----
static void t_le_connect(void)
{
	setup();
	le_create(0, 0, 0, addr(1));
	run_for(500 * MS);
	SEQ(0, CS); // not advertising yet
	adv_start(1, 0, 0, NULL);
	settle();
	CHECK(count(0, LE(1)) == 1 && count(1, LE(1)) == 1);
	const uint8_t *r = ev(0, LE(1));
	CHECK(r[0] == 0 && r[3] == 0 && r[4] == 0 && memcmp(r + 5, addr(1), 6) == 0 && le16(r + 11) == 0x18 &&
	      le16(r + 15) == 100);
	r = ev(1, LE(1));
	CHECK(r[0] == 0 && r[3] == 1 && r[4] == 0 && memcmp(r + 5, addr(0), 6) == 0);
	CHECK(!D[1].s.adv.enabled); // 7.8.9: the connection ends advertising
	clear();
	adv_start(1, 0, 0, NULL);
	le_create(0, 0, 0, addr(1));
	CHECK(status_of(0, BH_OP_LE_CREATE_CONNECTION) == 0x0B);
	run_for(500 * MS);
	CHECK(count(1, LE(1)) == 0);
	// random addresses at both ends
	static const uint8_t ra[6] = { 1, 2, 3, 4, 5, 0xC6 }, rb[6] = { 7, 8, 9, 1, 2, 0xC3 };
	setup();
	cmd(0, BH_OP_LE_SET_RANDOM_ADDRESS, ra, 6);
	cmd(1, BH_OP_LE_SET_RANDOM_ADDRESS, rb, 6);
	adv_start(1, 0, 1, NULL);
	clear();
	le_create(0, 0, 0, rb); // public: not that one
	run_for(300 * MS);
	CHECK(count(0, LE(1)) == 0);
	cmd(0, BH_OP_LE_CREATE_CONNECTION_CANCEL, NULL, 0);
	clear();
	uint8_t p[25] = { 0x60, 0, 0x30, 0, 0, 1 };
	memcpy(p + 6, rb, 6);
	p[12] = 1;
	p[19] = 100;
	cmd(0, BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
	settle();
	CHECK(ev(0, LE(1))[4] == 1 && memcmp(ev(0, LE(1)) + 5, rb, 6) == 0);
	CHECK(ev(1, LE(1))[4] == 1 && memcmp(ev(1, LE(1)) + 5, ra, 6) == 0);
	// by the accept list (initiator filter policy 1)
	setup();
	uint8_t e[7] = { 0 };
	memcpy(e + 1, addr(1), 6);
	cmd(0, 0x2011, e, 7);
	adv_start(1, 0, 0, NULL);
	le_create(0, 1, 0, NULL);
	settle();
	CHECK(count(1, LE(1)) == 1);
}

static void t_le_adv_types(void)
{
	// not connectable: ADV_SCAN_IND, ADV_NONCONN_IND
	for (uint8_t type = 2; type <= 3; type++) {
		setup();
		adv_start(1, type, 0, NULL);
		le_create(0, 0, 0, addr(1));
		run_for(500 * MS);
		CHECK(count(0, LE(1)) == 0 && count(1, LE(1)) == 0);
	}
	// directed at somebody else, then at us
	static const uint8_t other[6] = { 9, 9, 9, 9, 9, 9 };
	setup();
	adv_start(1, 1, 0, other);
	le_create(0, 0, 0, addr(1));
	run_for(500 * MS);
	CHECK(count(1, LE(1)) == 0);
	CMD(1, 0x200A, 0);
	adv_start(1, 4, 0, addr(0));
	settle();
	CHECK(count(1, LE(1)) == 1);
}

static void scan_start(int d, uint8_t type)
{
	CMD(d, BH_OP_LE_SET_SCAN_PARAMETERS, type, 0x12, 0, 0x12, 0, 0, 0);
	CMD(d, BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
}

static void t_le_scan(void)
{
	setup();
	scan_start(0, 1);
	settle();
	CHECK(count(0, LE(2)) == 0);
	static const uint8_t rb[6] = { 7, 8, 9, 1, 2, 0xC3 };
	cmd(1, BH_OP_LE_SET_RANDOM_ADDRESS, rb, 6);
	uint8_t rsp[32] = { 4, 3, 0x09, 'H', 'i' };
	cmd(1, 0x2009, rsp, sizeof rsp);
	adv_start(1, 0, 1, NULL);
	clear();
	run_for(50 * MS);
	SEQ(0, LE(2), LE(2));
	const uint8_t *r = D[0].pk[0] + 4; // count, type, address type, address, length, data
	CHECK(r[0] == 1 && r[1] == 0 && r[2] == 1 && memcmp(r + 3, rb, 6) == 0 && r[9] == 3 && r[11] == 0x01);
	r = D[0].pk[1] + 4;
	CHECK(r[1] == 4 && r[9] == 4 && r[12] == 'H');
	clear();
	run_for(500 * MS);
	CHECK(count(0, LE(2)) > 4);
	CMD(1, 0x200A, 0);
	settle();
	clear();
	run_for(500 * MS);
	NONE(0);
	// what is not scannable gets no scan response
	adv_start(1, 3, 0, NULL);
	clear();
	run_for(50 * MS);
	SEQ(0, LE(2));
	CHECK(ev(0, LE(2))[1] == 3);
}

// Vol 6 Part B 4.3.3: a scanner reports directed advertising only when the target address
// is its own, the one it scans with.
static void t_le_scan_directed(void)
{
	static const uint8_t other[6] = { 9, 9, 9, 9, 9, 9 }, mine[6] = { 1, 2, 3, 4, 5, 0xC6 };
	for (uint8_t own = 0; own <= 1; own++) {
		for (int which = 0; which < 3; which++) { // somebody else, our public, our random
			setup();
			cmd(0, BH_OP_LE_SET_RANDOM_ADDRESS, mine, 6);
			CMD(0, BH_OP_LE_SET_SCAN_PARAMETERS, 0, 0x12, 0, 0x12, 0, own, 0);
			CMD(0, BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
			uint8_t p[15] = { 0x20, 0, 0x30, 0, 1, 0, (uint8_t)(which == 2) };
			memcpy(p + 7, which == 0 ? other : which == 1 ? addr(0) : mine, 6);
			p[13] = 7;
			cmd(1, 0x2006, p, sizeof p);
			CMD(1, 0x200A, 1);
			clear();
			run_for(100 * MS);
			bool for_us = which == 1 + own;
			CHECK((count(0, LE(2)) > 0) == for_us);
			CHECK(!for_us || (ev(0, LE(2))[1] == 1 && !memcmp(ev(0, LE(2)) + 3, addr(1), 6)));
		}
	}
}

// A controller with no public address (7.4.6 answers zeroes) is LE only, and what would
// use that address is refused (7.8.9, 7.8.11 and 7.8.12).
static void t_no_public_address(void)
{
	static const uint8_t ra[6] = { 1, 2, 3, 4, 5, 0xC6 };
	setup();
	D[0].s.cfg.no_public_addr = true;
	clear();
	cmd(0, BH_OP_READ_BD_ADDR, NULL, 0);
	cmd(0, BH_OP_READ_LOCAL_FEATURES, NULL, 0);
	static const uint8_t zero[6];
	CHECK(D[0].count == 2 && status_of(0, BH_OP_READ_BD_ADDR) == 0 && !memcmp(D[0].pk[0] + 7, zero, 6));
	CHECK(D[0].pk[1][7 + 4] & 0x20); // BR/EDR Not Supported
	// scanning and connecting from the public address
	CMD(0, BH_OP_LE_SET_SCAN_PARAMETERS, 0, 0x12, 0, 0x12, 0, 0, 0);
	CMD(0, BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(0, BH_OP_LE_SET_SCAN_ENABLE) == 0x12 && !D[0].s.scan.enabled);
	le_create(0, 0, 0, addr(1));
	CHECK(status_of(0, BH_OP_LE_CREATE_CONNECTION) == 0x12 && !D[0].s.creating.pending);
	adv_start(0, 0, 0, NULL);
	CHECK(status_of(0, 0x200A) == 0x12 && !D[0].s.adv.enabled);
	// from a random address that has not been set
	uint8_t p[25] = { 0x60, 0, 0x30, 0, 0, 0 };
	memcpy(p + 6, addr(1), 6);
	p[12] = 1;
	p[13] = 0x18;
	p[15] = 0x28;
	p[19] = 100;
	cmd(0, BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
	CHECK(status_of(0, BH_OP_LE_CREATE_CONNECTION) == 0x12 && !D[0].s.creating.pending);
	cmd(0, BH_OP_LE_SET_RANDOM_ADDRESS, ra, 6);
	CHECK(status_of(0, BH_OP_LE_SET_RANDOM_ADDRESS) == 0);
	cmd(0, BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
	CHECK(status_of(0, BH_OP_LE_CREATE_CONNECTION) == 0 && D[0].s.creating.pending);
	// 7.8.4: not while initiating
	cmd(0, BH_OP_LE_SET_RANDOM_ADDRESS, addr(1), 6);
	CHECK(status_of(0, BH_OP_LE_SET_RANDOM_ADDRESS) == 0x0C && !memcmp(D[0].s.random_addr, ra, 6));
	adv_start(1, 0, 0, NULL);
	settle();
	CHECK(count(1, LE(1)) == 1 && !memcmp(ev(1, LE(1)) + 5, ra, 6) && ev(1, LE(1))[4] == 1);
	cmd(0, BH_OP_LE_SET_RANDOM_ADDRESS, addr(1), 6); // and again afterwards
	CHECK(status_of(0, BH_OP_LE_SET_RANDOM_ADDRESS) == 0);
}

static void t_adv_refused(void)
{
	setup();
	static const uint8_t bad[][15] = {
		{ 0x20, 0, 0x30, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0 }, // type
		{ 0x20, 0, 0x30, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 7, 0 }, // own address type
		{ 0x20, 0, 0x30, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 7, 0 }, // peer address type
		{ 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, // no channel
		{ 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0 }, // channel map
		{ 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 4 }, // filter policy
		{ 0x1F, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0 }, // interval
		{ 0x30, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0 }, // minimum above maximum
		{ 0x20, 0, 0x01, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0 },
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		clear();
		cmd(0, 0x2006, bad[i], 15);
		CHECK(status_of(0, 0x2006) == 0x12);
	}
	adv_start(0, 0, 1, NULL); // random own address, none set
	CHECK(status_of(0, 0x200A) == 0x12);
	CHECK(!D[0].s.adv.enabled);
	adv_start(0, 0, 0, NULL);
	CHECK(status_of(0, 0x200A) == 0);
	clear();
	adv_start(0, 0, 0, NULL);
	CHECK(count(0, CC) == 3 && D[0].count == 3 && D[0].pk[0][6] == 0x0C);
}

static void update(int d, uint16_t h, uint16_t min, uint16_t max, uint16_t latency, uint16_t timeout)
{
	uint8_t p[14] = { (uint8_t)h,       (uint8_t)(h >> 8),       (uint8_t)min,     (uint8_t)(min >> 8),
			  (uint8_t)max,     (uint8_t)(max >> 8),     (uint8_t)latency, (uint8_t)(latency >> 8),
			  (uint8_t)timeout, (uint8_t)(timeout >> 8) };
	cmd(d, 0x2013, p, sizeof p);
}

static void t_le_update(void)
{
	setup_le();
	update(1, H[1], 0x30, 0x40, 2, 300);
	settle();
	SEQ(1, CS, LE(3));
	SEQ(0, LE(3));
	const uint8_t *r = ev(0, LE(3));
	CHECK(r[0] == 0 && le16(r + 1) == H[0] && le16(r + 3) == 0x40 && le16(r + 5) == 2 && le16(r + 7) == 300);
	CHECK(le16(ev(1, LE(3)) + 1) == H[1]);
	// the new supervision timeout counts
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	clear();
	run_for(2900 * MS);
	NONE(0);
	run_for(200 * MS);
	CHECK(ev(0, 0x05)[3] == 0x08);
	setup_le();
	static const uint16_t bad[][4] = { { 5, 0x40, 0, 100 }, { 6, 0x0C81, 0, 100 }, { 0x40, 0x30, 0, 100 },
					   { 6, 0x40, 500, 100 }, { 6, 0x40, 0, 9 }, { 6, 0x40, 0, 0x0C81 } };
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		clear();
		update(0, H[0], bad[i][0], bad[i][1], bad[i][2], bad[i][3]);
		CHECK(status_of(0, 0x2013) == 0x12);
	}
	update(0, 0x0123, 6, 0x40, 0, 100);
	CHECK(status_of(0, 0x2013) == 0x02);
	setup_classic();
	update(0, H[0], 6, 0x40, 0, 100);
	CHECK(status_of(0, 0x2013) == 0x02);
}

// ---- inquiry, names, features ----
static void t_discover(void)
{
	setup();
	CMD(0, BH_OP_WRITE_INQUIRY_MODE, 2);
	uint8_t eir[241] = { 0, 5, 0x09, 'P', 'e', 'e', 'r' };
	cmd(1, BH_OP_WRITE_EXTENDED_INQUIRY, eir, sizeof eir);
	CMD(1, 0x0C24, 0x04, 0x04, 0x24);
	uint8_t name[248] = "Peer One";
	cmd(1, BH_OP_WRITE_LOCAL_NAME, name, sizeof name);
	CMD(1, BH_OP_WRITE_SCAN_ENABLE, 2); // pages only
	clear();
	CMD(0, BH_OP_INQUIRY, 0x33, 0x8B, 0x9E, 2, 0);
	run_for(3000 * MS);
	SEQ(0, CS, 0x01);
	CMD(1, BH_OP_WRITE_SCAN_ENABLE, 3);
	clear();
	CMD(0, BH_OP_INQUIRY, 0x33, 0x8B, 0x9E, 2, 0);
	run_for(3000 * MS);
	SEQ(0, CS, 0x2F, 0x01);
	const uint8_t *r = ev(0, 0x2F);
	CHECK(memcmp(r + 1, addr(1), 6) == 0 && r[9] == 0x04 && r[11] == 0x24 && r[17] == 'P');
	NONE(1);
	uint8_t q[10] = { 0 };
	memcpy(q, addr(1), 6);
	clear();
	cmd(0, BH_OP_REMOTE_NAME_REQUEST, q, 10);
	settle();
	SEQ(0, CS, 0x3D, 0x07); // 7.7.50: the host features, then the name
	CHECK(strcmp((const char *)ev(0, 0x07) + 7, "Peer One") == 0 && ev(0, 0x07)[0] == 0);
	CHECK(ev(0, 0x3D)[6] == 0x09); // Simple Pairing and Secure Connections hosts
	CMD(1, BH_OP_WRITE_SCAN_ENABLE, 1);
	clear();
	cmd(0, BH_OP_REMOTE_NAME_REQUEST, q, 10);
	run_for(5100 * MS);
	SEQ(0, CS);
	run_for(50 * MS);
	CHECK(ev(0, 0x07)[0] == 0x04);
}

static void t_features(void)
{
	setup_classic();
	handle_cmd(0, 0x041B, H[0]);
	settle();
	SEQ(0, CS, 0x0B);
	const uint8_t *r = ev(0, 0x0B);
	CHECK(r[0] == 0 && le16(r + 1) == H[0] && (r[3] & 0x04) && (r[9] & 0x08) && (r[10] & 0x80));
	NONE(1);
	CMD(1, BH_OP_WRITE_SC_HOST_SUPPORT, 0);
	clear();
	CMD(0, 0x041C, (uint8_t)H[0], (uint8_t)(H[0] >> 8), 1);
	settle();
	r = ev(0, 0x23);
	CHECK(r[0] == 0 && r[3] == 1 && r[4] == 2 && r[5] == 0x01);
	handle_cmd(0, 0x041B, 0x0123);
	CHECK(status_of(0, 0x041B) == 0x02);
	setup_le();
	handle_cmd(0, 0x041B, H[0]);
	CHECK(status_of(0, 0x041B) == 0x02);
	// the controller's own pages, and what the host may set
	setup();
	CMD(0, 0x1004, 2);
	CHECK(status_of(0, 0x1004) == 0 && D[0].pk[0][10] == 0x01);
	CMD(0, 0x1004, 3);
	CHECK(status_of(0, 0x1004) == 0x12);
	CMD(0, BH_OP_WRITE_SIMPLE_PAIRING_MODE, 2);
	CHECK(status_of(0, BH_OP_WRITE_SIMPLE_PAIRING_MODE) == 0x12);
	CMD(0, BH_OP_WRITE_SC_HOST_SUPPORT, 2);
	CHECK(status_of(0, BH_OP_WRITE_SC_HOST_SUPPORT) == 0x12);
	CMD(0, 0x1804, 2);
	CHECK(status_of(0, 0x1804) == 0x12);
}

// ---- pairing ----
#define AUTH 0x0411
#define ENCRYPT 0x0413
#define LK_NEG 0x040C
#define PIN_NEG 0x040E
#define IO_REPLY 0x042B
#define CONFIRM 0x042C
#define CONFIRM_NEG 0x042D
#define PASSKEY_NEG 0x042F
#define IO_NEG 0x0434

static void reply(int d, uint16_t op, int about) { cmd(d, op, addr(about), 6); }
static void key_reply(int d, int about, const uint8_t *key)
{
	uint8_t p[22];
	memcpy(p, addr(about), 6);
	memcpy(p + 6, key, 16);
	cmd(d, BH_OP_LINK_KEY_REPLY, p, sizeof p);
}
static void io_reply(int d, int about, uint8_t io, uint8_t authreq)
{
	uint8_t p[9];
	memcpy(p, addr(about), 6);
	p[6] = io;
	p[7] = 0;
	p[8] = authreq;
	cmd(d, IO_REPLY, p, sizeof p);
}
static void pin_reply(int d, int about, const char *pin, uint8_t len)
{
	uint8_t p[23] = { 0 };
	memcpy(p, addr(about), 6);
	p[6] = len;
	memcpy(p + 7, pin, strlen(pin));
	cmd(d, BH_OP_PIN_CODE_REPLY, p, sizeof p);
}
static void passkey_reply(int d, int about, uint32_t key)
{
	uint8_t p[10] = { 0 };
	memcpy(p, addr(about), 6);
	for (int i = 0; i < 4; i++)
		p[6 + i] = (uint8_t)(key >> 8 * i);
	cmd(d, BH_OP_USER_PASSKEY_REPLY, p, sizeof p);
}
static uint32_t le32(const uint8_t *p) { return (uint32_t)le16(p) | (uint32_t)le16(p + 2) << 16; }

// Up to where the association model shows: 0 asks, both have no key, both answer with
// their capabilities. The events of Vol 2 Part F 4.2.1 and 4.2.7.
static void to_stage_one(uint8_t io0, uint8_t req0, uint8_t io1, uint8_t req1)
{
	clear();
	handle_cmd(0, AUTH, H[0]);
	SEQ(0, CS, 0x17);
	CHECK(memcmp(ev(0, 0x17), addr(1), 6) == 0);
	clear();
	reply(0, LK_NEG, 1);
	SEQ(0, CC, 0x31);
	NONE(1);
	clear();
	io_reply(0, 1, io0, req0);
	settle();
	SEQ(0, CC);
	SEQ(1, 0x32, 0x31);
	const uint8_t *r = ev(1, 0x32);
	CHECK(memcmp(r, addr(0), 6) == 0 && r[6] == io0 && r[7] == 0 && r[8] == req0);
	clear();
	io_reply(1, 0, io1, req1);
	settle();
	CHECK(count(0, 0x32) == 1 && ev(0, 0x32)[6] == io1 && ev(0, 0x32)[8] == req1);
}

static uint8_t KEY[16], KEYTYPE;
// Both hosts have been told of success and hold the same key.
static void check_paired(void)
{
	CHECK(count(0, 0x36) == 1 && ev(0, 0x36)[0] == 0 && memcmp(ev(0, 0x36) + 1, addr(1), 6) == 0);
	CHECK(count(1, 0x36) == 1 && ev(1, 0x36)[0] == 0);
	CHECK(count(0, 0x18) == 1 && count(1, 0x18) == 1);
	CHECK(memcmp(ev(0, 0x18), addr(1), 6) == 0 && memcmp(ev(1, 0x18), addr(0), 6) == 0);
	CHECK(memcmp(ev(0, 0x18) + 6, ev(1, 0x18) + 6, 17) == 0);
	memcpy(KEY, ev(0, 0x18) + 6, 16);
	KEYTYPE = ev(0, 0x18)[22];
	CHECK(count(0, 0x06) == 1 && ev(0, 0x06)[0] == 0 && le16(ev(0, 0x06) + 1) == H[0] && count(1, 0x06) == 0);
}
static void check_failed(uint8_t status)
{
	CHECK(count(0, 0x36) == 1 && ev(0, 0x36)[0] == status && count(1, 0x36) == 1 && ev(1, 0x36)[0] == status);
	CHECK(count(0, 0x06) == 1 && ev(0, 0x06)[0] == status);
	CHECK(count(0, 0x18) == 0 && count(1, 0x18) == 0);
}

static void numeric(uint8_t io0, uint8_t req0, uint8_t io1, uint8_t req1, uint8_t type)
{
	setup_classic();
	to_stage_one(io0, req0, io1, req1);
	SEQ(0, 0x32, 0x33);
	SEQ(1, CC, 0x33);
	CHECK(le32(ev(0, 0x33) + 6) == le32(ev(1, 0x33) + 6) && le32(ev(0, 0x33) + 6) < 1000000);
	clear();
	reply(0, CONFIRM, 1);
	settle();
	SEQ(0, CC);
	NONE(1);
	clear();
	reply(1, CONFIRM, 0);
	settle();
	SEQ(1, CC, 0x36, 0x18);
	SEQ(0, 0x36, 0x18, 0x06);
	check_paired();
	CHECK(KEYTYPE == type);
}

static void t_numeric(void)
{
	// DisplayYesNo is 1, NoInputNoOutput 3; authentication requirements with bit 0
	// ask for protection against someone in the middle.
	numeric(1, 5, 1, 5, 0x08); // numeric comparison, authenticated
	numeric(1, 4, 1, 4, 0x07); // neither asks: just works
	numeric(3, 5, 1, 5, 0x07); // no display or keys: just works
	numeric(1, 5, 0, 5, 0x07); // display only cannot say yes
	numeric(2, 4, 1, 4, 0x07); // a keyboard, but nobody asks
	numeric(2, 5, 3, 5, 0x07);
}

static void passkey(uint8_t io0, uint8_t io1, bool kb0, bool kb1)
{
	setup_classic();
	to_stage_one(io0, 1, io1, 0);
	CHECK(count(0, 0x34) == kb0 && count(0, 0x3B) == !kb0);
	CHECK(count(1, 0x34) == kb1 && count(1, 0x3B) == !kb1);
	uint32_t key = !kb0 ? le32(ev(0, 0x3B) + 6) : !kb1 ? le32(ev(1, 0x3B) + 6) : 123456;
	CHECK(key < 1000000);
	clear();
	// the one who was shown it has nothing to answer
	if (!kb0) {
		passkey_reply(0, 1, key);
		CHECK(status_of(0, BH_OP_USER_PASSKEY_REPLY) == 0x0C);
	}
	clear();
	if (kb0) {
		passkey_reply(0, 1, key);
		settle();
		if (kb1) {
			SEQ(0, CC);
			NONE(1);
			passkey_reply(0, 1, key); // twice is once
			CHECK(status_of(0, BH_OP_USER_PASSKEY_REPLY) == 0x0C);
			clear();
		}
	}
	if (kb1)
		passkey_reply(1, 0, key);
	settle();
	check_paired();
	CHECK(KEYTYPE == 0x08);
	// and wrong
	setup_classic();
	to_stage_one(io0, 1, io1, 0);
	key = !kb0 ? le32(ev(0, 0x3B) + 6) : !kb1 ? le32(ev(1, 0x3B) + 6) : 123456;
	clear();
	if (kb0)
		passkey_reply(0, 1, kb1 ? key : (key + 1) % 1000000);
	if (kb1)
		passkey_reply(1, 0, (key + 1) % 1000000);
	settle();
	check_failed(0x05);
}

static void t_passkey(void)
{
	passkey(0, 2, false, true); // display, keyboard
	passkey(2, 0, true, false);
	passkey(1, 2, false, true);
	passkey(2, 1, true, false);
	passkey(2, 2, true, true); // two keyboards: the user types the same on both
	setup_classic();
	to_stage_one(0, 1, 2, 1);
	clear();
	passkey_reply(1, 0, 1000000);
	CHECK(status_of(1, BH_OP_USER_PASSKEY_REPLY) == 0x12);
	clear();
	reply(1, PASSKEY_NEG, 0);
	settle();
	check_failed(0x05);
}

static void t_pairing_refused(void)
{
	for (int who = 0; who < 2; who++) {
		setup_classic();
		to_stage_one(1, 5, 1, 5);
		clear();
		reply(who, CONFIRM_NEG, !who);
		settle();
		check_failed(0x05);
		// and it can be started again
		to_stage_one(1, 5, 1, 5);
	}
	// capabilities refused, by either, with the reason given
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	clear();
	uint8_t p[7];
	memcpy(p, addr(1), 6);
	p[6] = 0x18;
	cmd(0, IO_NEG, p, 7);
	settle();
	CHECK(ev(0, 0x36)[0] == 0x18 && ev(0, 0x06)[0] == 0x18);
	NONE(1); // the other end never heard of it
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	io_reply(0, 1, 1, 5);
	settle();
	clear();
	memcpy(p, addr(0), 6);
	cmd(1, IO_NEG, p, 7);
	settle();
	check_failed(0x18);
	// impossible capabilities
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	io_reply(0, 1, 4, 0);
	CHECK(status_of(0, IO_REPLY) == 0x12);
	io_reply(0, 1, 1, 6);
	CHECK(status_of(0, IO_REPLY) == 0x12);
	uint8_t q[9] = { 0 };
	memcpy(q, addr(1), 6);
	q[6] = 1;
	q[7] = 4;
	cmd(0, IO_REPLY, q, 9);
	CHECK(status_of(0, IO_REPLY) == 0x12);
}

static void t_wrong_reply(void)
{
	setup_classic();
	static const uint16_t ops[] = { LK_NEG, PIN_NEG, CONFIRM, CONFIRM_NEG, PASSKEY_NEG };
	for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		clear();
		reply(0, ops[i], 1); // nothing was asked
		CHECK(status_of(0, ops[i]) == 0x0C && D[0].count == 1);
		clear();
		reply(0, ops[i], 0); // no connection with that address
		CHECK(status_of(0, ops[i]) == 0x02 && D[0].count == 1);
	}
	static const uint8_t key[16] = { 1 };
	key_reply(0, 1, key);
	CHECK(status_of(0, BH_OP_LINK_KEY_REPLY) == 0x0C);
	pin_reply(0, 1, "1234", 4);
	CHECK(status_of(0, BH_OP_PIN_CODE_REPLY) == 0x0C);
	passkey_reply(0, 1, 1);
	CHECK(status_of(0, BH_OP_USER_PASSKEY_REPLY) == 0x0C);
	settle();
	NONE(1);
	// the wrong side of a procedure
	handle_cmd(0, AUTH, H[0]);
	clear();
	reply(1, LK_NEG, 0);
	CHECK(status_of(1, LK_NEG) == 0x0C);
	handle_cmd(0, AUTH, H[0]);
	CHECK(status_of(0, AUTH) == 0x23);
	handle_cmd(1, AUTH, H[1]);
	CHECK(status_of(1, AUTH) == 0x23);
	handle_cmd(0, AUTH, 0x0123);
	CHECK(status_of(0, AUTH) == 0x02);
	setup_le();
	handle_cmd(0, AUTH, H[0]);
	CHECK(status_of(0, AUTH) == 0x02);
	reply(0, LK_NEG, 1);
	CHECK(status_of(0, LK_NEG) == 0x02);
}

// Pairs the two and leaves the key in KEY.
static void pair(void)
{
	to_stage_one(3, 4, 3, 4);
	reply(0, CONFIRM, 1);
	reply(1, CONFIRM, 0);
	settle();
	check_paired();
	clear();
}

static void t_link_key(void)
{
	setup_classic();
	pair();
	disconnect(0, H[0], 0x13);
	settle();
	// both hold it
	connect_classic();
	handle_cmd(0, AUTH, H[0]);
	clear();
	key_reply(0, 1, KEY);
	settle();
	SEQ(0, CC);
	SEQ(1, 0x17);
	clear();
	key_reply(1, 0, KEY);
	settle();
	SEQ(1, CC);
	SEQ(0, 0x06);
	CHECK(ev(0, 0x06)[0] == 0);
	// it differs
	uint8_t bad[16];
	memcpy(bad, KEY, 16);
	bad[15] ^= 1;
	handle_cmd(0, AUTH, H[0]);
	key_reply(0, 1, KEY);
	settle();
	clear();
	key_reply(1, 0, bad);
	settle();
	CHECK(ev(0, 0x06)[0] == 0x05);
	// the other has lost it
	handle_cmd(0, AUTH, H[0]);
	key_reply(0, 1, KEY);
	settle();
	clear();
	reply(1, LK_NEG, 0);
	settle();
	SEQ(1, CC);
	SEQ(0, 0x06);
	CHECK(ev(0, 0x06)[0] == 0x06);
	// the one who asks has lost it: pairing starts afresh, with a new key
	uint8_t old[16];
	memcpy(old, KEY, 16);
	pair();
	CHECK(memcmp(old, KEY, 16) != 0);
}

// PIN pairing, Vol 2 Part F 3: 0 is asked first.
static void to_pin(void)
{
	clear();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	SEQ(0, CS, 0x17, CC, 0x16);
	CHECK(memcmp(ev(0, 0x16), addr(1), 6) == 0);
	NONE(1);
	clear();
}
static void no_ssp(int d)
{
	CMD(d, BH_OP_WRITE_SIMPLE_PAIRING_MODE, 0);
}
static void t_pin(void)
{
	for (int off = 0; off < 2; off++) { // either side without Simple Pairing
		setup_classic();
		no_ssp(off);
		to_pin();
		pin_reply(0, 1, "1234", 4);
		settle();
		SEQ(0, CC);
		SEQ(1, 0x16);
		CHECK(memcmp(ev(1, 0x16), addr(0), 6) == 0);
		clear();
		pin_reply(1, 0, "1234", 4);
		settle();
		SEQ(1, CC, 0x18);
		SEQ(0, 0x18, 0x06);
		CHECK(ev(0, 0x18)[22] == 0x00 && memcmp(ev(0, 0x18) + 6, ev(1, 0x18) + 6, 17) == 0);
		CHECK(ev(0, 0x06)[0] == 0);
	}
	static const struct { const char *pin; uint8_t len; } wrong[] = { { "1235", 4 }, { "123", 3 }, { "12340", 5 } };
	for (size_t i = 0; i < 3; i++) {
		setup_classic();
		no_ssp(0);
		to_pin();
		pin_reply(0, 1, "1234", 4);
		settle();
		clear();
		pin_reply(1, 0, wrong[i].pin, wrong[i].len);
		settle();
		SEQ(0, 0x06);
		CHECK(ev(0, 0x06)[0] == 0x05 && count(1, 0x18) == 0);
	}
	setup_classic();
	no_ssp(0);
	to_pin();
	pin_reply(0, 1, "1234", 0);
	CHECK(status_of(0, BH_OP_PIN_CODE_REPLY) == 0x12);
	pin_reply(0, 1, "1234", 17);
	CHECK(status_of(0, BH_OP_PIN_CODE_REPLY) == 0x12);
	clear();
	reply(0, PIN_NEG, 1);
	settle();
	SEQ(0, CC, 0x06);
	CHECK(ev(0, 0x06)[0] == 0x06);
	NONE(1);
	to_pin();
	pin_reply(0, 1, "0000", 4);
	settle();
	clear();
	reply(1, PIN_NEG, 0);
	settle();
	SEQ(1, CC);
	SEQ(0, 0x06);
	CHECK(ev(0, 0x06)[0] == 0x18);
}

static void t_knobs(void)
{
	// a device that pairs with a PIN although both have Simple Pairing on
	setup_classic();
	D[1].s.cfg.legacy_pin = true;
	to_pin();
	// debug keys
	setup_classic();
	CMD(1, 0x1804, 1);
	pair();
	CHECK(KEYTYPE == 0x03);
	// a forced key type, and no Secure Connections on one side
	setup_classic();
	D[0].s.cfg.key_type = 0x06;
	pair();
	CHECK(KEYTYPE == 0x06);
	setup_classic();
	CMD(1, BH_OP_WRITE_SC_HOST_SUPPORT, 0);
	pair();
	CHECK(KEYTYPE == 0x04);
}

static void encrypt(int d, uint8_t on)
{
	CMD(d, ENCRYPT, (uint8_t)H[d], (uint8_t)(H[d] >> 8), on);
}
// A key from a PIN never gives AES-CCM, whatever else both sides have switched on.
static void t_pin_encrypts_with_e0(void)
{
	setup_classic();
	D[1].s.cfg.legacy_pin = true;
	to_pin();
	pin_reply(0, 1, "1234", 4);
	settle();
	pin_reply(1, 0, "1234", 4);
	settle();
	clear();
	encrypt(0, 1);
	settle();
	CHECK(ev(0, 0x08)[0] == 0 && ev(0, 0x08)[3] == 1 && ev(1, 0x08)[3] == 1);
}
static int key_size(int d)
{
	clear();
	handle_cmd(d, BH_OP_READ_ENCRYPTION_KEY_SIZE, H[d]);
	return status_of(d, BH_OP_READ_ENCRYPTION_KEY_SIZE) ? -1 : D[d].pk[0][9];
}

static void t_encrypt(void)
{
	setup_classic();
	encrypt(0, 1); // not before an authentication
	settle();
	SEQ(0, CS, 0x08);
	CHECK(ev(0, 0x08)[0] == 0x06 && ev(0, 0x08)[3] == 0);
	NONE(1);
	pair();
	CHECK(key_size(0) == -1 && status_of(0, BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0x2F);
	clear();
	encrypt(0, 1);
	settle();
	SEQ(0, CS, 0x08);
	SEQ(1, 0x08);
	CHECK(ev(0, 0x08)[0] == 0 && ev(0, 0x08)[3] == 2 && le16(ev(0, 0x08) + 1) == H[0] && le16(ev(1, 0x08) + 1) == H[1]);
	CHECK(key_size(0) == 16 && key_size(1) == 16);
	// with Secure Connections it stays on
	clear();
	encrypt(0, 0);
	CHECK(status_of(0, ENCRYPT) == 0x25);
	encrypt(0, 2);
	CHECK(status_of(0, ENCRYPT) == 0x12);
	CMD(0, ENCRYPT, 0x23, 0x01, 1);
	CHECK(status_of(0, ENCRYPT) == 0x02);
	handle_cmd(0, BH_OP_READ_ENCRYPTION_KEY_SIZE, 0x0123);
	CHECK(status_of(0, BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0x02);
	// without it: E0, off again, and a short key as either end has it
	setup_classic();
	CMD(1, BH_OP_WRITE_SC_HOST_SUPPORT, 0);
	D[1].s.cfg.key_size = 7;
	D[0].s.cfg.key_size = 12;
	pair();
	encrypt(1, 1);
	settle();
	CHECK(ev(0, 0x08)[3] == 1 && ev(1, 0x08)[3] == 1);
	CHECK(key_size(0) == 7 && key_size(1) == 7);
	clear();
	encrypt(0, 0);
	settle();
	CHECK(ev(0, 0x08)[0] == 0 && ev(0, 0x08)[3] == 0 && ev(1, 0x08)[3] == 0);
	CHECK(key_size(0) == -1);
	setup_le();
	encrypt(0, 1);
	CHECK(status_of(0, ENCRYPT) == 0x02);
	handle_cmd(0, BH_OP_READ_ENCRYPTION_KEY_SIZE, H[0]);
	CHECK(status_of(0, BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0x02);
}

// Somebody does not answer: 30 seconds (Vol 2 Part C 2.4.1).
static void t_lmp_timeout(void)
{
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	clear();
	run_for(29900 * MS);
	NONE(0);
	run_for(200 * MS);
	SEQ(0, 0x06);
	CHECK(ev(0, 0x06)[0] == 0x22);
	NONE(1);
	reply(0, LK_NEG, 1);
	CHECK(status_of(0, LK_NEG) == 0x0C);
	// during Simple Pairing both hosts hear of it
	setup_classic();
	to_stage_one(1, 5, 1, 5);
	reply(0, CONFIRM, 1);
	clear();
	run_for(30100 * MS);
	check_failed(0x22);
	// a PIN that is not typed
	setup_classic();
	no_ssp(0);
	to_pin();
	pin_reply(0, 1, "1234", 4);
	clear();
	run_for(30100 * MS);
	CHECK(ev(0, 0x06)[0] == 0x22);
}

// Out of range in the middle of pairing, and a disconnection in the middle of it.
static void t_pairing_cut(void)
{
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	clear();
	io_reply(0, 1, 1, 5);
	run_for(21000 * MS);
	SEQ(0, CC, 0x05);
	SEQ(1, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x08);
	setup_classic();
	handle_cmd(0, AUTH, H[0]);
	reply(0, LK_NEG, 1);
	io_reply(0, 1, 1, 5);
	clear();
	disconnect(1, H[1], 0x13); // before what 0 said has arrived
	settle();
	SEQ(1, CS, 0x05);
	SEQ(0, 0x05);
	clear();
	run_for(40000 * MS);
	NONE(0);
	NONE(1);
}

// Only so much can be on its way.
static void t_flood(void)
{
	setup_classic();
	btsim_air_cut(&air, &D[0].s, &D[1].s);
	for (unsigned i = 0; i < BTSIM_INBOX + 10; i++) {
		clear();
		handle_cmd(0, 0x041B, H[0]);
	}
	CHECK(D[0].s.st.inbox_full == 10);
	btsim_air_restore(&air, &D[0].s, &D[1].s);
	clear();
	settle();
	CHECK(count(0, 0x0B) == BTSIM_INBOX);
}

static void t_join(void)
{
	setup_n(BTSIM_AIR_MAX);
	btsim_air_join(&air, &D[0].s);
	CHECK(air.n == BTSIM_AIR_MAX && D[0].s.air_index == 0);
	init_dev(BTSIM_AIR_MAX);
	btsim_air_join(&air, &D[BTSIM_AIR_MAX].s);
	CHECK(air.n == BTSIM_AIR_MAX && D[BTSIM_AIR_MAX].s.air == NULL);
}

// ---- LE encryption, Vol 6 Part D ----
static void le_encrypt(int d, const uint8_t *ltk)
{
	uint8_t p[28] = { (uint8_t)H[d], (uint8_t)(H[d] >> 8), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	memcpy(p + 12, ltk, 16);
	cmd(d, BH_OP_LE_ENABLE_ENCRYPTION, p, sizeof p);
}
static void ltk_reply(int d, uint16_t h, const uint8_t *ltk)
{
	uint8_t p[18] = { (uint8_t)h, (uint8_t)(h >> 8) };
	memcpy(p + 2, ltk, 16);
	cmd(d, BH_OP_LE_LTK_REPLY, p, sizeof p);
}
static const uint8_t LTK[16] = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 8, 9, 10, 11, 12, 13, 14, 15 };

static void to_ltk(void)
{
	clear();
	le_encrypt(0, LTK);
	settle();
	SEQ(0, CS);
	SEQ(1, LE(5));
	const uint8_t *r = ev(1, LE(5));
	CHECK(le16(r) == H[1] && r[2] == 1 && r[9] == 8 && r[10] == 9 && r[11] == 10);
	clear();
}

static void t_le_encrypt(void)
{
	setup_le();
	to_ltk();
	le_encrypt(0, LTK); // already under way
	CHECK(status_of(0, BH_OP_LE_ENABLE_ENCRYPTION) == 0x0C);
	clear();
	ltk_reply(1, H[1], LTK);
	settle();
	SEQ(1, CC, 0x08);
	SEQ(0, 0x08);
	CHECK(ev(0, 0x08)[0] == 0 && ev(0, 0x08)[3] == 1 && le16(ev(0, 0x08) + 1) == H[0]);
	CHECK(le16(ev(1, CC) + 4) == H[1]);
	// again: the key is refreshed
	to_ltk();
	ltk_reply(1, H[1], LTK);
	settle();
	SEQ(1, CC, 0x30);
	SEQ(0, 0x30);
	CHECK(ev(0, 0x30)[0] == 0 && le16(ev(0, 0x30) + 1) == H[0] && le16(ev(1, 0x30) + 1) == H[1]);
	// and without a key that ends the connection
	to_ltk();
	handle_cmd(1, BH_OP_LE_LTK_NEGATIVE_REPLY, H[1]);
	settle();
	SEQ(1, CC, 0x05);
	SEQ(0, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x06 && ev(1, 0x05)[3] == 0x06);
	// no key the first time: the central hears of it, the connection stays
	setup_le();
	to_ltk();
	handle_cmd(1, BH_OP_LE_LTK_NEGATIVE_REPLY, H[1]);
	settle();
	SEQ(1, CC);
	SEQ(0, 0x08);
	CHECK(ev(0, 0x08)[0] == 0x06 && ev(0, 0x08)[3] == 0 && D[0].s.conn[0].used);
	// a key that does not match
	to_ltk();
	uint8_t other[16];
	memcpy(other, LTK, 16);
	other[0] ^= 1;
	ltk_reply(1, H[1], other);
	settle();
	SEQ(0, 0x05);
	SEQ(1, CC, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x3D && ev(1, 0x05)[3] == 0x3D);
	// a host that has not asked to be asked
	setup_le();
	CMD(1, BH_OP_LE_SET_EVENT_MASK, 0x0F, 0, 0, 0, 0, 0, 0, 0);
	clear();
	le_encrypt(0, LTK);
	settle();
	SEQ(0, CS, 0x08);
	CHECK(ev(0, 0x08)[0] == 0x06);
	NONE(1);
	// who may ask and who may answer
	setup_le();
	le_encrypt(1, LTK);
	CHECK(status_of(1, BH_OP_LE_ENABLE_ENCRYPTION) == 0x0C);
	ltk_reply(1, H[1], LTK);
	CHECK(status_of(1, BH_OP_LE_LTK_REPLY) == 0x0C);
	ltk_reply(1, 0x0123, LTK);
	CHECK(status_of(1, BH_OP_LE_LTK_REPLY) == 0x02);
	to_ltk();
	ltk_reply(0, H[0], LTK);
	CHECK(status_of(0, BH_OP_LE_LTK_REPLY) == 0x0C);
	uint16_t keep0 = H[0];
	H[0] = 0x0123;
	le_encrypt(0, LTK);
	CHECK(status_of(0, BH_OP_LE_ENABLE_ENCRYPTION) == 0x02);
	H[0] = keep0;
	// no answer for 40 seconds: LL procedure timeout (Vol 6 Part B 5.2)
	clear();
	run_for(39800 * MS);
	NONE(0);
	run_for(400 * MS);
	SEQ(0, 0x05);
	CHECK(ev(0, 0x05)[3] == 0x22 && ev(1, 0x05)[3] == 0x22);
	setup_classic();
	le_encrypt(0, LTK);
	CHECK(status_of(0, BH_OP_LE_ENABLE_ENCRYPTION) == 0x02);
}

int main(void)
{
	t_connect_classic();
	t_page_fails();
	t_page_cancel();
	t_slots();
	t_data(false);
	t_data(true);
	t_range(false);
	t_range(true);
	t_gone();
	t_le_connect();
	t_le_adv_types();
	t_le_scan();
	t_le_scan_directed();
	t_no_public_address();
	t_adv_refused();
	t_le_update();
	t_discover();
	t_features();
	t_numeric();
	t_passkey();
	t_pairing_refused();
	t_wrong_reply();
	t_link_key();
	t_pin();
	t_knobs();
	t_pin_encrypts_with_e0();
	t_encrypt();
	t_lmp_timeout();
	t_pairing_cut();
	t_flood();
	t_join();
	t_le_encrypt();
	return check_done();
}
