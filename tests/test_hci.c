// The controller core driven by a scripted controller that can advertise any supported
// commands, withhold command credits, drop answers, send truncated or overlong events and
// lie in Number_Of_Completed_Packets. Packets are fed in exact-size heap buffers so that
// a read past the end is a sanitizer trap.
#include "check.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "bluehen/hci.h"
#include <stdlib.h>

#define MS UINT64_C(1000000)
static uint64_t g_now = 1000 * MS;

#define MAXPK 256
static struct {
	uint8_t pk[MAXPK][600];
	size_t n[MAXPK];
	int count;
	int fail_next_send;
} W; // H4 packets the core sent
static struct {
	uint32_t cookie;
	uint16_t op;
	int status;
	uint8_t ret[64];
	size_t rl;
} done[64];
static int n_done;
static struct { uint16_t handle; bool up; uint8_t status; } cev[32];
static int n_cev;
static struct { uint16_t handle, flags; uint8_t data[300]; size_t len; } arx[32];
static int n_arx;
static struct { uint8_t code; uint8_t p[255]; size_t len; } evs[32];
static int n_evs;
static int n_state;
static enum bh_hci_state last_state;

static struct bh_hci B;

static int cap_send(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	if (W.fail_next_send)
		return -1;
	if (W.count < MAXPK && len <= sizeof W.pk[0]) {
		memcpy(W.pk[W.count], h4, len);
		W.n[W.count++] = len;
	}
	return 0;
}
static void cb_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t rl)
{
	(void)ctx;
	if (n_done < 64) {
		done[n_done].cookie = cookie;
		done[n_done].op = op;
		done[n_done].status = status;
		done[n_done].rl = rl < 64 ? rl : 64;
		if (rl)
			memcpy(done[n_done].ret, ret, done[n_done].rl);
		n_done++;
	}
}
static void cb_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	if (n_evs < 32 && len <= 255) {
		evs[n_evs].code = code;
		evs[n_evs].len = len;
		if (len)
			memcpy(evs[n_evs].p, p, len);
		n_evs++;
	}
}
static void cb_state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	n_state++;
	last_state = s;
}
static void cb_conn(void *ctx, uint16_t h, bool up, uint8_t st)
{
	(void)ctx;
	if (n_cev < 32) {
		cev[n_cev].handle = h;
		cev[n_cev].up = up;
		cev[n_cev].status = st;
		n_cev++;
	}
}
static void cb_acl(void *ctx, uint16_t h, uint16_t fl, const uint8_t *d, size_t n)
{
	(void)ctx;
	if (n_arx < 32 && n <= sizeof arx[0].data) {
		arx[n_arx].handle = h;
		arx[n_arx].flags = fl;
		arx[n_arx].len = n;
		memcpy(arx[n_arx].data, d, n);
		n_arx++;
	}
}
static const struct bh_hci_io IO = { .send = cap_send, .cmd_done = cb_done, .event = cb_event, .state = cb_state,
				     .conn = cb_conn, .acl_rx = cb_acl };

static void feed(const void *pkt, size_t len)
{
	uint8_t *e = malloc(len ? len : 1);
	if (len)
		memcpy(e, pkt, len);
	bh_hci_rx(&B, e, len, g_now);
	free(e);
}
static void evt(uint8_t code, const uint8_t *pr, size_t n)
{
	uint8_t p[3 + 255] = { BH_H4_EVENT, code, (uint8_t)n };
	if (n)
		memcpy(p + 3, pr, n);
	feed(p, 3 + n);
}
static void cc(uint16_t op, uint8_t ncmd, uint8_t status, const uint8_t *ret, size_t rl)
{
	uint8_t p[4 + 251] = { ncmd, (uint8_t)op, (uint8_t)(op >> 8), status };
	if (rl)
		memcpy(p + 4, ret, rl);
	evt(BH_EV_COMMAND_COMPLETE, p, 4 + rl);
}
static void cstat(uint16_t op, uint8_t ncmd, uint8_t status)
{
	uint8_t p[4] = { status, ncmd, (uint8_t)op, (uint8_t)(op >> 8) };
	evt(BH_EV_COMMAND_STATUS, p, 4);
}
static void nocp1(uint16_t handle, uint16_t count)
{
	uint8_t p[5] = { 1, (uint8_t)handle, (uint8_t)(handle >> 8), (uint8_t)count, (uint8_t)(count >> 8) };
	evt(BH_EV_NUM_COMPLETED_PACKETS, p, 5);
}
static void acl_in(uint16_t hf, const uint8_t *d, size_t n)
{
	uint8_t p[5 + 300] = { BH_H4_ACL, (uint8_t)hf, (uint8_t)(hf >> 8), (uint8_t)n, (uint8_t)(n >> 8) };
	if (n)
		memcpy(p + 5, d, n);
	feed(p, 5 + n);
}
static void le_conn_ev(uint8_t status, uint16_t handle, size_t plen)
{
	uint8_t p[19] = { BH_LE_EV_CONNECTION_COMPLETE, status, (uint8_t)handle, (uint8_t)(handle >> 8), 0, 0,
			  1, 2, 3, 4, 5, 6, 0x18, 0, 0, 0, 0x2A, 0, 0 };
	evt(BH_EV_LE_META, p, plen);
}
static void disc_ev(uint8_t status, uint16_t handle, uint8_t reason)
{
	uint8_t p[4] = { status, (uint8_t)handle, (uint8_t)(handle >> 8), reason };
	evt(BH_EV_DISCONNECTION_COMPLETE, p, 4);
}

// ---- the scripted controller ----
static struct sc {
	uint8_t cmds[64], feat[8];
	uint16_t acl_len, acl_pkts, le_len, le_pkts;
	uint8_t ncmd, accept;
	uint16_t silent;        // opcode never answered
	uint16_t bad_status_op; // answered with status 0x0C
	uint16_t short_ret_op;  // answered with one return octet too few
	uint8_t bd_addr[6];
	bool answer;
} S;
static int answered; // index in W of the next command to answer

#define SETCAP(...) SETCAP_(__VA_ARGS__)
#define SETCAP_(o, b) (S.cmds[o] |= (uint8_t)(1u << (b)))
#define CLRCAP(...) CLRCAP_(__VA_ARGS__)
#define CLRCAP_(o, b) (S.cmds[o] &= (uint8_t)~(1u << (b)))
#define SETFEAT(...) SETFEAT_(__VA_ARGS__)
#define SETFEAT_(o, b) (S.feat[o] |= (uint8_t)(1u << (b)))

static void sc_default(void)
{
	memset(&S, 0, sizeof S);
	SETCAP(BH_CMD_INQUIRY);
	SETCAP(BH_CMD_REMOTE_NAME_REQUEST);
	SETCAP(BH_CMD_SET_EVENT_MASK);
	SETCAP(BH_CMD_READ_CLASS_OF_DEVICE);
	SETCAP(BH_CMD_WRITE_INQUIRY_MODE);
	SETCAP(BH_CMD_WRITE_SIMPLE_PAIRING_MODE);
	SETCAP(BH_CMD_WRITE_SC_HOST_SUPPORT);
	SETCAP(BH_CMD_WRITE_LOCAL_NAME);
	SETCAP(BH_CMD_WRITE_EXTENDED_INQUIRY);
	SETCAP(BH_CMD_READ_BUFFER_SIZE);
	SETCAP(BH_CMD_READ_BD_ADDR);
	SETCAP(BH_CMD_WRITE_LE_HOST_SUPPORT);
	SETCAP(BH_CMD_LE_SET_EVENT_MASK);
	SETCAP(BH_CMD_LE_READ_BUFFER_SIZE);
	SETCAP(BH_CMD_LE_READ_LOCAL_FEATURES);
	SETCAP(BH_CMD_LE_READ_ACCEPT_LIST_SIZE);
	SETFEAT(BH_FEAT_LE_CONTROLLER);
	SETFEAT(BH_FEAT_RSSI_INQUIRY);
	SETFEAT(BH_FEAT_EXTENDED_INQUIRY);
	S.acl_len = 251;
	S.acl_pkts = 8;
	S.le_len = 200;
	S.le_pkts = 4;
	S.ncmd = 1;
	S.accept = 8;
	memcpy(S.bd_addr, (const uint8_t[]){ 1, 2, 3, 4, 5, 6 }, 6);
	S.answer = true;
	answered = 0;
}

static uint16_t cmd_op(int i) { return (uint16_t)(W.pk[i][1] | (W.pk[i][2] << 8)); }

// Answer every command not answered yet, until the core stops sending.
static void sc_run(void)
{
	for (int guard = 0; guard < 200 && S.answer; guard++) {
		while (answered < W.count && W.pk[answered][0] != BH_H4_COMMAND)
			answered++;
		if (answered >= W.count)
			return;
		int i = answered++;
		uint16_t op = cmd_op(i);
		if (op == S.silent)
			continue;
		uint8_t ret[80] = { 0 };
		size_t rl = 0;
		uint8_t st = op == S.bad_status_op ? 0x0C : 0;
		switch (op) {
		case BH_OP_READ_LOCAL_VERSION: {
			uint8_t v[8] = { 13, 0x02, 0x01, 13, 0xFF, 0xFF, 0x04, 0x03 };
			memcpy(ret, v, 8);
			rl = 8;
			break;
		}
		case BH_OP_READ_LOCAL_COMMANDS:
			memcpy(ret, S.cmds, 64);
			rl = 64;
			break;
		case BH_OP_READ_LOCAL_FEATURES:
			memcpy(ret, S.feat, 8);
			rl = 8;
			break;
		case BH_OP_READ_BD_ADDR:
			memcpy(ret, S.bd_addr, 6);
			rl = 6;
			break;
		case BH_OP_READ_CLASS_OF_DEVICE:
			ret[0] = 0x04;
			ret[1] = 0x01;
			rl = 3;
			break;
		case BH_OP_READ_BUFFER_SIZE:
			ret[0] = (uint8_t)S.acl_len;
			ret[1] = (uint8_t)(S.acl_len >> 8);
			ret[3] = (uint8_t)S.acl_pkts;
			ret[4] = (uint8_t)(S.acl_pkts >> 8);
			rl = 7;
			break;
		case BH_OP_LE_READ_BUFFER_SIZE:
			ret[0] = (uint8_t)S.le_len;
			ret[1] = (uint8_t)(S.le_len >> 8);
			ret[2] = (uint8_t)S.le_pkts;
			rl = 3;
			break;
		case BH_OP_LE_READ_LOCAL_FEATURES:
			ret[0] = 0x01;
			rl = 8;
			break;
		case BH_OP_LE_READ_ACCEPT_LIST_SIZE:
			ret[0] = S.accept;
			rl = 1;
			break;
		default:
			break;
		}
		if (op == S.short_ret_op && rl)
			rl--;
		if (st)
			rl = 0;
		cc(op, S.ncmd, st, ret, rl);
	}
}

static void resetA(void)
{
	memset(&W, 0, sizeof W);
	n_done = n_cev = n_arx = n_evs = n_state = 0;
	answered = 0;
	bh_hci_init(&B, &IO);
}
static void ready_up(void)
{
	resetA();
	bh_hci_link(&B, true, g_now);
	sc_run();
}
static void tick_after(uint64_t ns)
{
	g_now += ns;
	bh_hci_tick(&B, g_now);
}

static bool sent_op(uint16_t op)
{
	for (int i = 0; i < W.count; i++)
		if (W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == op)
			return true;
	return false;
}
static const uint8_t *params_of(uint16_t op)
{
	for (int i = W.count - 1; i >= 0; i--)
		if (W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == op)
			return W.pk[i] + 4;
	return NULL;
}
static int count_cmds(void)
{
	int n = 0;
	for (int i = 0; i < W.count; i++)
		n += W.pk[i][0] == BH_H4_COMMAND;
	return n;
}
static int count_acl(void)
{
	int n = 0;
	for (int i = 0; i < W.count; i++)
		n += W.pk[i][0] == BH_H4_ACL;
	return n;
}

static const uint16_t INIT_SEQ[] = {
	BH_OP_RESET, BH_OP_READ_LOCAL_VERSION, BH_OP_READ_LOCAL_COMMANDS, BH_OP_READ_LOCAL_FEATURES, BH_OP_READ_BD_ADDR,
	BH_OP_READ_CLASS_OF_DEVICE, BH_OP_READ_BUFFER_SIZE, BH_OP_SET_EVENT_MASK, BH_OP_LE_SET_EVENT_MASK,
	BH_OP_WRITE_LE_HOST_SUPPORT, BH_OP_WRITE_INQUIRY_MODE, BH_OP_WRITE_SIMPLE_PAIRING_MODE,
	BH_OP_WRITE_SC_HOST_SUPPORT, BH_OP_WRITE_LOCAL_NAME, BH_OP_WRITE_EXTENDED_INQUIRY, BH_OP_LE_READ_BUFFER_SIZE,
	BH_OP_LE_READ_LOCAL_FEATURES, BH_OP_LE_READ_ACCEPT_LIST_SIZE,
};
#define N_INIT ((int)(sizeof INIT_SEQ / sizeof INIT_SEQ[0]))

// 7.4.6: a controller without a public address answers all zeroes. Flash that was never
// written reads as all ones. Neither is an address; anything else is.
static void a_no_public_address(void)
{
	static const struct { uint8_t a[6]; bool real; } k[] = {
		{ { 0 }, false },
		{ { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, false },
		{ { 1 }, true },
		{ { 0, 0, 0, 0, 0, 1 }, true },
		{ { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE }, true },
	};
	for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
		sc_default();
		memcpy(S.bd_addr, k[i].a, 6);
		ready_up();
		CHECK(B.state == BH_HCI_READY && B.have_bdaddr == k[i].real);
	}
}

static void a_init_capability(void)
{
	sc_default();
	ready_up();
	CHECK(B.state == BH_HCI_READY && B.st.init_done == 1 && B.st.init_started == 1 && last_state == BH_HCI_READY);
	CHECK(count_cmds() == N_INIT);
	for (int i = 0; i < N_INIT && i < W.count; i++)
		CHECK(W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == INIT_SEQ[i]);
	CHECK(B.hci_version == 13 && B.lmp_version == 13 && B.manufacturer == 0xFFFF && B.le && B.bredr);
	CHECK(B.have_bdaddr && B.bdaddr[0] == 1 && B.bdaddr[5] == 6 && B.class_of_device[0] == 4 && B.class_of_device[1] == 1);
	CHECK(B.acl_len == 251 && B.acl_pkts == 8 && B.le_acl_len == 200 && B.le_acl_pkts == 4 && B.accept_size == 8);
	CHECK(B.pool[0].len == 251 && B.pool[0].pkts == 8 && B.pool[1].len == 200 && B.pool[1].pkts == 4);
	CHECK(memcmp(B.supported, S.cmds, 64) == 0 && B.le_features[0] == 1);
	CHECK(bh_hci_credits(&B) == 1 && bh_hci_acl_free(&B, true) == 4);
	CHECK(bh_hci_acl_free(&B, false) == 8);
	CHECK(B.st.max_inflight == 1); // one command at a time during initialization
	CHECK(bh_hci_idle(&B) && bh_hci_next(&B) == UINT64_MAX);
	CHECK(bh_hci_has(&B, 0, 0) && bh_hci_has(&B, BH_CMD_READ_BD_ADDR) && !bh_hci_has(&B, 63, 7));
	CHECK(!bh_hci_has(&B, 64, 0) && !bh_hci_has(&B, 0, 8));

	// a command whose supported bit is clear is not sent
	static const struct { int octet, bit; uint16_t op; } drop[] = {
		{ 15, 1, BH_OP_READ_BD_ADDR }, { 9, 0, BH_OP_READ_CLASS_OF_DEVICE }, { 14, 7, BH_OP_READ_BUFFER_SIZE },
		{ 5, 6, BH_OP_SET_EVENT_MASK }, { 25, 0, BH_OP_LE_SET_EVENT_MASK }, { 24, 6, BH_OP_WRITE_LE_HOST_SUPPORT },
		{ 12, 7, BH_OP_WRITE_INQUIRY_MODE }, { 25, 1, BH_OP_LE_READ_BUFFER_SIZE },
		{ 25, 2, BH_OP_LE_READ_LOCAL_FEATURES }, { 26, 6, BH_OP_LE_READ_ACCEPT_LIST_SIZE },
		{ 17, 6, BH_OP_WRITE_SIMPLE_PAIRING_MODE }, { 32, 3, BH_OP_WRITE_SC_HOST_SUPPORT },
		{ 7, 0, BH_OP_WRITE_LOCAL_NAME }, { 17, 1, BH_OP_WRITE_EXTENDED_INQUIRY },
	};
	for (size_t i = 0; i < sizeof drop / sizeof drop[0]; i++) {
		sc_default();
		CLRCAP(drop[i].octet, drop[i].bit);
		ready_up();
		CHECK(B.state == BH_HCI_READY && !sent_op(drop[i].op) &&
		      count_cmds() == N_INIT - (drop[i].op == BH_OP_WRITE_SIMPLE_PAIRING_MODE ? 2 : 1)); // takes Secure Connections along
	}
	// without LE no LE command is sent even though the bits are set
	sc_default();
	memset(S.feat, 0, 8);
	SETFEAT(BH_FEAT_RSSI_INQUIRY);
	ready_up();
	CHECK(B.state == BH_HCI_READY && !B.le && B.bredr && count_cmds() == 13); // inquiry mode and classic set-up included
	CHECK(!sent_op(BH_OP_LE_READ_BUFFER_SIZE) && !sent_op(BH_OP_LE_SET_EVENT_MASK) && !sent_op(BH_OP_WRITE_LE_HOST_SUPPORT));
	CHECK(B.pool[0].len == 251 && B.pool[0].pkts == 8 && B.pool[1].pkts == 0);
	// LE only: nothing of BR/EDR is set up
	sc_default();
	SETFEAT(BH_FEAT_NO_BREDR);
	ready_up();
	CHECK(B.state == BH_HCI_READY && B.le && !B.bredr);
	CHECK(!sent_op(BH_OP_WRITE_LE_HOST_SUPPORT) && !sent_op(BH_OP_WRITE_INQUIRY_MODE) && !sent_op(BH_OP_READ_CLASS_OF_DEVICE));
	CHECK(!sent_op(BH_OP_WRITE_SIMPLE_PAIRING_MODE) && !sent_op(BH_OP_WRITE_SC_HOST_SUPPORT) &&
	      !sent_op(BH_OP_WRITE_LOCAL_NAME) && !sent_op(BH_OP_WRITE_EXTENDED_INQUIRY));
	CHECK(B.pool[0].len == 200 && B.pool[0].pkts == 4 && B.pool[1].pkts == 0); // one kind of link, one pool
	// the controller reports no LE buffers: fall back to the BR/EDR ones
	sc_default();
	S.le_pkts = 0;
	ready_up();
	CHECK(B.state == BH_HCI_READY && B.pool[0].len == 251 && B.pool[0].pkts == 8 && B.pool[1].pkts == 0);
	// nothing but the mandatory commands
	sc_default();
	memset(S.cmds, 0, 64);
	ready_up();
	CHECK(B.state == BH_HCI_READY && count_cmds() == 4 && B.pool[0].pkts == 0 && B.pool[1].pkts == 0);
	CHECK(bh_hci_acl_send(&B, 0x40, "x", 1) == -BH_E_NOENT);

	// the inquiry mode follows the features
	sc_default();
	ready_up();
	CHECK(params_of(BH_OP_WRITE_INQUIRY_MODE) && params_of(BH_OP_WRITE_INQUIRY_MODE)[0] == 2);
	sc_default();
	S.feat[6] = 0;
	ready_up();
	CHECK(params_of(BH_OP_WRITE_INQUIRY_MODE) && params_of(BH_OP_WRITE_INQUIRY_MODE)[0] == 1);
	sc_default();
	S.feat[6] = 0;
	S.feat[3] = 0;
	ready_up();
	CHECK(B.state == BH_HCI_READY && !sent_op(BH_OP_WRITE_INQUIRY_MODE));

	// a non-zero status of any command, a wrong return length of any parsed one
	for (int k = 0; k < N_INIT; k++) {
		sc_default();
		S.bad_status_op = INIT_SEQ[k];
		ready_up();
		if (INIT_SEQ[k] == BH_OP_WRITE_SIMPLE_PAIRING_MODE || INIT_SEQ[k] == BH_OP_WRITE_SC_HOST_SUPPORT ||
		    INIT_SEQ[k] == BH_OP_WRITE_LOCAL_NAME || INIT_SEQ[k] == BH_OP_WRITE_EXTENDED_INQUIRY)
			continue; // a_optional_refused
		CHECK(B.state == BH_HCI_FAILED && B.st.init_failed == 1 && B.retry_at != 0 && count_cmds() == k + 1);
	}
	static const uint16_t parsed[] = {
		BH_OP_READ_LOCAL_VERSION, BH_OP_READ_LOCAL_COMMANDS, BH_OP_READ_LOCAL_FEATURES, BH_OP_READ_BD_ADDR,
		BH_OP_READ_CLASS_OF_DEVICE, BH_OP_READ_BUFFER_SIZE, BH_OP_LE_READ_BUFFER_SIZE, BH_OP_LE_READ_LOCAL_FEATURES,
		BH_OP_LE_READ_ACCEPT_LIST_SIZE,
	};
	for (size_t k = 0; k < sizeof parsed / sizeof parsed[0]; k++) {
		sc_default();
		S.short_ret_op = parsed[k];
		ready_up();
		CHECK(B.state == BH_HCI_FAILED);
	}
	// after BH_INIT_TRIES failures there is no retry
	sc_default();
	S.bad_status_op = BH_OP_READ_LOCAL_VERSION;
	ready_up();
	CHECK(B.state == BH_HCI_FAILED && B.retry_at == g_now + BH_RETRY_NS && B.tries == 1);
	for (unsigned i = 2; i <= BH_INIT_TRIES; i++) {
		tick_after(BH_RETRY_NS - 1);
		CHECK(B.st.init_started == i - 1); // not before the pause
		tick_after(1);
		CHECK(B.st.init_started == i);
		sc_run();
		CHECK(B.state == BH_HCI_FAILED);
	}
	CHECK(B.tries == BH_INIT_TRIES && B.retry_at == 0 && bh_hci_next(&B) == UINT64_MAX);
	tick_after(100000 * MS);
	CHECK(B.st.init_started == BH_INIT_TRIES);
	// lost packets revive it
	sc_default();
	bh_hci_lost(&B, g_now);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
}

// What the plan pins about the start-up.
static void a_start_values(void)
{
	sc_default();
	ready_up();
	const uint8_t *m = params_of(BH_OP_SET_EVENT_MASK);
	CHECK(m != NULL);
	uint64_t mask = 0;
	for (int i = 7; m && i >= 0; i--)
		mask = mask << 8 | m[i];
	CHECK(mask == UINT64_C(0x342FDFFFFFFFFFFF)); // 46 to 51, 53, 58, 60 and 61 are off by default
	const uint8_t *lm = params_of(BH_OP_LE_SET_EVENT_MASK);
	CHECK(lm && lm[0] == 0x1F && lm[1] == 0 && lm[7] == 0);
	const uint8_t *h = params_of(BH_OP_WRITE_LE_HOST_SUPPORT); // sent when the controller has LE and BR/EDR
	CHECK(h && h[0] == 1 && h[1] == 0);
	CHECK(!sent_op(BH_OP_WRITE_SCAN_ENABLE)); // we stay invisible
	bh_hci_block(&B, true, g_now);
	bh_hci_block(&B, false, g_now);
	sc_run();
	bh_hci_lost(&B, g_now);
	sc_run();
	CHECK(!sent_op(BH_OP_WRITE_SCAN_ENABLE));
}

// Opcodes, event codes and bit positions against the numbers printed in the specification.
static void a_spec_literals(void)
{
	CHECK(BH_OP_INQUIRY == 0x0401 && BH_OP_INQUIRY_CANCEL == 0x0402 && BH_OP_DISCONNECT == 0x0406);
	CHECK(BH_OP_REMOTE_NAME_REQUEST == 0x0419 && BH_OP_REMOTE_NAME_CANCEL == 0x041A);
	CHECK(BH_OP_SET_EVENT_MASK == 0x0C01 && BH_OP_RESET == 0x0C03 && BH_OP_WRITE_SCAN_ENABLE == 0x0C1A);
	CHECK(BH_OP_READ_CLASS_OF_DEVICE == 0x0C23 && BH_OP_WRITE_INQUIRY_MODE == 0x0C45);
	CHECK(BH_OP_WRITE_LE_HOST_SUPPORT == 0x0C6D);
	CHECK(BH_OP_READ_LOCAL_VERSION == 0x1001 && BH_OP_READ_LOCAL_COMMANDS == 0x1002);
	CHECK(BH_OP_READ_LOCAL_FEATURES == 0x1003 && BH_OP_READ_BUFFER_SIZE == 0x1005 && BH_OP_READ_BD_ADDR == 0x1009);
	CHECK(BH_OP_LE_SET_EVENT_MASK == 0x2001 && BH_OP_LE_READ_BUFFER_SIZE == 0x2002);
	CHECK(BH_OP_LE_READ_LOCAL_FEATURES == 0x2003 && BH_OP_LE_SET_RANDOM_ADDRESS == 0x2005);
	CHECK(BH_OP_LE_SET_SCAN_PARAMETERS == 0x200B && BH_OP_LE_SET_SCAN_ENABLE == 0x200C);
	CHECK(BH_OP_LE_CREATE_CONNECTION == 0x200D && BH_OP_LE_READ_ACCEPT_LIST_SIZE == 0x200F);
	CHECK(BH_EV_INQUIRY_COMPLETE == 0x01 && BH_EV_INQUIRY_RESULT == 0x02 && BH_EV_DISCONNECTION_COMPLETE == 0x05);
	CHECK(BH_EV_REMOTE_NAME_COMPLETE == 0x07 && BH_EV_COMMAND_COMPLETE == 0x0E && BH_EV_COMMAND_STATUS == 0x0F);
	CHECK(BH_EV_NUM_COMPLETED_PACKETS == 0x13 && BH_EV_INQUIRY_RESULT_RSSI == 0x22);
	CHECK(BH_EV_EXTENDED_INQUIRY_RESULT == 0x2F && BH_EV_LE_META == 0x3E);
	CHECK(BH_LE_EV_CONNECTION_COMPLETE == 0x01 && BH_LE_EV_ADVERTISING_REPORT == 0x02);
	CHECK(BH_INITIAL_CREDITS == 1 && BH_ACL_PB_FIRST == 0 && BH_ACL_PB_CONT == 0x1000 && BH_ACL_HANDLE_MASK == 0x0FFF);
}

static void a_credits(void)
{
	sc_default();
	ready_up();
	CHECK(B.state == BH_HCI_READY && bh_hci_credits(&B) == 1);
	int base = W.count;
	for (uint32_t i = 0; i < 3; i++)
		CHECK(bh_hci_cmd(&B, 0x1009, NULL, 0, 10 + i) == 0);
	CHECK(W.count == base + 1 && bh_hci_credits(&B) == 0 && !bh_hci_idle(&B));
	cc(0x1009, 1, 0, (const uint8_t[]){ 1, 2, 3, 4, 5, 6 }, 6);
	CHECK(W.count == base + 2 && n_done == 1 && done[0].cookie == 10 && done[0].status == 0 && done[0].rl == 6);
	cc(0x1009, 2, 0, (const uint8_t[]){ 1, 2, 3, 4, 5, 6 }, 6);
	CHECK(n_done == 2 && done[1].cookie == 11 && W.count == base + 3);
	CHECK(bh_hci_cmd(&B, 0x1009, NULL, 0, 20) == 0 && bh_hci_cmd(&B, 0x1009, NULL, 0, 21) == 0);
	CHECK(W.count == base + 4 && bh_hci_credits(&B) == 0);
	CHECK(B.st.max_inflight >= 2);
	// a credit update with opcode 0 releases the waiting command
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0, 0 }, 3);
	CHECK(W.count == base + 5);
	// Command Status completes a command with its status
	cstat(0x1009, 1, 0x0C);
	CHECK(n_done == 3 && done[2].status == 0x0C);
	// an answer to a command that is not in flight changes nothing
	unsigned nm = B.st.cmd_nomatch, d = (unsigned)n_done, cr = bh_hci_credits(&B);
	cc(0x2002, 5, 0, NULL, 0);
	CHECK(B.st.cmd_nomatch == nm + 1 && (unsigned)n_done == d && bh_hci_credits(&B) == cr);
	cstat(0x2002, 5, 0);
	CHECK(B.st.cmd_nomatch == nm + 2 && bh_hci_credits(&B) == cr);
	// an absurd credit count is clamped
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 200, 0, 0 }, 3);
	CHECK(bh_hci_credits(&B) == BH_MAX_CREDITS);
	// a Command Status with opcode 0 is also a credit update
	evt(BH_EV_COMMAND_STATUS, (const uint8_t[]){ 0, 3, 0, 0 }, 4);
	CHECK(bh_hci_credits(&B) == 3);
	// a Command Complete without a status octet is a bad event
	sc_default();
	ready_up();
	unsigned be = B.st.bad_events;
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 30) == 0);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0x01, 0x10 }, 3);
	CHECK(B.st.bad_events == be + 1 && n_done == 0);
	// the queue is bounded
	sc_default();
	ready_up();
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 0, 0, 0 }, 3);
	CHECK(bh_hci_credits(&B) == 0);
	int ok = 0, again = 0;
	for (unsigned i = 0; i < BH_CMD_QUEUE + 4; i++) {
		int rc = bh_hci_cmd(&B, 0x1001, NULL, 0, i);
		ok += rc == 0;
		again += rc == -BH_E_AGAIN;
	}
	CHECK(ok == (int)BH_CMD_QUEUE && again == 4);
	uint8_t big[256] = { 0 };
	CHECK(bh_hci_cmd(&B, 0x1001, big, 256, 0) == -BH_E_INVAL);
	resetA();
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 0) == -BH_E_NODEV);
	// no credit during initialization: the next command waits
	sc_default();
	S.ncmd = 0;
	ready_up();
	CHECK(B.state == BH_HCI_INIT && count_cmds() == 1);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0, 0 }, 3);
	CHECK(count_cmds() == 2);
}

static void a_timeouts(void)
{
	sc_default();
	S.silent = BH_OP_READ_LOCAL_COMMANDS;
	ready_up();
	CHECK(B.state == BH_HCI_INIT && count_cmds() == 3);
	CHECK(bh_hci_next(&B) == g_now + BH_CMD_TIMEOUT_NS);
	tick_after(BH_CMD_TIMEOUT_NS - 1);
	CHECK(B.state == BH_HCI_INIT && B.st.cmds_timeout == 0 && bh_hci_next(&B) == g_now + 1);
	tick_after(1);
	CHECK(B.state == BH_HCI_FAILED && B.st.cmds_timeout == 1 && B.st.init_failed == 1);
	CHECK(bh_hci_next(&B) == g_now + BH_RETRY_NS);
	S.silent = 0;
	tick_after(BH_RETRY_NS);
	CHECK(B.state == BH_HCI_INIT && B.st.init_started == 2);
	sc_run();
	CHECK(B.state == BH_HCI_READY && B.tries == 0);
	// a caller's command that times out hears BH_R_TIMEOUT
	n_done = 0;
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 77) == 0);
	CHECK(bh_hci_next(&B) == 0); // its time is not known yet: tick now
	// a long idle time before the call must not count against the command
	g_now += 60 * 1000 * MS;
	bh_hci_tick(&B, g_now);
	CHECK(n_done == 0 && bh_hci_next(&B) == g_now + BH_CMD_TIMEOUT_NS);
	tick_after(BH_CMD_TIMEOUT_NS);
	CHECK(n_done == 1 && done[0].cookie == 77 && done[0].status == BH_R_TIMEOUT && B.state == BH_HCI_FAILED);
	tick_after(BH_RETRY_NS);
	CHECK(B.state == BH_HCI_INIT);
	unsigned nm = B.st.cmd_nomatch;
	cc(0x1001, 1, 0, (const uint8_t[]){ 9, 0, 0, 9, 0xFF, 0xFF, 0, 0 }, 8); // a late answer
	CHECK(B.st.cmd_nomatch == nm + 1);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
	// commands dropped by a re-initialization report BH_R_RESET
	n_done = 0;
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 78) == 0);
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 79) == 0);
	bh_hci_lost(&B, g_now);
	CHECK(n_done == 2 && done[0].status == BH_R_RESET && done[1].status == BH_R_RESET);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
}

static void a_send_failure(void)
{
	sc_default();
	ready_up();
	n_done = 0;
	W.fail_next_send = 1;
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 5) == -BH_E_PIPE);
	CHECK(B.state == BH_HCI_FAILED && B.st.send_failed == 1 && n_done == 1 && done[0].status == BH_R_OFF);
	CHECK(bh_hci_next(&B) == UINT64_MAX); // no retry until the transport comes back
	W.fail_next_send = 0;
	bh_hci_link(&B, false, g_now);
	bh_hci_link(&B, true, g_now);
	answered = W.count - 1;
	sc_run();
	CHECK(B.state == BH_HCI_READY);
}

// A callback that submits again while its command is being dropped must not loop.
static int resubmit_rc, resubmits;
static void cb_resubmit(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t rl)
{
	(void)ctx, (void)cookie, (void)ret, (void)rl;
	if (status < 0 && resubmits++ < 4) // bounded, so that a broken core ends the test
		resubmit_rc = bh_hci_cmd(&B, op, NULL, 0, 1);
}
static void a_reentry(void)
{
	sc_default();
	ready_up();
	B.io.cmd_done = cb_resubmit;
	resubmit_rc = resubmits = 0;
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 1) == 0);
	bh_hci_lost(&B, g_now);
	CHECK(resubmit_rc == -BH_E_NODEV && B.state == BH_HCI_INIT);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
}

static void a_acl(void)
{
	sc_default();
	S.le_pkts = 2;
	S.le_len = 100;
	ready_up();
	CHECK(B.state == BH_HCI_READY && bh_hci_acl_free(&B, true) == 2);
	CHECK(bh_hci_acl_send(&B, 0x40, "x", 1) == -BH_E_NOENT);
	le_conn_ev(0, 0x0040, 19);
	CHECK(bh_hci_has_conn(&B, 0x40) && n_cev == 1 && cev[0].up && cev[0].handle == 0x40);
	le_conn_ev(0, 0x0040, 19); // duplicate handle
	CHECK(B.st.bad_events == 1 && B.st.conn_up == 1);
	CHECK(bh_hci_acl_send(&B, 0x40, "", 0) == -BH_E_INVAL);
	uint8_t d[100];
	for (int i = 0; i < 100; i++)
		d[i] = (uint8_t)i;
	int a0 = count_acl();
	for (int i = 0; i < 5; i++)
		CHECK(bh_hci_acl_send(&B, 0x40, d, 100) == 0);
	CHECK(count_acl() == a0 + 2 && bh_hci_acl_free(&B, true) == 0 && B.st.max_acl_inflight == 2);
	int ai = -1;
	for (int i = 0; i < W.count; i++)
		if (W.pk[i][0] == BH_H4_ACL) {
			ai = i;
			break;
		}
	CHECK(ai >= 0 && W.pk[ai][1] == 0x40 && W.pk[ai][2] == 0x00 && W.pk[ai][3] == 100 && W.pk[ai][4] == 0 &&
	      W.n[ai] == 105 && memcmp(W.pk[ai] + 5, d, 100) == 0);
	nocp1(0x40, 1);
	CHECK(count_acl() == a0 + 3);
	nocp1(0x40, 5); // more than outstanding: the excess is ignored
	CHECK(B.st.nocp_excess == 1 && count_acl() == a0 + 5 && bh_hci_acl_free(&B, true) == 0);
	nocp1(0x40, 2);
	CHECK(bh_hci_acl_free(&B, true) == 2);
	nocp1(0x99, 1);
	CHECK(B.st.nocp_unknown == 1);
	unsigned be = B.st.bad_events;
	evt(BH_EV_NUM_COMPLETED_PACKETS, (const uint8_t[]){ 2, 0x40, 0, 1, 0 }, 5); // says 2 handles, carries 1
	CHECK(B.st.bad_events == be + 1);
	evt(BH_EV_NUM_COMPLETED_PACKETS, (const uint8_t[]){ 0, 9 }, 2); // says 0, carries more
	CHECK(B.st.bad_events == be + 2);
	evt(BH_EV_NUM_COMPLETED_PACKETS, (const uint8_t[]){ 0 }, 1); // an empty report is valid
	CHECK(B.st.bad_events == be + 2);
	evt(BH_EV_NUM_COMPLETED_PACKETS, NULL, 0);
	CHECK(B.st.bad_events == be + 3);
	// fragmentation: 250 bytes over 100 byte buffers
	sc_default();
	S.le_pkts = 8;
	S.le_len = 100;
	ready_up();
	le_conn_ev(0, 0x0041, 19);
	uint8_t big[250];
	for (int i = 0; i < 250; i++)
		big[i] = (uint8_t)(i * 3);
	a0 = count_acl();
	CHECK(bh_hci_acl_send(&B, 0x41, big, 250) == 0 && count_acl() == a0 + 3);
	int k = 0, first[3] = { 0 };
	for (int i = 0; i < W.count && k < 3; i++)
		if (W.pk[i][0] == BH_H4_ACL)
			first[k++] = i;
	CHECK(k == 3 && (W.pk[first[0]][2] & 0x30) == 0x00 && (W.pk[first[1]][2] & 0x30) == 0x10 &&
	      (W.pk[first[2]][2] & 0x30) == 0x10);
	CHECK(W.pk[first[0]][3] == 100 && W.pk[first[1]][3] == 100 && W.pk[first[2]][3] == 50 &&
	      memcmp(W.pk[first[2]] + 5, big + 200, 50) == 0);
	CHECK(W.pk[first[0]][1] == 0x41);
	// Number_Of_Completed_Packets with two handles. Vol 4 Part E 5.2: arrayed parameters are
	// interleaved, Handle[0] Count[0] Handle[1] Count[1] (7.7.19 calls them pairs).
	le_conn_ev(0, 0x0044, 19);
	CHECK(bh_hci_acl_send(&B, 0x44, "ab", 2) == 0 && bh_hci_acl_send(&B, 0x44, "cd", 2) == 0);
	CHECK(bh_hci_acl_free(&B, true) == 8 - 5); // 3 in flight on 0x41, 2 on 0x44
	unsigned ex = B.st.nocp_excess, unk = B.st.nocp_unknown, bad = B.st.bad_events;
	const uint8_t two[9] = { 2, 0x41, 0x00, 3, 0, 0x44, 0x00, 2, 0 };
	evt(BH_EV_NUM_COMPLETED_PACKETS, two, 9);
	CHECK(B.st.nocp_excess == ex && B.st.nocp_unknown == unk && B.st.bad_events == bad && bh_hci_acl_free(&B, true) == 8);
	// the queue is bounded, and nothing is queued on refusal
	sc_default();
	S.le_pkts = 1;
	S.le_len = 10;
	ready_up();
	le_conn_ev(0, 0x0042, 19);
	le_conn_ev(0, 0x0045, 19);
	static uint8_t huge[BH_ACL_PER_HANDLE * 10 + 1];
	memset(huge, 7, sizeof huge);
	CHECK(bh_hci_acl_send(&B, 0x42, huge, sizeof huge) == -BH_E_AGAIN && B.acl_n == 0);
	// one connection can not fill the queue
	CHECK(bh_hci_acl_send(&B, 0x42, huge, (BH_ACL_PER_HANDLE - 1) * 10) == 0 && B.acl_n == BH_ACL_PER_HANDLE - 2);
	CHECK(bh_hci_acl_send(&B, 0x42, huge, 20) == 0 && B.acl_n == BH_ACL_PER_HANDLE);
	CHECK(bh_hci_acl_send(&B, 0x42, huge, 1) == -BH_E_AGAIN && B.acl_n == BH_ACL_PER_HANDLE);
	// asking says the same without sending
	CHECK(!bh_hci_acl_room(&B, 0x42, 1) && bh_hci_acl_room(&B, 0x45, 1) && !bh_hci_acl_room(&B, 0x99, 1));
	CHECK(!bh_hci_acl_room(&B, 0x45, (BH_ACL_QUEUE - BH_ACL_PER_HANDLE + 1) * 10) && B.acl_n == BH_ACL_PER_HANDLE);
	// and all of them together not beyond its end
	CHECK(bh_hci_acl_send(&B, 0x45, huge, (BH_ACL_QUEUE - BH_ACL_PER_HANDLE + 1) * 10) == -BH_E_AGAIN);
	CHECK(bh_hci_acl_send(&B, 0x45, "z", 1) == 0 && B.acl_n == BH_ACL_PER_HANDLE + 1);
	// disconnect: its credits return, its queued fragments go, the others stay
	disc_ev(0, 0x0042, 0x13);
	CHECK(!bh_hci_has_conn(&B, 0x42) && B.acl_n == 0 && cev[n_cev - 1].up == false && cev[n_cev - 1].status == 0x13);
	CHECK(bh_hci_acl_free(&B, true) == 0); // the fragment for 0x45 went out on the freed buffer
	CHECK(W.pk[W.count - 1][1] == 0x45 && W.pk[W.count - 1][5] == 'z');
	disc_ev(0, 0x0042, 0x13); // already gone
	le_conn_ev(0, 0x0043, 19);
	disc_ev(0x0C, 0x0043, 0x13); // a failed disconnection leaves the connection
	CHECK(bh_hci_has_conn(&B, 0x43));
	// no buffers reported
	sc_default();
	S.le_pkts = 0;
	S.acl_pkts = 0;
	ready_up();
	le_conn_ev(0, 0x0044, 19);
	CHECK(bh_hci_acl_send(&B, 0x44, "x", 1) == -BH_E_NOBUFS);
	CHECK(!bh_hci_acl_room(&B, 0x44, 1)); // nor is there ever room
	bh_hci_block(&B, true, g_now);
	CHECK(bh_hci_acl_send(&B, 0x44, "x", 1) == -BH_E_NODEV);
	// connection table
	sc_default();
	ready_up();
	le_conn_ev(0, 0x0070, 18); // truncated
	CHECK(B.st.bad_events == 1 && !bh_hci_has_conn(&B, 0x70) && B.st.conn_up == 0);
	B.st.bad_events = 0;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		le_conn_ev(0, (uint16_t)(0x50 + i), 19);
	CHECK(B.st.conn_up == BH_CONN_MAX && B.st.bad_events == 0);
	le_conn_ev(0, 0x60, 19);
	CHECK(!bh_hci_has_conn(&B, 0x60) && B.st.bad_events == 1);
	n_cev = 0;
	le_conn_ev(0x3E, 0x0000, 19);
	CHECK(n_cev == 1 && !cev[0].up && cev[0].status == 0x3E && B.st.conn_up == BH_CONN_MAX);
	evt(BH_EV_LE_META, NULL, 0); // no subevent
	CHECK(B.st.bad_events == 2);
	disc_ev(0, 0x0050, 0x13);
	evt(BH_EV_DISCONNECTION_COMPLETE, (const uint8_t[]){ 0, 0x50, 0 }, 3); // short
	CHECK(B.st.bad_events == 3);
	// receive
	n_arx = 0;
	uint8_t pay[20];
	for (int i = 0; i < 20; i++)
		pay[i] = (uint8_t)(0xA0 + i);
	acl_in(0x2051, pay, 20);
	CHECK(n_arx == 1 && arx[0].handle == 0x51 && arx[0].flags == 0x2000 && arx[0].len == 20 &&
	      memcmp(arx[0].data, pay, 20) == 0);
	acl_in(0x2099, pay, 20);
	CHECK(n_arx == 1 && B.st.acl_bad == 1);
	feed((const uint8_t[]){ BH_H4_ACL, 0x51, 0x20, 5, 0, 1, 2, 3, 4 }, 9); // says 5, has 4
	CHECK(B.st.acl_bad == 2);
	feed((const uint8_t[]){ BH_H4_ACL, 0x51, 0x20, 3, 0, 1, 2, 3, 4 }, 9); // says 3, has 4
	CHECK(B.st.acl_bad == 3);
	feed((const uint8_t[]){ BH_H4_ACL, 0x51, 0x20, 0 }, 4); // header cut short
	CHECK(B.st.acl_bad == 4);
	acl_in(0x2051, NULL, 0); // an empty fragment is legal
	CHECK(n_arx == 2 && arx[1].len == 0);
}

static void classic_conn_ev(uint8_t status, uint16_t handle, uint8_t type, size_t plen)
{
	uint8_t p[16] = { status, (uint8_t)handle, (uint8_t)(handle >> 8), 1, 2, 3, 4, 5, 6, type, 0 };
	evt(BH_EV_CONNECTION_COMPLETE, p, plen);
}
static uint16_t acl_handle(int i) { return (uint16_t)((W.pk[i][1] | W.pk[i][2] << 8) & 0x0FFF); }
static int acl_to(uint16_t handle, int from)
{
	int n = 0;
	for (int i = from; i < W.count; i++)
		n += W.pk[i][0] == BH_H4_ACL && acl_handle(i) == handle;
	return n;
}

// The controller is done with the oldest packet it was sent and not yet done with.
static int completed;
static bool complete_oldest(void)
{
	int n = 0;
	for (int i = 0; i < W.count; i++) {
		if (W.pk[i][0] == BH_H4_ACL && n++ == completed) {
			completed++;
			nocp1(acl_handle(i), 1);
			return true;
		}
	}
	return false;
}

static void a_classic_conn(void)
{
	sc_default();
	ready_up();
	n_cev = n_evs = 0;
	classic_conn_ev(0, 0x0021, 1, 11);
	CHECK(bh_hci_has_conn(&B, 0x21) && n_cev == 1 && cev[0].up && B.st.conn_up == 1);
	CHECK(n_evs == 1 && evs[0].code == BH_EV_CONNECTION_COMPLETE && evs[0].len == 11); // and passed on
	classic_conn_ev(0, 0x0021, 1, 11); // the same handle again
	le_conn_ev(0, 0x0021, 19);         // or for the other radio
	CHECK(B.st.bad_events == 2 && B.st.conn_up == 1 && n_evs == 1);
	classic_conn_ev(0, 0x0022, 1, 10);
	classic_conn_ev(0, 0x0022, 1, 12);
	CHECK(B.st.bad_events == 4 && !bh_hci_has_conn(&B, 0x22) && n_evs == 1);
	classic_conn_ev(0, 0x0023, 0, 11); // SCO: not an ACL connection
	CHECK(!bh_hci_has_conn(&B, 0x23) && n_evs == 2);
	classic_conn_ev(0x04, 0x0024, 1, 11);
	CHECK(!bh_hci_has_conn(&B, 0x24) && n_evs == 3 && n_cev == 2 && !cev[1].up && cev[1].status == 0x04);
	disc_ev(0, 0x0021, 0x13);
	CHECK(!bh_hci_has_conn(&B, 0x21) && n_evs == 4 && evs[3].code == BH_EV_DISCONNECTION_COMPLETE);
	le_conn_ev(0, 0x0025, 19);
	CHECK(n_evs == 5 && evs[4].code == BH_EV_LE_META && evs[4].len == 19);
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		classic_conn_ev(0, (uint16_t)(0x50 + i), 1, 11);
	// no room: passed on anyway, so that the owner can end it
	CHECK(!bh_hci_has_conn(&B, (uint16_t)(0x50 + BH_CONN_MAX - 1)) && n_evs == 5 + (int)BH_CONN_MAX);
}

// Before the reset's answer, a connection reported is one the reset is about to end.
static void a_early_conn(void)
{
	sc_default();
	resetA();
	bh_hci_link(&B, true, g_now);
	n_evs = n_cev = 0;
	le_conn_ev(0, 0x40, 19);
	classic_conn_ev(0, 0x41, 1, 11);
	CHECK(B.state == BH_HCI_INIT && !bh_hci_has_conn(&B, 0x40) && !bh_hci_has_conn(&B, 0x41) && n_cev == 0 &&
	      n_evs == 0);
	sc_run();
	le_conn_ev(0, 0x40, 19);
	CHECK(bh_hci_has_conn(&B, 0x40));
}

static void a_pools(void)
{
	sc_default();
	S.acl_pkts = 3;
	S.le_pkts = 2;
	ready_up();
	classic_conn_ev(0, 0x40, 1, 11);
	le_conn_ev(0, 0x41, 19);
	int from = W.count;
	uint8_t d[10] = { 0 };
	for (int i = 0; i < 10; i++)
		CHECK(bh_hci_acl_send(&B, 0x40, d, 10) == 0);
	CHECK(acl_to(0x40, from) == 3 && bh_hci_acl_free(&B, false) == 0 && bh_hci_acl_free(&B, true) == 2);
	for (int i = 0; i < 5; i++)
		CHECK(bh_hci_acl_send(&B, 0x41, d, 10) == 0);
	CHECK(acl_to(0x41, from) == 2 && bh_hci_acl_free(&B, true) == 0); // LE data flows beside it
	nocp1(0x41, 1);
	CHECK(acl_to(0x41, from) == 3 && acl_to(0x40, from) == 3); // an LE buffer is no use to classic
	nocp1(0x40, 1);
	CHECK(acl_to(0x40, from) == 4 && acl_to(0x41, from) == 3);
	nocp1(0x41, 200); // more than it holds: only its own come back
	CHECK(B.st.nocp_excess == 1 && acl_to(0x40, from) == 4 && acl_to(0x41, from) == 5);
	CHECK(B.pool[0].out == 3 && B.pool[1].out == 2);
	disc_ev(0, 0x40, 0x13);
	CHECK(bh_hci_acl_free(&B, false) == 3 && B.pool[1].out == 2 && B.acl_n == 0);

	// one pool for both
	sc_default();
	S.acl_pkts = 3;
	S.le_pkts = 0;
	ready_up();
	classic_conn_ev(0, 0x40, 1, 11);
	le_conn_ev(0, 0x41, 19);
	from = W.count;
	for (int i = 0; i < 2; i++)
		CHECK(bh_hci_acl_send(&B, 0x40, d, 10) == 0 && bh_hci_acl_send(&B, 0x41, d, 10) == 0);
	CHECK(acl_to(0x40, from) + acl_to(0x41, from) == 3 && bh_hci_acl_free(&B, false) == 0 &&
	      bh_hci_acl_free(&B, true) == 0);
	nocp1(0x40, 1);
	CHECK(acl_to(0x40, from) + acl_to(0x41, from) == 4);
}

static void a_fair(void)
{
	sc_default();
	S.le_pkts = 4;
	S.le_len = 10;
	ready_up();
	le_conn_ev(0, 0x40, 19);
	le_conn_ev(0, 0x41, 19);
	le_conn_ev(0, 0x42, 19);
	static uint8_t big[34 * 10];
	for (int i = 0; i < 34 * 10; i++)
		big[i] = (uint8_t)(i / 10);
	int from = W.count;
	CHECK(bh_hci_acl_send(&B, 0x40, big, sizeof big) == 0 && B.acl_n == 30);
	CHECK(bh_hci_acl_send(&B, 0x41, "mouse", 5) == 0);
	completed = 0;
	complete_oldest();
	complete_oldest();
	CHECK(acl_to(0x41, from) == 1); // within two completions
	CHECK(bh_hci_acl_send(&B, 0x41, big, 30) == 0 && bh_hci_acl_send(&B, 0x42, big, 30) == 0);
	int mark = W.count;
	for (int i = 0; i < 6; i++) // the buffers that come back are shared out in turn
		complete_oldest();
	CHECK(acl_to(0x40, mark) == 2 && acl_to(0x41, mark) == 2 && acl_to(0x42, mark) == 2);
	while (complete_oldest())
		;
	// each connection's fragments kept their order
	int next = 0;
	for (int i = from; i < W.count; i++)
		if (W.pk[i][0] == BH_H4_ACL && acl_handle(i) == 0x40)
			CHECK(W.pk[i][5] == next++);
	CHECK(next == 34 && B.acl_n == 0);
}

static void a_name(void)
{
	sc_default();
	ready_up();
	const uint8_t *n = params_of(BH_OP_WRITE_LOCAL_NAME), *e = params_of(BH_OP_WRITE_EXTENDED_INQUIRY);
	CHECK(params_of(BH_OP_WRITE_SIMPLE_PAIRING_MODE)[0] == 1 && params_of(BH_OP_WRITE_SC_HOST_SUPPORT)[0] == 1);
	CHECK(n && n[0] == 0 && n[-1] == 248);
	CHECK(e && e[-1] == 241 && e[0] == 0 && e[1] == 0); // no name: nothing in the response
	static char name[300];
	static const struct { size_t len, local, eir; uint8_t type; } t[] = {
		{ 7, 7, 7, 0x09 }, { 238, 238, 238, 0x09 }, { 239, 239, 238, 0x08 }, { 248, 248, 238, 0x08 },
		{ 249, 248, 238, 0x08 }, { 300, 248, 238, 0x08 },
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		memset(name, 'n', sizeof name);
		sc_default();
		resetA();
		bh_hci_set_name(&B, name, t[i].len);
		bh_hci_link(&B, true, g_now);
		sc_run();
		n = params_of(BH_OP_WRITE_LOCAL_NAME);
		e = params_of(BH_OP_WRITE_EXTENDED_INQUIRY);
		CHECK(B.state == BH_HCI_READY && B.name_len == t[i].local);
		CHECK(n && n[t[i].local - 1] == 'n' && (t[i].local == 248 || n[t[i].local] == 0));
		CHECK(e && e[0] == 0 && e[1] == t[i].eir + 1 && e[2] == t[i].type && e[3 + t[i].eir - 1] == 'n');
		CHECK(e && (t[i].eir + 3 >= 241 || e[3 + t[i].eir] == 0));
	}
	// cut between characters, never inside one: U+20AC is three bytes
	for (size_t i = 0; i + 3 <= sizeof name; i += 3)
		memcpy(name + i, "\xE2\x82\xAC", 3);
	sc_default();
	resetA();
	bh_hci_set_name(&B, name, 300);
	bh_hci_link(&B, true, g_now);
	sc_run();
	e = params_of(BH_OP_WRITE_EXTENDED_INQUIRY);
	CHECK(B.name_len == 246 && e && e[1] == 238 && e[2] == 0x08);
	memmove(name + 1, name, sizeof name - 1); // now a character straddles byte 248 and 238
	name[0] = 'x';
	resetA();
	bh_hci_set_name(&B, name, 300);
	bh_hci_link(&B, true, g_now);
	sc_default();
	sc_run();
	e = params_of(BH_OP_WRITE_EXTENDED_INQUIRY);
	CHECK(B.name_len == 247 && e && e[1] == 239 && e[3 + 237] == 0xAC);
}

// A controller may list a command and refuse it all the same. Without these it still works.
static void a_optional_refused(void)
{
	static const uint16_t optional[] = { BH_OP_WRITE_SIMPLE_PAIRING_MODE, BH_OP_WRITE_SC_HOST_SUPPORT,
					     BH_OP_WRITE_LOCAL_NAME, BH_OP_WRITE_EXTENDED_INQUIRY };
	resetA();
	sc_default();
	ready_up();
	CHECK(B.ssp && B.secure_connections);
	for (unsigned i = 0; i < 4; i++) {
		resetA();
		sc_default();
		S.bad_status_op = optional[i];
		bh_hci_link(&B, true, g_now);
		sc_run();
		CHECK(B.state == BH_HCI_READY && B.st.init_failed == 0);
		CHECK(B.ssp == (i != 0) && B.secure_connections == (i > 1));
	}
	// not listed: not there
	resetA();
	sc_default();
	CLRCAP(BH_CMD_WRITE_SIMPLE_PAIRING_MODE);
	CLRCAP(BH_CMD_WRITE_SC_HOST_SUPPORT);
	bh_hci_link(&B, true, g_now);
	sc_run();
	CHECK(B.state == BH_HCI_READY && !B.ssp && !B.secure_connections);
}

// An SMP frame as ACL packets of `piece` bytes of data, the way a trace sees them:
// which of the frame's bytes come out blanked.
static void traced(struct bh_hci_trace *t, bool out, uint16_t handle, const uint8_t *frame, size_t len, size_t piece,
		   bool *blank)
{
	for (size_t at = 0; at < len; at += piece) {
		size_t n = len - at < piece ? len - at : piece, from = 0, k = 0;
		uint8_t flags = at ? 0x10 : out ? 0x00 : 0x20;
		uint8_t *p = malloc(5 + n); // no longer than it is, for the sanitizer
		memcpy(p, (const uint8_t[]){ 0x02, (uint8_t)handle, (uint8_t)(handle >> 8 | flags), (uint8_t)n, 0 }, 5);
		memcpy(p + 5, frame + at, n);
		bool any = bh_trace_secret(t, out, p, 5 + n, &from, &k);
		CHECK(!any || (from >= 5 && k && from + k <= 5 + n));
		for (size_t i = 0; i < n; i++)
			blank[at + i] = any && 5 + i >= from && 5 + i < from + k;
		free(p);
	}
}

static void a_trace_secrets(void)
{
	static const uint8_t codes[] = { 0x04, 0x06, 0x07, 0x08, 0x0A };
	struct bh_hci_trace t;
	uint8_t f[32] = { 17, 0, 6, 0 };
	bool blank[32];
	for (size_t i = 5; i < 21; i++)
		f[i] = (uint8_t)i;
	memset(&t, 0, sizeof t);
	for (unsigned c = 0; c < 256; c++) {
		bool secret = memchr(codes, (int)c, sizeof codes) != NULL;
		f[4] = (uint8_t)c;
		for (size_t piece = 1; piece <= 21; piece++) {
			traced(&t, c & 1, 0x40, f, 21, piece, blank);
			for (size_t i = 0; i < 21; i++)
				CHECK(blank[i] == (secret && i >= 5));
		}
	}
	// another channel
	f[4] = 0x06;
	f[2] = 4;
	traced(&t, false, 0x40, f, 21, 5, blank);
	CHECK(!memchr(blank, true, 21));
	f[2] = 6;
	f[3] = 1;
	traced(&t, false, 0x40, f, 21, 5, blank);
	CHECK(!memchr(blank, true, 21));
	f[3] = 0;
	// the two directions, and two links, do not disturb each other
	uint8_t head[10] = { 0x02, 0x40, 0x20, 5, 0, 17, 0, 6, 0, 0x06 };
	uint8_t other[10] = { 0x02, 0x40, 0x00, 5, 0, 17, 0, 4, 0, 0x06 };
	uint8_t third[10] = { 0x02, 0x41, 0x20, 5, 0, 17, 0, 4, 0, 0x06 };
	uint8_t rest[9] = { 0x02, 0x40, 0x10, 4, 0, 1, 2, 3, 4 };
	size_t from, n;
	memset(&t, 0, sizeof t);
	CHECK(!bh_trace_secret(&t, false, head, sizeof head, &from, &n));
	CHECK(!bh_trace_secret(&t, true, other, sizeof other, &from, &n));
	CHECK(!bh_trace_secret(&t, false, third, sizeof third, &from, &n));
	CHECK(bh_trace_secret(&t, false, rest, sizeof rest, &from, &n) && from == 5 && n == 4);
	// a piece of a frame whose start was never seen may be anything
	memset(&t, 0, sizeof t);
	CHECK(bh_trace_secret(&t, false, rest, sizeof rest, &from, &n) && from == 5 && n == 4);
	// or was forgotten, with more links than there is room for
	memset(&t, 0, sizeof t);
	CHECK(!bh_trace_secret(&t, false, other, sizeof other, &from, &n));
	for (unsigned h = 0; h < 2 * BH_CONN_MAX; h++) {
		third[1] = (uint8_t)(0x50 + h);
		CHECK(!bh_trace_secret(&t, false, third, sizeof third, &from, &n));
	}
	CHECK(bh_trace_secret(&t, false, rest, sizeof rest, &from, &n) && from == 5);
	// packets that are not ACL data are as before
	uint8_t key[32] = { 0x01, 0x19, 0x20 };
	CHECK(bh_trace_secret(&t, true, key, sizeof key, &from, &n) && from == 16 && n == 16);
	CHECK(!bh_trace_secret(&t, false, rest, 4, &from, &n));
}

static void a_secrets(void)
{
	static const struct { uint8_t h4[3]; size_t len, from, n; } t[] = {
		{ { 0x01, 0x19, 0x20 }, 32, 16, 16 }, // LE_Enable_Encryption: the key
		{ { 0x01, 0x1A, 0x20 }, 22, 6, 16 },  // LE_Long_Term_Key_Request_Reply
		{ { 0x01, 0x0B, 0x04 }, 26, 10, 16 }, // Link_Key_Request_Reply
		{ { 0x01, 0x0D, 0x04 }, 27, 10, 17 }, // PIN_Code_Request_Reply: length and code
		{ { 0x01, 0x2E, 0x04 }, 14, 10, 4 },  // User_Passkey_Request_Reply
		{ { 0x04, 0x18, 23 }, 26, 9, 16 },    // Link Key Notification
		{ { 0x04, 0x3B, 10 }, 13, 9, 4 },     // User Passkey Notification
	};
	size_t from, n;
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		uint8_t p[40] = { 0 };
		memcpy(p, t[i].h4, 3);
		from = n = 0;
		CHECK(bh_hci_secret(p, t[i].len, &from, &n) && from == t[i].from && n == t[i].n);
		// cut short, it still names only bytes that are there
		for (size_t len = 0; len < t[i].len; len++) {
			uint8_t *e = malloc(len ? len : 1);
			memcpy(e, p, len);
			if (bh_hci_secret(e, len, &from, &n))
				CHECK(from < len && from + n <= len);
			else
				CHECK(len <= t[i].from);
			free(e);
		}
	}
	CHECK(!bh_hci_secret((const uint8_t[]){ 0x01, 0x03, 0x0C, 0 }, 4, &from, &n));
	CHECK(!bh_hci_secret((const uint8_t[]){ 0x04, 0x0E, 4, 1, 0, 0, 0 }, 7, &from, &n));
	uint8_t acl[40] = { 0x02, 0x19, 0x20 };
	CHECK(!bh_hci_secret(acl, sizeof acl, &from, &n));
	// data does not stay behind in the send queue
	sc_default();
	S.le_pkts = 1;
	ready_up();
	le_conn_ev(0, 0x40, 19);
	static const char word[] = "a-long-term-key!";
	CHECK(bh_hci_acl_send(&B, 0x40, word, 16) == 0 && bh_hci_acl_send(&B, 0x40, word, 16) == 0);
	nocp1(0x40, 1);
	CHECK(bh_hci_acl_send(&B, 0x40, word, 16) == 0);
	disc_ev(0, 0x40, 0x13); // the third was still queued
	const uint8_t *m = (const uint8_t *)&B;
	for (size_t i = 0; i + 16 <= sizeof B; i++)
		CHECK(memcmp(m + i, word, 16) != 0);
}

static void a_power(void)
{
	sc_default();
	ready_up();
	le_conn_ev(0, 0x40, 19);
	// blocked: queued commands end BH_R_OFF, connections go, and the controller is reset so
	// that nothing it was doing goes on
	n_done = 0;
	n_cev = 0;
	bh_hci_cmd(&B, 0x1001, NULL, 0, 1);
	bh_hci_cmd(&B, 0x1001, NULL, 0, 2);
	int cmds = count_cmds();
	bh_hci_block(&B, true, g_now);
	CHECK(B.state == BH_HCI_BLOCKED && n_done == 2 && done[0].status == BH_R_OFF && !bh_hci_has_conn(&B, 0x40));
	CHECK(n_cev == 1 && !cev[0].up && count_cmds() == cmds + 1 && cmd_op(W.count - 1) == BH_OP_RESET);
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 3) == -BH_E_NODEV && count_cmds() == cmds + 1);
	bh_hci_block(&B, true, g_now);
	bh_hci_link(&B, true, g_now); // the same again does nothing
	CHECK(B.state == BH_HCI_BLOCKED && count_cmds() == cmds + 1);
	// unblocked before the reset was answered: that reset is the first step
	unsigned started = B.st.init_started;
	bh_hci_block(&B, false, g_now);
	CHECK(B.state == BH_HCI_INIT && B.st.init_started == started + 1 && count_cmds() == cmds + 1);
	answered = W.count - 1;
	sc_run();
	CHECK(B.state == BH_HCI_READY && B.acl_pkts == 8);
	// the reset's answer arrives while blocked
	bh_hci_block(&B, true, g_now);
	answered = W.count - 1;
	sc_run();
	CHECK(B.state == BH_HCI_BLOCKED && bh_hci_idle(&B));
	unsigned dn = B.st.init_started;
	bh_hci_block(&B, false, g_now);
	CHECK(B.st.init_started == dn + 1);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
	// an unanswered reset while blocked is forgotten, without a re-initialization
	bh_hci_block(&B, true, g_now);
	bh_hci_tick(&B, g_now);
	tick_after(BH_CMD_TIMEOUT_NS);
	CHECK(B.state == BH_HCI_BLOCKED && bh_hci_idle(&B) && bh_hci_next(&B) == UINT64_MAX);
	// events and data are ignored while blocked
	int ne = n_evs;
	evt(BH_EV_INQUIRY_COMPLETE, (const uint8_t[]){ 0 }, 1);
	CHECK(n_evs == ne);
	bh_hci_block(&B, false, g_now);
	sc_run();
	// transport down and up
	bh_hci_link(&B, false, g_now);
	CHECK(B.state == BH_HCI_DOWN && bh_hci_cmd(&B, 0x1001, NULL, 0, 4) == -BH_E_NODEV && bh_hci_next(&B) == UINT64_MAX);
	evt(BH_EV_INQUIRY_COMPLETE, (const uint8_t[]){ 0 }, 1);
	CHECK(n_evs == ne);
	bh_hci_link(&B, true, g_now);
	CHECK(B.state == BH_HCI_INIT);
	sc_run();
	CHECK(B.state == BH_HCI_READY);
	// lost packets: initialize again
	unsigned s0 = B.st.init_started;
	bh_hci_lost(&B, g_now);
	CHECK(B.state == BH_HCI_INIT && B.st.lost == 1 && B.st.init_started == s0 + 1);
	sc_run();
	bh_hci_block(&B, true, g_now);
	bh_hci_lost(&B, g_now);
	CHECK(B.state == BH_HCI_BLOCKED && B.st.init_started == s0 + 1);
	// blocked before the transport is there
	resetA();
	bh_hci_block(&B, true, g_now);
	CHECK(B.state == BH_HCI_DOWN && count_cmds() == 0);
	bh_hci_link(&B, true, g_now);
	CHECK(B.state == BH_HCI_BLOCKED && count_cmds() == 0);
	bh_hci_block(&B, false, g_now);
	CHECK(B.state == BH_HCI_INIT && count_cmds() == 1);
}

static void a_events(void)
{
	sc_default();
	ready_up();
	unsigned be = B.st.bad_events;
	// an event whose length byte disagrees with the bytes present
	feed((const uint8_t[]){ BH_H4_EVENT, 0x0E, 5, 1, 0, 0 }, 6);
	CHECK(B.st.bad_events == be + 1);
	feed((const uint8_t[]){ BH_H4_EVENT, 0x0E, 1, 1, 0, 0 }, 6);
	CHECK(B.st.bad_events == be + 2);
	feed((const uint8_t[]){ BH_H4_EVENT }, 1);
	CHECK(B.st.bad_events == be + 3);
	feed((const uint8_t[]){ BH_H4_EVENT, 0x0E }, 2);
	CHECK(B.st.bad_events == be + 4);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0 }, 2);
	CHECK(B.st.bad_events == be + 5);
	evt(BH_EV_COMMAND_STATUS, (const uint8_t[]){ 0, 1, 1 }, 3);
	CHECK(B.st.bad_events == be + 6);
	evt(BH_EV_COMMAND_STATUS, (const uint8_t[]){ 0, 1, 1, 0x10, 0 }, 5);
	CHECK(B.st.bad_events == be + 7);
	// events the core does not consume are passed on
	n_evs = 0;
	evt(0x77, (const uint8_t[]){ 1, 2 }, 2);
	evt(BH_EV_LE_META, (const uint8_t[]){ BH_LE_EV_ADVERTISING_REPORT, 0 }, 2);
	CHECK(n_evs == 2 && evs[0].code == 0x77 && evs[0].len == 2 && evs[0].p[1] == 2 && evs[1].code == BH_EV_LE_META &&
	      evs[1].p[0] == BH_LE_EV_ADVERTISING_REPORT);
	// neither event nor ACL data
	feed((const uint8_t[]){ BH_H4_SCO, 1, 0, 0 }, 4);
	CHECK(B.st.other_h4 == 1);
	feed(NULL, 0);
	CHECK(B.st.bad_packets == 1);
	CHECK(bh_hci_cmd(&B, 0x1001, NULL, 0, 1) == 0);
	// random garbage never crashes and never leaves a table above its bound
	srand(12345);
	for (int i = 0; i < 20000; i++) {
		uint8_t p[40];
		size_t n = (size_t)(rand() % 40);
		for (size_t k = 0; k < n; k++)
			p[k] = (uint8_t)rand();
		if (n && (rand() & 1))
			p[0] = (uint8_t)(rand() % 2 ? BH_H4_EVENT : BH_H4_ACL);
		if (n > 2 && p[0] == BH_H4_EVENT && (rand() & 1))
			p[2] = (uint8_t)(n - 3);
		if (n > 4 && p[0] == BH_H4_ACL && (rand() & 1)) {
			p[3] = (uint8_t)(n - 5);
			p[4] = 0;
		}
		if (n > 3 && p[0] == BH_H4_EVENT && p[1] == BH_EV_LE_META && (rand() & 1))
			p[3] = 1;
		feed(p, n);
		if (i % 97 == 0)
			sc_run();
	}
	CHECK(B.qn <= BH_CMD_QUEUE && B.acl_n <= BH_ACL_QUEUE && B.credits <= BH_MAX_CREDITS);
}

int main(void)
{
	a_init_capability();
	a_no_public_address();
	a_start_values();
	a_spec_literals();
	a_credits();
	a_timeouts();
	a_send_failure();
	a_reentry();
	a_acl();
	a_classic_conn();
	a_early_conn();
	a_pools();
	a_fair();
	a_name();
	a_optional_refused();
	a_secrets();
	a_trace_secrets();
	a_power();
	a_events();
	return check_done();
}
