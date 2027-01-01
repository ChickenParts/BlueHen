// The virtual controller: its command table, inquiry, names, advertising and scan
// responses, the accept list, one connection with data echoed, what it masks and what it
// refuses, the controller core brought up against it, and the socket server with one
// controller and with two on one air.
// Packets are fed in exact-size heap buffers.
#include "check.h"
#include "btsim.h"
#include "bluehen/hci.h"
#include "core/hci_wire.h"
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MS UINT64_C(1000000)

static struct {
	uint8_t pk[600][260];
	size_t n[600];
	int count;
} out;
static struct btsim S;
static struct btsim_cfg C;
static uint64_t now = 1000 * MS;

static int keep(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	if (out.count < 600 && len <= sizeof out.pk[0]) {
		memcpy(out.pk[out.count], h4, len);
		out.n[out.count++] = len;
	}
	return 0;
}
static void feed(const void *pkt, size_t len)
{
	uint8_t *e = malloc(len ? len : 1);
	if (len)
		memcpy(e, pkt, len);
	btsim_rx(&S, e, len, now);
	free(e);
}
static void cmd(uint16_t op, const void *p, size_t n)
{
	uint8_t b[4 + 255] = { BH_H4_COMMAND, (uint8_t)op, (uint8_t)(op >> 8), (uint8_t)n };
	if (p && n)
		memcpy(b + 4, p, n);
	out.count = 0;
	feed(b, 4 + n);
}
#define CMD(op, ...) cmd(op, (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))

// Status of the Command Complete or Command Status for `op` among the packets out, -1 none.
static int status_of(uint16_t op)
{
	for (int i = 0; i < out.count; i++) {
		const uint8_t *p = out.pk[i];
		if (p[1] == BH_EV_COMMAND_COMPLETE && (p[4] | p[5] << 8) == op)
			return p[6];
		if (p[1] == BH_EV_COMMAND_STATUS && (p[5] | p[6] << 8) == op)
			return p[3];
	}
	return -1;
}
static const uint8_t *ret_of(uint16_t op)
{
	for (int i = 0; i < out.count; i++)
		if (out.pk[i][1] == BH_EV_COMMAND_COMPLETE && (out.pk[i][4] | out.pk[i][5] << 8) == op)
			return out.pk[i] + 7;
	return NULL;
}
static int events(uint8_t code)
{
	int n = 0;
	for (int i = 0; i < out.count; i++)
		n += out.pk[i][0] == BH_H4_EVENT && out.pk[i][1] == code;
	return n;
}
static const uint8_t *nth_event(uint8_t code, int nth) // its parameters
{
	for (int i = 0; i < out.count; i++)
		if (out.pk[i][0] == BH_H4_EVENT && out.pk[i][1] == code && nth-- == 0)
			return out.pk[i] + 3;
	return NULL;
}
static void run_for(uint64_t ns)
{
	uint64_t end = now + ns;
	for (int i = 0; i < 5000; i++) {
		uint64_t next = btsim_next(&S);
		if (next > end)
			break;
		if (next > now)
			now = next;
		btsim_tick(&S, now);
	}
	now = end;
}

static struct btsim_peer *add_peer(uint8_t id, bool classic, bool le, const char *name)
{
	struct btsim_peer *p = &C.peers[C.n_peers++];
	memset(p, 0, sizeof *p);
	uint8_t a[6] = { id, 0x22, 0x33, 0x44, 0x55, 0x66 };
	memcpy(p->addr, a, 6);
	p->classic = classic;
	p->le = le;
	p->rssi = (int8_t)(-40 - id);
	p->cod = 0x240404;
	if (name)
		strncpy(p->name, name, BTSIM_NAME_LEN);
	p->adv_len = 3;
	memcpy(p->adv, (const uint8_t[]){ 2, 1, 6 }, 3);
	return p;
}
static void base_cfg(void)
{
	memset(&C, 0, sizeof C);
	memcpy(C.addr, (const uint8_t[]){ 1, 2, 3, 4, 5, 6 }, 6);
	struct btsim_peer *p = add_peer(1, true, false, "Speaker");
	p->eir[0] = 8;
	p->eir[1] = 9;
	memcpy(p->eir + 2, "Speaker", 7);
	p = add_peer(2, false, true, NULL);
	p->random = true;
	p->rsp_len = 4;
	memcpy(p->rsp, (const uint8_t[]){ 3, 9, 'K', 'B' }, 4);
	add_peer(3, true, true, "Headphones");
}
static void start(void)
{
	out.count = 0;
	btsim_init(&S, &C, keep, NULL);
}
// Unmask what a host would.
static void unmask(void)
{
	uint8_t m[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5F, 0, 0x20 };
	cmd(BH_OP_SET_EVENT_MASK, m, 8);
}
static void inquiry(uint8_t units, uint8_t max) { CMD(BH_OP_INQUIRY, 0x33, 0x8B, 0x9E, units, max); }
static void scan_params(uint8_t type) { CMD(BH_OP_LE_SET_SCAN_PARAMETERS, type, 0x12, 0, 0x12, 0, 1, 0); }
static void random_addr(void) { CMD(BH_OP_LE_SET_RANDOM_ADDRESS, 9, 8, 7, 6, 5, 4); }

static void t_table(void)
{
	base_cfg();
	start();
	uint8_t mask[64];
	btsim_supported_commands(mask);
	static const struct { int octet, bit; } need[] = {
		{ 0, 0 }, { 0, 1 }, { 0, 4 }, { 0, 5 }, { 0, 7 }, { 1, 0 }, { 1, 1 }, { 1, 2 }, { 1, 3 }, { 1, 4 },
		{ 1, 5 }, { 1, 7 }, { 2, 0 }, { 2, 3 }, { 2, 4 }, { 2, 5 }, { 2, 6 }, { 5, 6 }, { 5, 7 }, { 7, 0 },
		{ 7, 7 }, { 9, 0 }, { 9, 1 }, { 12, 7 }, { 14, 3 }, { 14, 5 }, { 14, 6 }, { 14, 7 }, { 15, 1 },
		{ 17, 1 }, { 17, 6 }, { 18, 7 }, { 19, 0 }, { 19, 1 }, { 19, 2 }, { 19, 3 }, { 19, 5 }, { 20, 3 },
		{ 20, 4 }, { 24, 6 }, { 25, 0 }, { 25, 1 }, { 25, 2 }, { 25, 4 }, { 25, 5 }, { 25, 7 }, { 26, 0 },
		{ 26, 1 }, { 26, 2 }, { 26, 3 }, { 26, 4 }, { 26, 5 }, { 26, 6 }, { 26, 7 }, { 27, 0 }, { 27, 2 },
		{ 28, 0 }, { 28, 1 }, { 28, 2 }, { 32, 3 },
	};
	uint8_t want[64] = { 0 };
	for (size_t i = 0; i < sizeof need / sizeof need[0]; i++)
		want[need[i].octet] |= (uint8_t)(1u << need[i].bit);
	CHECK(memcmp(mask, want, 64) == 0);
	// every command answers, and a wrong parameter length is refused
	for (size_t i = 0; i < btsim_ncmds(); i++) {
		uint16_t op;
		uint8_t plen, zero[255] = { 0 };
		int octet, bit;
		bool status;
		btsim_cmd_info(i, &op, &plen, &octet, &bit, &status);
		cmd(op, zero, plen);
		CHECK(status_of(op) >= 0 && status_of(op) != 0x01);
		CHECK(events(status ? BH_EV_COMMAND_STATUS : BH_EV_COMMAND_COMPLETE) >= 1);
		cmd(op, zero, plen + 1u);
		CHECK(status_of(op) == 0x12);
		if (plen) {
			cmd(op, zero, plen - 1u);
			CHECK(status_of(op) == 0x12);
		}
	}
	cmd(0x1234, NULL, 0);
	CHECK(status_of(0x1234) == 0x01 && S.st.cmds_unknown == 1);
	// broken packets are counted, not answered
	unsigned bad = S.st.bad_packets;
	out.count = 0;
	feed(NULL, 0);
	feed((const uint8_t[]){ BH_H4_COMMAND }, 1);
	feed((const uint8_t[]){ BH_H4_COMMAND, 3, 12 }, 3);
	feed((const uint8_t[]){ BH_H4_COMMAND, 3, 12, 1 }, 4);    // says 1, has 0
	feed((const uint8_t[]){ BH_H4_COMMAND, 3, 12, 0, 0 }, 5); // says 0, has 1
	CHECK(out.count == 0 && S.st.bad_packets == bad + 5);
	feed((const uint8_t[]){ BH_H4_SCO, 1, 0, 0 }, 4);
	CHECK(out.count == 0 && S.st.other_h4 == 1);
	// what it says about itself
	start();
	cmd(BH_OP_READ_BD_ADDR, NULL, 0);
	CHECK(ret_of(BH_OP_READ_BD_ADDR) && memcmp(ret_of(BH_OP_READ_BD_ADDR), C.addr, 6) == 0);
	cmd(BH_OP_READ_LOCAL_COMMANDS, NULL, 0);
	CHECK(ret_of(BH_OP_READ_LOCAL_COMMANDS) && memcmp(ret_of(BH_OP_READ_LOCAL_COMMANDS), mask, 64) == 0);
	cmd(BH_OP_READ_LOCAL_FEATURES, NULL, 0);
	const uint8_t *f = ret_of(BH_OP_READ_LOCAL_FEATURES);
	CHECK(f && f[3] == 0x40 && f[4] == 0x40 && f[6] == 0x09);
}

static void t_inquiry(void)
{
	base_cfg();
	start();
	unmask();
	CMD(BH_OP_WRITE_INQUIRY_MODE, 2);
	CHECK(status_of(BH_OP_WRITE_INQUIRY_MODE) == 0);
	CMD(BH_OP_WRITE_INQUIRY_MODE, 3);
	CHECK(status_of(BH_OP_WRITE_INQUIRY_MODE) == 0x12);
	inquiry(8, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0 && out.count == 1);
	out.count = 0;
	run_for(10239 * MS);
	CHECK(events(BH_EV_INQUIRY_COMPLETE) == 0);
	// one with an extended response, one without
	CHECK(events(BH_EV_EXTENDED_INQUIRY_RESULT) == 1 && events(BH_EV_INQUIRY_RESULT_RSSI) == 1);
	const uint8_t *r = nth_event(BH_EV_EXTENDED_INQUIRY_RESULT, 0);
	CHECK(r && r[0] == 1 && memcmp(r + 1, C.peers[0].addr, 6) == 0 && r[9] == 0x04 && r[10] == 0x04 && r[11] == 0x24 &&
	      (int8_t)r[14] == -41 && r[15] == 8 && r[17] == 'S');
	r = nth_event(BH_EV_INQUIRY_RESULT_RSSI, 0);
	CHECK(r && memcmp(r + 1, C.peers[2].addr, 6) == 0 && r[9] == 0x04 && r[11] == 0x24 && (int8_t)r[14] == -43);
	run_for(1 * MS);
	CHECK(events(BH_EV_INQUIRY_COMPLETE) == 1 && nth_event(BH_EV_INQUIRY_COMPLETE, 0)[0] == 0);
	CHECK(btsim_next(&S) == UINT64_MAX);
	// the other two formats
	CMD(BH_OP_WRITE_INQUIRY_MODE, 0);
	inquiry(1, 0);
	out.count = 0;
	run_for(2000 * MS);
	CHECK(events(BH_EV_INQUIRY_RESULT) == 2 && events(BH_EV_INQUIRY_COMPLETE) == 1);
	r = nth_event(BH_EV_INQUIRY_RESULT, 0);
	CHECK(r && out.n[0] == 3 + 15 && r[10] == 0x04 && r[12] == 0x24);
	CMD(BH_OP_WRITE_INQUIRY_MODE, 1);
	inquiry(1, 1); // at most one response
	out.count = 0;
	run_for(2000 * MS);
	CHECK(events(BH_EV_INQUIRY_RESULT_RSSI) == 1 && events(BH_EV_EXTENDED_INQUIRY_RESULT) == 0);
	// busy, cancel without completion
	inquiry(8, 0);
	inquiry(8, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x0C);
	cmd(BH_OP_INQUIRY_CANCEL, NULL, 0);
	CHECK(status_of(BH_OP_INQUIRY_CANCEL) == 0);
	out.count = 0;
	run_for(20000 * MS);
	CHECK(out.count == 0);
	cmd(BH_OP_INQUIRY_CANCEL, NULL, 0);
	CHECK(status_of(BH_OP_INQUIRY_CANCEL) == 0x0C);
	// parameters (7.1.1): access code, length 1 to 0x30
	CMD(BH_OP_INQUIRY, 0x40, 0x8B, 0x9E, 8, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x12);
	CMD(BH_OP_INQUIRY, 0xFF, 0x8A, 0x9E, 8, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x12);
	inquiry(0, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x12);
	inquiry(0x31, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x12);
	// by default Extended Inquiry Result is masked (7.3.1)
	start();
	CMD(BH_OP_WRITE_INQUIRY_MODE, 2);
	inquiry(1, 0);
	out.count = 0;
	run_for(2000 * MS);
	CHECK(events(BH_EV_EXTENDED_INQUIRY_RESULT) == 0 && events(BH_EV_INQUIRY_RESULT_RSSI) == 1);
}

static void name_request(const struct btsim_peer *p)
{
	uint8_t a[10] = { 0 };
	memcpy(a, p->addr, 6);
	cmd(BH_OP_REMOTE_NAME_REQUEST, a, 10);
}
static void t_names(void)
{
	base_cfg();
	start();
	unmask();
	name_request(&C.peers[0]);
	CHECK(status_of(BH_OP_REMOTE_NAME_REQUEST) == 0 && events(BH_EV_REMOTE_NAME_COMPLETE) == 0);
	name_request(&C.peers[2]);
	CHECK(status_of(BH_OP_REMOTE_NAME_REQUEST) == 0x0C); // one at a time
	out.count = 0;
	run_for(100 * MS);
	const uint8_t *r = nth_event(BH_EV_REMOTE_NAME_COMPLETE, 0);
	CHECK(r && r[0] == 0 && memcmp(r + 1, C.peers[0].addr, 6) == 0 && strcmp((const char *)r + 7, "Speaker") == 0 &&
	      out.n[0] == 3 + 255);
	name_request(&C.peers[1]); // LE only: nobody answers a page
	out.count = 0;
	run_for(100 * MS);
	r = nth_event(BH_EV_REMOTE_NAME_COMPLETE, 0);
	CHECK(r && r[0] == 0x04);
	// cancel
	name_request(&C.peers[0]);
	cmd(BH_OP_REMOTE_NAME_CANCEL, C.peers[2].addr, 6);
	CHECK(status_of(BH_OP_REMOTE_NAME_CANCEL) == 0x12);
	cmd(BH_OP_REMOTE_NAME_CANCEL, C.peers[0].addr, 6);
	CHECK(status_of(BH_OP_REMOTE_NAME_CANCEL) == 0);
	cmd(BH_OP_REMOTE_NAME_CANCEL, C.peers[0].addr, 6);
	CHECK(status_of(BH_OP_REMOTE_NAME_CANCEL) == 0x12);
	out.count = 0;
	run_for(100 * MS);
	r = nth_event(BH_EV_REMOTE_NAME_COMPLETE, 0);
	CHECK(events(BH_EV_REMOTE_NAME_COMPLETE) == 1 && r && r[0] == 0x02);
}

static const uint8_t *report(int nth) { return nth_event(BH_EV_LE_META, nth); }
static void t_scan(void)
{
	base_cfg();
	start();
	unmask();
	scan_params(0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_PARAMETERS) == 0);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0x12); // random own address, none set (7.8.11)
	random_addr();
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0);
	// disallowed while scanning (7.8.4, 7.8.10)
	random_addr();
	CHECK(status_of(BH_OP_LE_SET_RANDOM_ADDRESS) == 0x0C);
	scan_params(1);
	CHECK(status_of(BH_OP_LE_SET_SCAN_PARAMETERS) == 0x0C);
	// passive: advertising only, from the LE peers
	out.count = 0;
	run_for(50 * MS);
	CHECK(events(BH_EV_LE_META) == 2);
	const uint8_t *r = report(0);
	CHECK(r && r[0] == 2 && r[1] == 1 && r[2] == 0 && r[3] == 1 && memcmp(r + 4, C.peers[1].addr, 6) == 0 &&
	      r[10] == 3 && (int8_t)r[14] == -42);
	out.count = 0;
	run_for(100 * MS);
	CHECK(events(BH_EV_LE_META) == 2); // again every interval
	// active: the scan response follows
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 0, 0);
	scan_params(1);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	out.count = 0;
	run_for(50 * MS);
	CHECK(events(BH_EV_LE_META) == 3);
	r = report(1);
	CHECK(r && r[2] == 4 && r[10] == 4 && r[12] == 9);
	// duplicates filtered
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 0, 0);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 1);
	out.count = 0;
	run_for(500 * MS);
	CHECK(events(BH_EV_LE_META) == 3);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 0, 0);
	out.count = 0;
	run_for(500 * MS);
	CHECK(out.count == 0 && btsim_next(&S) == UINT64_MAX);
	// parameters
	static const uint8_t bad[][7] = {
		{ 2, 0x12, 0, 0x12, 0, 1, 0 },    // type
		{ 0, 0x01, 0x40, 0x12, 0, 1, 0 }, // interval above 0x4000
		{ 0, 0x12, 0, 3, 0, 1, 0 },       // window below 4
		{ 0, 0x12, 0, 0x13, 0, 1, 0 },    // window above interval
		{ 0, 0x12, 0, 0x12, 0, 4, 0 },    // own address type
		{ 0, 0x12, 0, 0x12, 0, 1, 4 },    // policy
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		cmd(BH_OP_LE_SET_SCAN_PARAMETERS, bad[i], 7);
		CHECK(status_of(BH_OP_LE_SET_SCAN_PARAMETERS) == 0x12);
	}
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 2, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0x12);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 2);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0x12);
	// accept list policy
	CMD(0x2011, 0, 3, 0x22, 0x33, 0x44, 0x55, 0x66);
	CMD(BH_OP_LE_SET_SCAN_PARAMETERS, 0, 0x12, 0, 0x12, 0, 1, 1);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	out.count = 0;
	run_for(50 * MS);
	CHECK(events(BH_EV_LE_META) == 1 && report(0)[4] == 3);
	// LE events masked
	CMD(BH_OP_LE_SET_EVENT_MASK, 0x01, 0, 0, 0, 0, 0, 0, 0);
	out.count = 0;
	run_for(200 * MS);
	CHECK(events(BH_EV_LE_META) == 0);
	// Reset stops everything
	scan_params(0);
	cmd(BH_OP_RESET, NULL, 0);
	out.count = 0;
	run_for(500 * MS);
	CHECK(out.count == 0 && !S.scan.enabled && !S.random_set);
	CMD(0x200A, 1);
	random_addr();
	CHECK(status_of(BH_OP_LE_SET_RANDOM_ADDRESS) == 0x0C); // while advertising
}

// The option: a controller that cannot scan during an inquiry.
static void t_refuse(void)
{
	base_cfg();
	C.refuse_scan_during_inquiry = true;
	start();
	random_addr();
	scan_params(1);
	inquiry(8, 0);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0x0C);
	cmd(BH_OP_INQUIRY_CANCEL, NULL, 0);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0);
	inquiry(8, 0);
	CHECK(status_of(BH_OP_INQUIRY) == 0x0C);
	// without the option both run
	C.refuse_scan_during_inquiry = false;
	start();
	random_addr();
	scan_params(1);
	inquiry(8, 0);
	CMD(BH_OP_LE_SET_SCAN_ENABLE, 1, 0);
	CHECK(status_of(BH_OP_LE_SET_SCAN_ENABLE) == 0);
}

static void create(uint8_t policy, uint8_t type, const uint8_t *addr)
{
	uint8_t p[25] = { 0x60, 0, 0x30, 0, policy, type };
	if (addr)
		memcpy(p + 6, addr, 6);
	p[13] = 0x18;
	p[19] = 0x2A;
	cmd(BH_OP_LE_CREATE_CONNECTION, p, sizeof p);
}
static void acl(uint16_t hf, size_t n)
{
	uint8_t p[5 + 300] = { BH_H4_ACL, (uint8_t)hf, (uint8_t)(hf >> 8), (uint8_t)n, (uint8_t)(n >> 8) };
	for (size_t i = 0; i < n; i++)
		p[5 + i] = (uint8_t)i;
	out.count = 0;
	feed(p, 5 + n);
}
static void t_connect(void)
{
	base_cfg();
	start();
	unmask();
	create(0, 1, C.peers[1].addr);
	CHECK(status_of(BH_OP_LE_CREATE_CONNECTION) == 0);
	const uint8_t *r = report(0);
	CHECK(r && r[0] == 1 && r[1] == 0 && r[2] == 0x40 && r[3] == 0 && r[5] == 1 &&
	      memcmp(r + 6, C.peers[1].addr, 6) == 0 && r[12] == 0x18 && r[16] == 0x2A);
	acl(0x0040, 20);
	CHECK(out.count == 2 && events(BH_EV_NUM_COMPLETED_PACKETS) == 1 && out.pk[1][0] == BH_H4_ACL &&
	      out.pk[1][1] == 0x40 && out.pk[1][2] == 0x20 && out.n[1] == 25 && out.pk[1][24] == 19);
	acl(0x1040, BTSIM_ACL_LEN);
	CHECK(out.count == 2 && out.pk[1][2] == 0x10);
	acl(0x0040, BTSIM_ACL_LEN + 1);
	CHECK(out.count == 0 && S.st.acl_too_long == 1);
	acl(0x0041, 1);
	CHECK(out.count == 0 && S.st.acl_bad_handle == 1);
	unsigned bad = S.st.bad_packets;
	out.count = 0;
	feed((const uint8_t[]){ BH_H4_ACL, 0x40, 0, 1 }, 4);
	feed((const uint8_t[]){ BH_H4_ACL, 0x40, 0, 2, 0, 9 }, 6);
	feed((const uint8_t[]){ BH_H4_ACL, 0x40, 0, 0, 0, 9 }, 6);
	CHECK(out.count == 0 && S.st.bad_packets == bad + 3);
	CMD(BH_OP_DISCONNECT, 0x41, 0, 0x13);
	CHECK(status_of(BH_OP_DISCONNECT) == 0x02);
	CMD(BH_OP_DISCONNECT, 0x40, 0, 0x13);
	CHECK(status_of(BH_OP_DISCONNECT) == 0 && events(BH_EV_DISCONNECTION_COMPLETE) == 1);
	// nobody answers: pending until cancelled
	uint8_t nobody[6] = { 7, 7, 7, 7, 7, 7 };
	create(0, 0, nobody);
	CHECK(events(BH_EV_LE_META) == 0);
	create(0, 1, C.peers[1].addr);
	CHECK(status_of(BH_OP_LE_CREATE_CONNECTION) == 0x0C);
	cmd(0x200E, NULL, 0);
	CHECK(status_of(0x200E) == 0 && report(0)[1] == 0x02);
	cmd(0x200E, NULL, 0);
	CHECK(status_of(0x200E) == 0x0C);
	// by accept list, up to the connection limit
	CMD(0x2011, 0, 3, 0x22, 0x33, 0x44, 0x55, 0x66);
	for (int i = 0; i < BTSIM_MAX_CONN; i++) {
		create(1, 0, NULL);
		CHECK(report(0) && report(0)[1] == 0);
	}
	create(1, 0, NULL);
	CHECK(report(0) && report(0)[1] == 0x0D);
	// the accept list is bounded, duplicates are one entry
	cmd(0x2010, NULL, 0);
	for (uint8_t i = 0; i < BTSIM_ACCEPT_LIST; i++) {
		CMD(0x2011, 0, i, 1, 1, 1, 1, 1);
		CMD(0x2011, 0, i, 1, 1, 1, 1, 1);
		CHECK(status_of(0x2011) == 0);
	}
	CMD(0x2011, 0, 99, 1, 1, 1, 1, 1);
	CHECK(status_of(0x2011) == 0x07);
	// advertising data is bounded
	uint8_t data[32] = { 32 };
	cmd(0x2008, data, 32);
	CHECK(status_of(0x2008) == 0x12);
	data[0] = 31;
	cmd(0x2009, data, 32);
	CHECK(status_of(0x2009) == 0 && S.adv.rsp_len == 31);
}

static void t_init_bounds(void)
{
	base_cfg();
	C.n_peers = BTSIM_MAX_PEERS + 1;
	C.peers[0].adv_len = 200;
	C.peers[0].rsp_len = 200;
	start();
	CHECK(S.cfg.n_peers == BTSIM_MAX_PEERS && S.cfg.peers[0].adv_len == BTSIM_ADV_MAX &&
	      S.cfg.peers[0].rsp_len == BTSIM_ADV_MAX);
}

// ---- the controller core brought up against it ----
static struct bh_hci H;
static int host_send(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	btsim_rx(&S, h4, len, now);
	return 0;
}
static void t_core(void)
{
	base_cfg();
	start();
	struct bh_hci_io io = { .send = host_send };
	bh_hci_init(&H, &io);
	bh_hci_link(&H, true, now);
	for (int i = 0; i < out.count && i < 100; i++) { // the queue grows as the core answers
		uint8_t copy[260];
		memcpy(copy, out.pk[i], out.n[i]);
		bh_hci_rx(&H, copy, out.n[i], now);
	}
	CHECK(H.state == BH_HCI_READY && H.le && H.bredr && H.pool[0].pkts == BTSIM_ACL_PKTS &&
	      H.pool[1].pkts == BTSIM_ACL_PKTS && H.bdaddr[0] == 1);
	CHECK(S.inquiry_mode == 2 && S.le_host == 1 && S.event_mask[5] == 0xDF && S.scan_enable == 0);
}

// ---- the socket server ----
static int read_all(int fd, uint8_t *p, size_t n)
{
	size_t got = 0;
	while (got < n) {
		ssize_t r = read(fd, p + got, n - got);
		if (r <= 0)
			return -1;
		got += (size_t)r;
	}
	return 0;
}
static int connect_to(const char *path)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
	for (int i = 0; i < 500; i++) {
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0)
			return fd;
		close(fd);
		nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
	}
	return -1;
}
static void t_server(void)
{
	char path[64]; // unique: mutation runs run side by side
	snprintf(path, sizeof path, "btsim-test-%d.sock", (int)getpid());
	unlink(path);
	pid_t pid = fork();
	if (pid == 0) {
		alarm(60); // survives exec: the server cannot outlive a test that dies
		execl(BTSIM_BIN, "btsim", "--listen", path, "--addr", "02:00:00:00:00:01", "--peer",
		      "02:00:00:00:00:10,classic,name=Test Speaker,rssi=-55,cod=0x240404", (char *)NULL);
		_exit(127);
	}
	for (int round = 0; round < 2; round++) { // the controller is fresh for each host
		int fd = connect_to(path);
		CHECK(fd >= 0);
		alarm(20);
		uint8_t r[64];
		// one command split in two writes, then two commands in one
		CHECK(write(fd, (const uint8_t[]){ 1, 0x09 }, 2) == 2);
		nanosleep(&(struct timespec){ .tv_nsec = 20000000 }, NULL);
		CHECK(write(fd, (const uint8_t[]){ 0x10, 0 }, 2) == 2);
		CHECK(read_all(fd, r, 13) == 0 && r[0] == 4 && r[1] == 0x0E && r[6] == 0 && r[7] == 0x01 && r[12] == 0x02);
		CHECK(write(fd, (const uint8_t[]){ 1, 3, 12, 0, 1, 3, 12, 0 }, 8) == 8);
		CHECK(read_all(fd, r, 14) == 0 && r[1] == 0x0E && r[8] == 0x0E);
		// timed events arrive by themselves
		CHECK(write(fd, (const uint8_t[]){ 1, 1, 4, 5, 0x33, 0x8B, 0x9E, 1, 0 }, 9) == 9);
		CHECK(read_all(fd, r, 7) == 0 && r[1] == 0x0F && r[3] == 0);
		CHECK(read_all(fd, r, 18) == 0 && r[1] == 0x02 && r[4] == 0x10);
		CHECK(read_all(fd, r, 4) == 0 && r[1] == 0x01);
		close(fd);
		alarm(0);
	}
	// something that is not H4 ends the session, not the server
	int fd = connect_to(path);
	alarm(20);
	uint8_t c;
	CHECK(write(fd, "\x7f", 1) == 1);
	CHECK(read(fd, &c, 1) == 0);
	close(fd);
	fd = connect_to(path);
	CHECK(fd >= 0);
	close(fd);
	alarm(0);
	kill(pid, SIGTERM);
	int st = 0;
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
	CHECK(access(path, F_OK) != 0);
}

// One H4 packet, an event or ACL data. Its parameters start at r + 3.
static int read_packet(int fd, uint8_t *r)
{
	if (read_all(fd, r, 3))
		return -1;
	if (r[0] == BH_H4_EVENT)
		return read_all(fd, r + 3, r[2]) ? -1 : r[1];
	if (r[0] != BH_H4_ACL || read_all(fd, r + 3, 2) || r[4] || read_all(fd, r + 5, r[3]))
		return -1;
	return 0x100;
}
// The next one of this code, whatever comes before it.
static bool await(int fd, uint8_t *r, int code)
{
	for (int i = 0; i < 40; i++) {
		int got = read_packet(fd, r);
		if (got == code)
			return true;
		if (got < 0)
			break;
	}
	return false;
}
static void send_cmd(int fd, uint16_t op, const void *p, size_t n)
{
	uint8_t b[4 + 255] = { BH_H4_COMMAND, (uint8_t)op, (uint8_t)(op >> 8), (uint8_t)n };
	if (n)
		memcpy(b + 4, p, n);
	CHECK(write(fd, b, 4 + n) == (ssize_t)(4 + n));
}

// Two sockets, one air: two hosts find and reach each other.
static void t_air_server(void)
{
	char path[2][64];
	for (int i = 0; i < 2; i++) {
		snprintf(path[i], sizeof path[i], "btsim-air%d-%d.sock", i, (int)getpid());
		unlink(path[i]);
	}
	pid_t pid = fork();
	if (pid == 0) {
		alarm(60);
		execl(BTSIM_BIN, "btsim", "--air", path[0], path[1], "--addr", "02:00:00:00:00:07", (char *)NULL);
		_exit(127);
	}
	int a = connect_to(path[0]), b = connect_to(path[1]);
	CHECK(a >= 0 && b >= 0);
	alarm(30);
	uint8_t r[300];
	send_cmd(b, BH_OP_READ_BD_ADDR, NULL, 0); // the second address is the first one plus one
	CHECK(await(b, r, BH_EV_COMMAND_COMPLETE) && r[7] == 0x08 && r[12] == 0x02);
	static const uint8_t mask[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F };
	send_cmd(a, BH_OP_SET_EVENT_MASK, mask, 8);
	send_cmd(b, BH_OP_SET_EVENT_MASK, mask, 8);
	// LE: B advertises, A connects with a short supervision timeout, data goes over
	static const uint8_t adv[15] = { 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0 };
	send_cmd(b, 0x2006, adv, sizeof adv);
	send_cmd(b, 0x200A, (const uint8_t[]){ 1 }, 1);
	CHECK(await(b, r, BH_EV_COMMAND_COMPLETE) && await(b, r, BH_EV_COMMAND_COMPLETE) &&
	      await(b, r, BH_EV_COMMAND_COMPLETE));
	uint8_t create[25] = { 0x60, 0, 0x30, 0, 0, 0, 0x08, 0, 0, 0, 0, 0x02 };
	create[13] = 0x18;
	create[19] = 20; // 200 ms
	send_cmd(a, BH_OP_LE_CREATE_CONNECTION, create, sizeof create);
	CHECK(await(a, r, BH_EV_LE_META) && r[3] == 1 && r[4] == 0);
	CHECK(await(b, r, BH_EV_LE_META) && r[3] == 1 && r[4] == 0 && r[7] == 1);
	CHECK(write(a, (const uint8_t[]){ 2, 0x40, 0, 2, 0, 'h', 'i' }, 7) == 7);
	CHECK(await(b, r, 0x100) && r[5] == 'h' && r[6] == 'i');
	CHECK(await(a, r, BH_EV_NUM_COMPLETED_PACKETS));
	// a host that goes takes its controller with it
	close(b);
	CHECK(await(a, r, BH_EV_DISCONNECTION_COMPLETE) && r[6] == 0x08);
	// and the next one gets a fresh one, that can be paged
	b = connect_to(path[1]);
	CHECK(b >= 0);
	send_cmd(b, BH_OP_WRITE_SCAN_ENABLE, (const uint8_t[]){ 2 }, 1);
	CHECK(await(b, r, BH_EV_COMMAND_COMPLETE));
	const uint8_t page[13] = { 0x08, 0, 0, 0, 0, 0x02, 0x18, 0xCC, 1, 0, 0, 0, 1 };
	send_cmd(a, BH_OP_CREATE_CONNECTION, page, sizeof page);
	CHECK(await(b, r, BH_EV_CONNECTION_REQUEST) && r[3] == 0x07);
	const uint8_t accept_it[7] = { 0x07, 0, 0, 0, 0, 0x02, 1 };
	send_cmd(b, BH_OP_ACCEPT_CONNECTION_REQUEST, accept_it, sizeof accept_it);
	CHECK(await(a, r, BH_EV_CONNECTION_COMPLETE) && r[3] == 0);
	CHECK(await(b, r, BH_EV_CONNECTION_COMPLETE) && r[3] == 0);
	close(a);
	close(b);
	alarm(0);
	kill(pid, SIGTERM);
	int st = 0;
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
	CHECK(access(path[0], F_OK) != 0 && access(path[1], F_OK) != 0);
}

int main(int argc, char **argv)
{
	(void)argc, (void)argv;
	signal(SIGPIPE, SIG_IGN); // a server that hangs up is a failed check, not a dead test
	t_table();
	t_inquiry();
	t_names();
	t_scan();
	t_refuse();
	t_connect();
	t_init_bounds();
	t_core();
	t_server();
	t_air_server();
	return check_done();
}
