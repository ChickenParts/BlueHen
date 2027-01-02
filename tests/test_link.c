// Connections against a scripted controller: it answers commands by itself, as told, and
// the test sends the events of a good, a slow or a lying controller. Packets are fed in
// exact-size heap buffers so that a read past the end is a sanitizer trap.
#include "check.h"
#include "core/hci_wire.h"
#include "bluehen/link.h"
#include <stdlib.h>

#define MS UINT64_C(1000000)
static uint64_t g_now = 1000 * MS;

static struct bh_hci H;
static struct bh_links L;

// ---- what the core sent ----
#define MAXPK 512
static struct {
	uint8_t pk[MAXPK][300];
	size_t n[MAXPK];
	int count, answered, fail_send;
} W;

// ---- the controller's script ----
static struct {
	uint8_t cmds[64], feat[8];
	uint8_t ncmd, key_size;
	uint16_t bad_op, silent_op, short_op, long_op;
	bool bad_keeps_answer;
	uint8_t bad_status;
	int ks_wrong_handle;
} S;

// ---- what the links told their owner ----
enum { U = 1, FAILED, DOWN, ENC, LTK, ACL, ACCEPT };
struct ev {
	int what, status;
	struct bh_link link;
	enum bh_link_kind kind;
	uint8_t addr[6];
	uint32_t cod;
	uint8_t data[300], rand[8];
	uint16_t ediv;
	size_t len;
	bool first;
};
static struct ev E[128];
static int n_ev;
static bool accept_answer;
static void (*hook)(int what, const struct bh_link *);

static struct ev *note(int what)
{
	struct ev *e = &E[n_ev < 127 ? n_ev++ : 127];
	memset(e, 0, sizeof *e);
	e->what = what;
	return e;
}
static int count_ev(int what)
{
	int n = 0;
	for (int i = 0; i < n_ev; i++)
		n += E[i].what == what;
	return n;
}
static struct ev *last_ev(int what)
{
	static struct ev none;
	for (int i = n_ev - 1; i >= 0; i--)
		if (E[i].what == what)
			return &E[i];
	memset(&none, 0, sizeof none);
	return &none;
}

static void on_up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	note(U)->link = *l;
	if (hook)
		hook(U, l);
}
static void on_failed(void *ctx, enum bh_link_kind kind, const uint8_t addr[6], int status)
{
	(void)ctx;
	struct ev *e = note(FAILED);
	e->kind = kind;
	e->status = status;
	memcpy(e->addr, addr, 6);
	if (hook)
		hook(FAILED, NULL);
}
static void on_down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	(void)ctx;
	struct ev *e = note(DOWN);
	e->link = *l;
	e->status = reason;
	if (hook)
		hook(DOWN, l);
}
static bool on_accept(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx;
	struct ev *e = note(ACCEPT);
	memcpy(e->addr, addr, 6);
	e->cod = cod;
	return accept_answer;
}
static void on_encrypted(void *ctx, const struct bh_link *l, int status)
{
	(void)ctx;
	struct ev *e = note(ENC);
	e->link = *l;
	e->status = status;
	if (hook)
		hook(ENC, l);
}
static void on_ltk(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	(void)ctx;
	struct ev *e = note(LTK);
	e->link = *l;
	memcpy(e->rand, rand, 8);
	e->ediv = ediv;
}
static void on_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	(void)ctx;
	struct ev *e = note(ACL);
	e->link = *l;
	e->first = first;
	e->len = n;
	memcpy(e->data, d, n < sizeof e->data ? n : sizeof e->data);
}
static const struct bh_link_io LIO = { NULL, on_up, on_failed, on_down, on_accept, on_encrypted, on_ltk, on_acl };

// ---- wiring the core to the links ----
static int cap_send(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	if (W.fail_send)
		return -1;
	if (W.count < MAXPK && len <= sizeof W.pk[0]) {
		memcpy(W.pk[W.count], h4, len);
		W.n[W.count++] = len;
	}
	return 0;
}
static void h_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	(void)ctx;
	bh_links_cmd_done(&L, cookie, op, status, ret, len, g_now);
}
static void h_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	bh_links_event(&L, code, p, len, g_now);
}
static void h_state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	bh_links_hci_state(&L, s, g_now);
}
static void h_acl(void *ctx, uint16_t handle, uint16_t flags, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_links_acl(&L, handle, flags, d, n, g_now);
}
static const struct bh_hci_io HIO = { .send = cap_send, .cmd_done = h_done, .event = h_event, .state = h_state,
				      .acl_rx = h_acl };

static void feed(const void *pkt, size_t len)
{
	uint8_t *e = malloc(len);
	memcpy(e, pkt, len);
	bh_hci_rx(&H, e, len, g_now);
	free(e);
}
static void evt(uint8_t code, const uint8_t *pr, size_t n)
{
	uint8_t p[3 + 255] = { BH_H4_EVENT, code, (uint8_t)n };
	if (n)
		memcpy(p + 3, pr, n);
	feed(p, 3 + n);
}

static uint16_t cmd_op(int i) { return (uint16_t)(W.pk[i][1] | W.pk[i][2] << 8); }

static bool is_status_command(uint16_t op)
{
	return op == BH_OP_SET_CONNECTION_ENCRYPTION || op == BH_OP_CREATE_CONNECTION || op == BH_OP_DISCONNECT || op == BH_OP_ACCEPT_CONNECTION_REQUEST ||
	       op == BH_OP_REJECT_CONNECTION_REQUEST || op == BH_OP_REJECT_SYNC_CONNECTION ||
	       op == BH_OP_LE_CREATE_CONNECTION || op == BH_OP_LE_ENABLE_ENCRYPTION;
}

static void answer(int i)
{
	uint16_t op = cmd_op(i);
	if (op == S.silent_op)
		return;
	uint8_t st = op == S.bad_op ? S.bad_status : 0;
	if (is_status_command(op)) {
		uint8_t p[4] = { st, S.ncmd, (uint8_t)op, (uint8_t)(op >> 8) };
		evt(BH_EV_COMMAND_STATUS, p, 4);
		return;
	}
	uint8_t p[4 + 64] = { S.ncmd, (uint8_t)op, (uint8_t)(op >> 8), st };
	uint8_t *r = p + 4;
	size_t rl = 0;
	switch (op) {
	case BH_OP_READ_LOCAL_VERSION:
		rl = 8;
		break;
	case BH_OP_READ_LOCAL_COMMANDS:
		memcpy(r, S.cmds, 64);
		rl = 64;
		break;
	case BH_OP_READ_LOCAL_FEATURES:
		memcpy(r, S.feat, 8);
		rl = 8;
		break;
	case BH_OP_READ_BD_ADDR:
		memset(r, 0x11, 6);
		rl = 6;
		break;
	case BH_OP_READ_BUFFER_SIZE:
		r[0] = 251;
		r[3] = 8;
		rl = 7;
		break;
	case BH_OP_LE_READ_BUFFER_SIZE:
		r[0] = 200;
		r[2] = 4;
		rl = 3;
		break;
	case BH_OP_LE_READ_LOCAL_FEATURES:
		rl = 8;
		break;
	case BH_OP_LE_READ_ACCEPT_LIST_SIZE:
		rl = 1;
		break;
	case BH_OP_READ_CLASS_OF_DEVICE:
		rl = 3;
		break;
	case BH_OP_READ_ENCRYPTION_KEY_SIZE: { // 7.5.7: handle, key size
		uint16_t h = (uint16_t)((W.pk[i][4] | W.pk[i][5] << 8) + S.ks_wrong_handle);
		r[0] = (uint8_t)h;
		r[1] = (uint8_t)(h >> 8);
		r[2] = S.key_size;
		rl = 3;
		break;
	}
	}
	if (op == S.short_op && rl)
		rl--;
	if (op == S.long_op)
		rl++;
	if (st && !S.bad_keeps_answer)
		rl = 0;
	evt(BH_EV_COMMAND_COMPLETE, p, 4 + rl);
}

static void run(void)
{
	for (int guard = 0; guard < 300 && W.answered < W.count; guard++) {
		int i = W.answered++;
		if (W.pk[i][0] == BH_H4_COMMAND)
			answer(i);
	}
}

#define SETCAP(...) SETCAP_(__VA_ARGS__)
#define SETCAP_(o, b) (S.cmds[o] |= (uint8_t)(1u << (b)))

static void script(void)
{
	memset(&S, 0, sizeof S);
	SETCAP(BH_CMD_SET_EVENT_MASK);
	SETCAP(BH_CMD_READ_CLASS_OF_DEVICE);
	SETCAP(BH_CMD_READ_BUFFER_SIZE);
	SETCAP(BH_CMD_READ_BD_ADDR);
	SETCAP(BH_CMD_LE_SET_EVENT_MASK);
	SETCAP(BH_CMD_LE_READ_BUFFER_SIZE);
	S.feat[4] = 0x40; // LE
	S.ncmd = 1;
	S.key_size = 16;
}

// A ready controller with fresh links.
static void boot(void)
{
	memset(&W, 0, sizeof W);
	n_ev = 0;
	hook = NULL;
	accept_answer = true;
	bh_hci_init(&H, &HIO);
	bh_links_init(&L, &H, &LIO);
	bh_hci_link(&H, true, g_now);
	run();
	CHECK(H.state == BH_HCI_READY);
	W.count = W.answered = 0;
}
static void up(void)
{
	script();
	boot();
}

static void tick(uint64_t after)
{
	g_now += after;
	bh_hci_tick(&H, g_now);
	bh_links_tick(&L, g_now);
	run();
}

static int sent(uint16_t op)
{
	int n = 0;
	for (int i = 0; i < W.count; i++)
		n += W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == op;
	return n;
}
static const uint8_t *params(uint16_t op)
{
	static const uint8_t none[64];
	for (int i = W.count - 1; i >= 0; i--)
		if (W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == op)
			return W.pk[i] + 4;
	return none;
}
static size_t plen(uint16_t op)
{
	for (int i = W.count - 1; i >= 0; i--)
		if (W.pk[i][0] == BH_H4_COMMAND && cmd_op(i) == op)
			return W.pk[i][3];
	return 999;
}
static unsigned get16(const uint8_t *p) { return (unsigned)(p[0] | p[1] << 8); }

static const uint8_t KEY[16] = { 0x4B, 0x9D, 0x21, 0xF7, 0x3C, 0x88, 0x05, 0xE2,
				 0x6A, 0xB0, 0x17, 0xD4, 0x59, 0xC3, 0x2E, 0x91 };

// ---- events ----
static const uint8_t A[6] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6 };
static const uint8_t B[6] = { 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6 };

static void conn_request(const uint8_t *a, uint32_t cod, uint8_t type, size_t n)
{
	uint8_t p[16] = { 0 };
	memcpy(p, a, 6);
	p[6] = (uint8_t)cod;
	p[7] = (uint8_t)(cod >> 8);
	p[8] = (uint8_t)(cod >> 16);
	p[9] = type;
	evt(BH_EV_CONNECTION_REQUEST, p, n);
}
static void conn_ev(uint8_t status, uint16_t handle, const uint8_t *a, uint8_t type, size_t n)
{
	uint8_t p[16] = { status, (uint8_t)handle, (uint8_t)(handle >> 8) };
	memcpy(p + 3, a, 6);
	p[9] = type;
	evt(BH_EV_CONNECTION_COMPLETE, p, n);
}
static void conn(uint8_t status, uint16_t handle, const uint8_t *a) { conn_ev(status, handle, a, 1, 11); }
static void le_conn(uint8_t status, uint16_t handle, uint8_t role, uint8_t type, const uint8_t *a)
{
	uint8_t p[19] = { BH_LE_EV_CONNECTION_COMPLETE, status, (uint8_t)handle, (uint8_t)(handle >> 8), role, type };
	memcpy(p + 6, a, 6);
	evt(BH_EV_LE_META, p, sizeof p);
}
static void disc_ev(uint8_t status, uint16_t handle, uint8_t reason, size_t n)
{
	uint8_t p[8] = { status, (uint8_t)handle, (uint8_t)(handle >> 8), reason };
	evt(BH_EV_DISCONNECTION_COMPLETE, p, n);
}
static void enc_ev(uint8_t status, uint16_t handle, uint8_t on, size_t n)
{
	uint8_t p[8] = { status, (uint8_t)handle, (uint8_t)(handle >> 8), on };
	evt(BH_EV_ENCRYPTION_CHANGE, p, n);
}
static void refresh_ev(uint8_t status, uint16_t handle, size_t n)
{
	uint8_t p[8] = { status, (uint8_t)handle, (uint8_t)(handle >> 8) };
	evt(BH_EV_ENCRYPTION_KEY_REFRESH, p, n);
}
static const uint8_t RAND[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
static void ltk_ev(uint16_t handle, uint16_t ediv, size_t n)
{
	uint8_t p[16] = { BH_LE_EV_LONG_TERM_KEY_REQUEST, (uint8_t)handle, (uint8_t)(handle >> 8) };
	memcpy(p + 3, RAND, 8);
	p[11] = (uint8_t)ediv;
	p[12] = (uint8_t)(ediv >> 8);
	evt(BH_EV_LE_META, p, n);
}
static void acl_in(uint16_t hf, const char *text)
{
	uint8_t p[64] = { BH_H4_ACL, (uint8_t)hf, (uint8_t)(hf >> 8), (uint8_t)strlen(text), 0 };
	memcpy(p + 5, text, strlen(text));
	feed(p, 5 + strlen(text));
}

// Handed to the links without the core's own checks in front.
static void direct(uint8_t code, const uint8_t *p, size_t n)
{
	uint8_t *e = malloc(n ? n : 1);
	if (n)
		memcpy(e, p, n);
	bh_links_event(&L, code, n ? e : e + 1, n, g_now); // nothing there: any read traps
	free(e);
}

// A classic link we made, on `handle`.
static void classic_up(const uint8_t *a, uint16_t handle)
{
	CHECK(bh_link_connect(&L, BH_CLASSIC, a, false, g_now) == 0);
	run();
	conn(0, handle, a);
	run();
	CHECK(bh_link_find(&L, handle) != NULL);
}
static void le_up(const uint8_t *a, uint16_t handle)
{
	CHECK(bh_link_connect(&L, BH_LE, a, true, g_now) == 0);
	run();
	le_conn(0, handle, 0, 1, a);
	run();
	CHECK(bh_link_find(&L, handle) != NULL);
}
static void le_peripheral_up(const uint8_t *a, uint16_t handle)
{
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	le_conn(0, handle, 1, 0, a);
	run();
	CHECK(bh_link_find(&L, handle) != NULL);
}

// ---- calling ----
static void a_classic_connect(void)
{
	up();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	const uint8_t *p = params(BH_OP_CREATE_CONNECTION);
	CHECK(sent(BH_OP_CREATE_CONNECTION) == 1 && plen(BH_OP_CREATE_CONNECTION) == 13 && !memcmp(p, A, 6));
	// DM1 DH1 DM3 DH3 DM5 DH5 and every EDR type; scan repetition mode R2; may switch roles
	CHECK(get16(p + 6) == 0xCC18 && p[8] == 2 && p[9] == 0 && get16(p + 10) == 0 && p[12] == 1);
	CHECK(bh_link_connect(&L, BH_CLASSIC, B, false, g_now) == -BH_E_AGAIN); // one at a time
	CHECK(bh_link_connect(&L, BH_LE, B, false, g_now) == -BH_E_AGAIN);
	CHECK(bh_link_find(&L, 0) == NULL); // nothing is up, and handle 0 is a handle
	conn(BH_ST_PAGE_TIMEOUT, 0, A);
	CHECK(count_ev(FAILED) == 1 && count_ev(U) == 0 && last_ev(FAILED)->status == BH_ST_PAGE_TIMEOUT &&
	      last_ev(FAILED)->kind == BH_CLASSIC && !memcmp(last_ev(FAILED)->addr, A, 6));
	conn(BH_ST_PAGE_TIMEOUT, 0, A); // again: nothing pending any more
	CHECK(count_ev(FAILED) == 1);

	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	conn(0, 0, B); // not the one we called
	CHECK(count_ev(U) == 0);
	conn(0, 0x0021, A);
	const struct bh_link *l = bh_link_find(&L, 0x0021);
	CHECK(count_ev(U) == 1 && l && l->used && l->outgoing && !l->encrypted && !l->aes_ccm && l->key_size == 0 &&
	      l->kind == BH_CLASSIC && !l->random && l->handle == 0x0021 && !memcmp(l->addr, A, 6));
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_EXIST);
	CHECK(bh_link_connect(&L, BH_LE, A, false, g_now) == 0); // the other radio is another link
}

static void a_command_refused(void)
{
	up();
	S.bad_op = BH_OP_CREATE_CONNECTION;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_ST_COMMAND_DISALLOWED);
	CHECK(bh_link_connect(&L, BH_CLASSIC, B, false, g_now) == 0);

	// a transport that breaks under the command: the call says so, failed() does not
	up();
	W.fail_send = 1;
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_PIPE);
	CHECK(count_ev(FAILED) == 0);
	W.fail_send = 0;

	// not ready, or no such radio
	memset(&W, 0, sizeof W);
	bh_hci_init(&H, &HIO);
	bh_links_init(&L, &H, &LIO);
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_NODEV);
	CHECK(bh_link_connectable(&L, true, true) == -BH_E_NODEV);
	script();
	S.feat[4] = 0; // BR/EDR only
	boot();
	CHECK(bh_link_connect(&L, BH_LE, A, false, g_now) == -BH_E_INVAL && W.count == 0);
	script();
	S.feat[4] = 0x60; // LE only
	boot();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_INVAL && W.count == 0);
	CHECK(bh_link_connectable(&L, true, true) == 0 && W.count == 0); // no page or inquiry scan there
}

static void a_le_connect(void)
{
	up();
	CHECK(bh_link_connect(&L, BH_LE, A, true, g_now) == 0);
	run();
	const uint8_t *p = params(BH_OP_LE_CREATE_CONNECTION);
	CHECK(plen(BH_OP_LE_CREATE_CONNECTION) == 25 && get16(p) == 96 && get16(p + 2) == 96 && p[4] == 0 && p[5] == 1 &&
	      !memcmp(p + 6, A, 6) && p[12] == 0);
	CHECK(get16(p + 13) == 24 && get16(p + 15) == 40 && get16(p + 17) == 0 && get16(p + 19) == 500 &&
	      get16(p + 21) == 0 && get16(p + 23) == 0);
	le_conn(0, 0x40, 0, 0, A); // right address, wrong address type: not what was asked for
	CHECK(count_ev(U) == 0);
	up();
	CHECK(bh_link_connect(&L, BH_LE, A, true, g_now) == 0);
	run();
	le_conn(0, 0x41, 0, 1, A);
	const struct bh_link *l = bh_link_find(&L, 0x41);
	CHECK(count_ev(U) == 1 && l && l->outgoing && l->kind == BH_LE && l->random && !memcmp(l->addr, A, 6));
	up();
	CHECK(bh_link_connect(&L, BH_LE, A, false, g_now) == 0);
	run();
	CHECK(params(BH_OP_LE_CREATE_CONNECTION)[5] == 0);
	le_conn(0x3E, 0, 0, 0, A);
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == 0x3E && last_ev(FAILED)->kind == BH_LE);
}

static void a_cancel(void)
{
	up();
	bh_link_cancel(&L, g_now); // nothing pending
	CHECK(W.count == 0 && n_ev == 0);

	CHECK(bh_link_connect(&L, BH_LE, A, true, g_now) == 0);
	run();
	bh_link_cancel(&L, g_now);
	bh_link_cancel(&L, g_now);
	run();
	CHECK(sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 1 && sent(BH_OP_CREATE_CONNECTION_CANCEL) == 0);
	bh_link_cancel(&L, g_now);
	CHECK(sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 1);
	CHECK(count_ev(FAILED) == 0);                                      // until the completion
	CHECK(bh_link_connect(&L, BH_LE, B, true, g_now) == -BH_E_AGAIN); // which is still owed
	le_conn(BH_ST_UNKNOWN_CONNECTION, 0, 0, 0, (const uint8_t[6]){ 0 });
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_ST_UNKNOWN_CONNECTION && count_ev(U) == 0);
	CHECK(bh_link_connect(&L, BH_LE, B, true, g_now) == 0);

	up();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	bh_link_cancel(&L, g_now);
	run();
	CHECK(sent(BH_OP_CREATE_CONNECTION_CANCEL) == 1 && sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 0 &&
	      !memcmp(params(BH_OP_CREATE_CONNECTION_CANCEL), A, 6) && plen(BH_OP_CREATE_CONNECTION_CANCEL) == 6);
	conn(BH_ST_UNKNOWN_CONNECTION, 0, A);
	CHECK(count_ev(FAILED) == 1 && count_ev(U) == 0);
}

static void a_cancel_race(void)
{
	up();
	CHECK(bh_link_connect(&L, BH_LE, A, true, g_now) == 0);
	run();
	bh_link_cancel(&L, g_now);
	S.bad_op = BH_OP_LE_CREATE_CONNECTION_CANCEL; // too late
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	run();
	le_conn(0, 0x40, 0, 1, A);
	run();
	CHECK(count_ev(U) == 1 && count_ev(FAILED) == 0 && sent(BH_OP_DISCONNECT) == 1);
	CHECK(get16(params(BH_OP_DISCONNECT)) == 0x40 && params(BH_OP_DISCONNECT)[2] == BH_ST_REMOTE_USER_TERMINATED);
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 4);
	CHECK(count_ev(DOWN) == 1 && count_ev(FAILED) == 0 && bh_link_find(&L, 0x40) == NULL);
	CHECK(n_ev == 2 && E[0].what == U && E[1].what == DOWN);
}

static void a_connect_timeout(void)
{
	up();
	CHECK(bh_link_connect(&L, BH_LE, A, true, g_now) == 0);
	run();
	CHECK(bh_links_next(&L) == g_now + BH_CONNECT_TIMEOUT_NS);
	tick(BH_CONNECT_TIMEOUT_NS - 1);
	CHECK(sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 0);
	tick(1);
	CHECK(sent(BH_OP_LE_CREATE_CONNECTION_CANCEL) == 1 && count_ev(FAILED) == 0);
	CHECK(bh_links_next(&L) == g_now + BH_CANCEL_TIMEOUT_NS);
	le_conn(BH_ST_UNKNOWN_CONNECTION, 0, 0, 0, A);
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_R_TIMEOUT);
	CHECK(bh_links_next(&L) == UINT64_MAX);

	// no completion even for the cancel: the controller is reset
	up();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	tick(BH_CONNECT_TIMEOUT_NS);
	CHECK(sent(BH_OP_CREATE_CONNECTION_CANCEL) == 1);
	tick(BH_CANCEL_TIMEOUT_NS - 1);
	CHECK(sent(BH_OP_RESET) == 0 && count_ev(FAILED) == 0);
	tick(1);
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_R_TIMEOUT && sent(BH_OP_RESET) == 1);
	CHECK(H.state == BH_HCI_READY && bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
}

// ---- being called ----
static void a_connectable(void)
{
	up();
	CHECK(bh_link_connectable(&L, false, false) == 0 && W.count == 0); // already so
	static const struct { bool c, d; uint8_t v; } t[] = { { true, false, 2 }, { false, true, 1 }, { true, true, 3 },
							      { false, false, 0 } };
	for (int i = 0; i < 4; i++) {
		int before = sent(BH_OP_WRITE_SCAN_ENABLE);
		CHECK(bh_link_connectable(&L, t[i].c, t[i].d) == 0);
		run();
		CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == before + 1 && params(BH_OP_WRITE_SCAN_ENABLE)[0] == t[i].v);
	}
	// a change while the command is in flight follows it
	up();
	CHECK(bh_link_connectable(&L, true, true) == 0 && bh_link_connectable(&L, true, false) == 0);
	CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == 1);
	run();
	CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == 2 && params(BH_OP_WRITE_SCAN_ENABLE)[0] == 2);
	// written again after the controller was reset
	W.count = W.answered = 0;
	bh_hci_lost(&H, g_now);
	run();
	CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == 1 && params(BH_OP_WRITE_SCAN_ENABLE)[0] == 2);
	// but not after it was switched off
	bh_hci_block(&H, true, g_now);
	run();
	W.count = W.answered = 0;
	bh_hci_block(&H, false, g_now);
	run();
	CHECK(H.state == BH_HCI_READY && sent(BH_OP_WRITE_SCAN_ENABLE) == 0);

	// a controller that will not become visible is left alone after a few tries
	up();
	S.bad_op = BH_OP_WRITE_SCAN_ENABLE;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	for (unsigned i = 1; i < BH_LINK_TRIES; i++) {
		CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == (int)i && bh_links_next(&L) == g_now + BH_RETRY_NS);
		tick(BH_RETRY_NS);
	}
	CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == (int)BH_LINK_TRIES && sent(BH_OP_RESET) == 0);
	tick(BH_RETRY_NS);
	CHECK(sent(BH_OP_WRITE_SCAN_ENABLE) == (int)BH_LINK_TRIES && bh_links_next(&L) == UINT64_MAX);
	// one that will not stop being visible is reset
	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	S.bad_op = BH_OP_WRITE_SCAN_ENABLE;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_connectable(&L, false, false) == 0);
	run();
	for (unsigned i = 1; i < BH_LINK_TRIES; i++) {
		CHECK(sent(BH_OP_RESET) == 0);
		tick(BH_RETRY_NS);
	}
	CHECK(sent(BH_OP_RESET) == 1 && H.state == BH_HCI_READY);
	CHECK(bh_links_next(&L) == UINT64_MAX); // and after a reset it is invisible
}

static void a_incoming(void)
{
	up();
	conn_request(A, 0x240404, 1, 10); // not connectable: nobody is asked
	run();
	CHECK(count_ev(ACCEPT) == 0 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 1 &&
	      params(BH_OP_REJECT_CONNECTION_REQUEST)[6] == BH_ST_REJECTED_RESOURCES);

	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	accept_answer = false;
	conn_request(A, 0x240404, 1, 10);
	run();
	CHECK(count_ev(ACCEPT) == 1 && last_ev(ACCEPT)->cod == 0x240404 && !memcmp(last_ev(ACCEPT)->addr, A, 6));
	CHECK(sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 0 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 1 &&
	      plen(BH_OP_REJECT_CONNECTION_REQUEST) == 7 && !memcmp(params(BH_OP_REJECT_CONNECTION_REQUEST), A, 6) &&
	      params(BH_OP_REJECT_CONNECTION_REQUEST)[6] == BH_ST_REJECTED_ADDRESS);
	conn(BH_ST_REJECTED_ADDRESS, 0, A); // the controller reports our own refusal
	CHECK(count_ev(U) == 0 && count_ev(FAILED) == 0);

	accept_answer = true;
	conn_request(A, 0x240404, 1, 10);
	run();
	CHECK(sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 1 && plen(BH_OP_ACCEPT_CONNECTION_REQUEST) == 7 &&
	      !memcmp(params(BH_OP_ACCEPT_CONNECTION_REQUEST), A, 6) && params(BH_OP_ACCEPT_CONNECTION_REQUEST)[6] == 0);
	conn_request(A, 0x240404, 1, 10); // asked twice: answered once
	run();
	CHECK(sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 1 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 1);
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_AGAIN); // it is being made
	conn(0, 0x30, A);
	const struct bh_link *l = bh_link_find(&L, 0x30);
	CHECK(count_ev(U) == 1 && l && !l->outgoing && l->kind == BH_CLASSIC && !memcmp(l->addr, A, 6));
	conn_request(A, 0x240404, 1, 10); // already connected
	run();
	CHECK(sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 1 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 2 &&
	      params(BH_OP_REJECT_CONNECTION_REQUEST)[6] == BH_ST_REJECTED_RESOURCES);

	// while we are calling that device ourselves
	CHECK(bh_link_connect(&L, BH_CLASSIC, B, false, g_now) == 0);
	run();
	conn_request(B, 0, 1, 10);
	run();
	CHECK(sent(BH_OP_REJECT_CONNECTION_REQUEST) == 3 && sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 1);

	// audio channels are not ours yet
	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	conn_request(A, 0, 2, 10);
	run();
	conn_request(A, 0, 0, 10);
	run();
	CHECK(count_ev(ACCEPT) == 0 && sent(BH_OP_REJECT_SYNC_CONNECTION) == 2 &&
	      params(BH_OP_REJECT_SYNC_CONNECTION)[6] == BH_ST_REJECTED_RESOURCES);
	conn_request(A, 0, 3, 10); // no such link type
	conn_request(A, 0, 1, 9);  // short
	conn_request(A, 0, 1, 11); // long
	run();
	CHECK(count_ev(ACCEPT) == 0 && sent(BH_OP_REJECT_SYNC_CONNECTION) == 2 &&
	      sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 0);

	// no one to ask: refused
	up();
	L.io.accept = NULL;
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	conn_request(A, 0, 1, 10);
	run();
	CHECK(sent(BH_OP_ACCEPT_CONNECTION_REQUEST) == 0 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 1);

	// an accept the controller does not carry out
	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	S.bad_op = BH_OP_ACCEPT_CONNECTION_REQUEST;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	conn_request(A, 0, 1, 10);
	run();
	CHECK(count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_ST_COMMAND_DISALLOWED);
	S.bad_op = 0;
	conn_request(A, 0, 1, 10);
	run();
	tick(BH_CONNECT_TIMEOUT_NS - 1);
	CHECK(count_ev(FAILED) == 1);
	tick(1);
	CHECK(count_ev(FAILED) == 2 && last_ev(FAILED)->status == BH_R_TIMEOUT &&
	      sent(BH_OP_CREATE_CONNECTION_CANCEL) == 0 && sent(BH_OP_RESET) == 0);
	conn(0, 0x31, A); // too late: ended
	run();
	CHECK(count_ev(U) == 0 && sent(BH_OP_DISCONNECT) == 1);
}

static void a_unasked(void)
{
	up();
	conn(0, 0x22, A);
	run();
	CHECK(n_ev == 0 && sent(BH_OP_DISCONNECT) == 1 && get16(params(BH_OP_DISCONNECT)) == 0x22);
	CHECK(bh_link_find(&L, 0x22) == NULL && bh_link_disconnect(&L, 0x22, 0x13, g_now) == -BH_E_NOENT);
	acl_in(0x2022, "data");
	CHECK(n_ev == 0);
	disc_ev(0, 0x22, BH_ST_LOCAL_HOST_TERMINATED, 4);
	CHECK(n_ev == 0);
	// an LE central we did not advertise for
	le_conn(0, 0x23, 1, 0, A);
	run();
	CHECK(n_ev == 0 && sent(BH_OP_DISCONNECT) == 2 && bh_link_find(&L, 0x23) == NULL);
	// a role that does not exist
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	le_conn(0, 0x24, 2, 0, B);
	run();
	CHECK(n_ev == 0 && sent(BH_OP_DISCONNECT) == 3);
	// connectable, a central is let in
	le_conn(0, 0x25, 1, 0, B);
	run();
	const struct bh_link *l = bh_link_find(&L, 0x25);
	CHECK(count_ev(U) == 1 && l && !l->outgoing && l->kind == BH_LE && !l->random);
	le_conn(0, 0x26, 1, 0, B); // the same device again
	run();
	CHECK(count_ev(U) == 1 && sent(BH_OP_DISCONNECT) == 4);
	// a completion with an SCO link type is not a link
	up();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	conn_ev(0, 0x27, A, 0, 11);
	conn_ev(0, 0x27, A, 1, 10); // short
	conn_ev(0, 0x27, A, 1, 12); // long
	run();
	CHECK(n_ev == 0 && sent(BH_OP_DISCONNECT) == 0);
	conn(0, 0x27, A);
	CHECK(count_ev(U) == 1);
}

static void a_same_handle(void)
{
	up();
	classic_up(A, 0x40);
	CHECK(bh_link_connect(&L, BH_CLASSIC, B, false, g_now) == 0);
	run();
	conn(0, 0x40, B);
	run();
	CHECK(count_ev(U) == 1 && sent(BH_OP_DISCONNECT) == 0 && !memcmp(bh_link_find(&L, 0x40)->addr, A, 6));
	CHECK(bh_link_connect(&L, BH_LE, B, false, g_now) == -BH_E_AGAIN); // still waiting for B
	le_conn(0, 0x40, 0, 0, B);
	CHECK(count_ev(U) == 1);
}

static void a_full(void)
{
	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	uint8_t a[6] = { 0, 1, 2, 3, 4, 5 };
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		a[0] = (uint8_t)i;
		classic_up(a, (uint16_t)(0x40 + i));
	}
	CHECK(count_ev(U) == (int)BH_CONN_MAX);
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == -BH_E_NOBUFS);
	conn_request(B, 0, 1, 10);
	run();
	CHECK(count_ev(ACCEPT) == 0 && sent(BH_OP_REJECT_CONNECTION_REQUEST) == 1 &&
	      params(BH_OP_REJECT_CONNECTION_REQUEST)[6] == BH_ST_REJECTED_RESOURCES);
	int before = sent(BH_OP_DISCONNECT);
	conn(0, 0x60, B); // one more than there is room for, unasked
	run();
	CHECK(sent(BH_OP_DISCONNECT) == before + 1 && get16(params(BH_OP_DISCONNECT)) == 0x60 && count_ev(DOWN) == 0);
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		disc_ev(0, (uint16_t)(0x40 + i), BH_ST_REMOTE_USER_TERMINATED, 4);
		CHECK(count_ev(DOWN) == (int)i + 1);
	}
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);

	// the core's table full before ours: a connection of another owner's fills it
	up();
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		H.conns[i] = (struct bh_hci_conn){ .used = true, .handle = (uint16_t)(0x100 + i) };
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	conn(0, 0x40, A);
	run();
	CHECK(count_ev(U) == 0 && count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_ST_REJECTED_RESOURCES &&
	      sent(BH_OP_DISCONNECT) == 1 && get16(params(BH_OP_DISCONNECT)) == 0x40);
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 4);
	CHECK(count_ev(DOWN) == 0);
}

// ---- ending ----
static void a_disconnect(void)
{
	up();
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == -BH_E_NOENT);
	classic_up(A, 0x40);
	static const uint8_t ok[] = { 0x05, 0x13, 0x14, 0x15, 0x1A, 0x29, 0x3B };
	for (unsigned r = 0; r < 256; r++) {
		bool allowed = memchr(ok, (int)r, sizeof ok) != NULL;
		if (!allowed)
			CHECK(bh_link_disconnect(&L, 0x40, (uint8_t)r, g_now) == -BH_E_INVAL);
	}
	CHECK(sent(BH_OP_DISCONNECT) == 0);
	CHECK(bh_link_disconnect(&L, 0x40, 0x14, g_now) == 0 && bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	run();
	CHECK(sent(BH_OP_DISCONNECT) == 1 && plen(BH_OP_DISCONNECT) == 3 && params(BH_OP_DISCONNECT)[2] == 0x14);
	CHECK(bh_link_find(&L, 0x40) != NULL && count_ev(DOWN) == 0);
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 3); // short
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 5); // long
	CHECK(count_ev(DOWN) == 0);
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 4);
	CHECK(count_ev(DOWN) == 1 && last_ev(DOWN)->status == BH_ST_LOCAL_HOST_TERMINATED &&
	      last_ev(DOWN)->link.handle == 0x40 && bh_link_find(&L, 0x40) == NULL && bh_links_next(&L) == UINT64_MAX);
	disc_ev(0, 0x40, BH_ST_LOCAL_HOST_TERMINATED, 4);
	CHECK(count_ev(DOWN) == 1);
	// the other side's doing
	classic_up(A, 0x41);
	disc_ev(0, 0x41, BH_ST_REMOTE_USER_TERMINATED, 4);
	CHECK(count_ev(DOWN) == 2 && last_ev(DOWN)->status == BH_ST_REMOTE_USER_TERMINATED);
}

static void a_disconnect_refused(void)
{
	up();
	classic_up(A, 0x40);
	S.bad_op = BH_OP_DISCONNECT;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	run();
	for (unsigned i = 1; i < BH_LINK_TRIES; i++) {
		CHECK(sent(BH_OP_DISCONNECT) == (int)i && sent(BH_OP_RESET) == 0);
		CHECK(bh_links_next(&L) == g_now + BH_RETRY_NS);
		tick(BH_RETRY_NS - 1);
		CHECK(sent(BH_OP_DISCONNECT) == (int)i);
		tick(1);
	}
	CHECK(sent(BH_OP_DISCONNECT) == (int)BH_LINK_TRIES && sent(BH_OP_RESET) == 1 && count_ev(DOWN) == 1);

	// a Disconnection Complete that reports failure counts the same way
	up();
	classic_up(A, 0x40);
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	run();
	disc_ev(BH_ST_COMMAND_DISALLOWED, 0x40, 0, 4);
	CHECK(count_ev(DOWN) == 0 && bh_link_find(&L, 0x40) != NULL);
	tick(BH_RETRY_NS);
	CHECK(sent(BH_OP_DISCONNECT) == 2);

	// no Disconnection Complete at all
	up();
	classic_up(A, 0x40);
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	run();
	CHECK(bh_links_next(&L) == g_now + BH_DISCONNECT_TIMEOUT_NS);
	tick(BH_DISCONNECT_TIMEOUT_NS - 1);
	CHECK(count_ev(DOWN) == 0);
	tick(1);
	CHECK(count_ev(DOWN) == 1 && sent(BH_OP_RESET) == 1);
}

static void a_queue_full(void)
{
	up();
	classic_up(A, 0x40);
	le_up(B, 0x41);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 0, 0, 0 }, 3); // no credits: commands pile up
	for (unsigned i = 0; i < BH_CMD_QUEUE; i++)
		CHECK(bh_hci_cmd(&H, BH_OP_READ_LOCAL_VERSION, NULL, 0, i) == 0);
	W.count = W.answered = 0;
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	CHECK(bh_link_connect(&L, BH_CLASSIC, B, false, g_now) == -BH_E_AGAIN);
	CHECK(bh_link_encrypt_le(&L, 0x41, RAND, 1, KEY) == -BH_E_AGAIN);
	enc_ev(0, 0x40, 1, 4); // the key size has to be read
	CHECK(bh_link_connectable(&L, true, true) == 0);
	CHECK(bh_links_next(&L) == g_now + BH_RETRY_NS);
	// they go out once there is room
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0, 0 }, 3);
	run();
	CHECK(sent(BH_OP_DISCONNECT) == 1 && sent(BH_OP_WRITE_SCAN_ENABLE) == 1 &&
	      sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 1);
	CHECK(bh_link_find(&L, 0x40)->encrypted);
	// and by the timer alone when no answer comes along to pump them
	up();
	classic_up(A, 0x40);
	H.credits = 0;
	for (unsigned i = 0; i < BH_CMD_QUEUE; i++)
		CHECK(bh_hci_cmd(&H, BH_OP_READ_LOCAL_VERSION, NULL, 0, i) == 0);
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	H.qn = 0;
	H.credits = 1;
	W.count = W.answered = 0;
	tick(BH_RETRY_NS);
	CHECK(sent(BH_OP_DISCONNECT) == 1);
}

// ---- encryption ----
// A retry that is due survives other traffic: data and other modules' events arriving
// after it was due must not make the links forget it.
static void a_retry_outlives_traffic(void)
{
	static const uint8_t junk[2];
	for (int way = 0; way < 2; way++) {
		up();
		classic_up(A, 0x40);
		S.silent_op = BH_OP_READ_BD_ADDR;
		while (bh_hci_cmd(&H, BH_OP_READ_BD_ADDR, NULL, 0, 1) == 0)
			;
		CHECK(bh_link_disconnect(&L, 0x40, BH_ST_REMOTE_USER_TERMINATED, g_now) == 0);
		CHECK(bh_links_next(&L) == g_now + BH_RETRY_NS);
		g_now += BH_RETRY_NS + MS;
		if (way == 0)
			acl_in(0x2040, "late");
		else
			evt(0x20, junk, 2); // not one of ours
		CHECK(bh_links_next(&L) <= g_now);
		// Asking again after the tick must not ask for an immediate one forever.
		bh_links_tick(&L, g_now);
		CHECK(bh_links_next(&L) > g_now);
	}
	// The same for a disconnect that was refused.
	up();
	classic_up(A, 0x40);
	S.bad_op = BH_OP_DISCONNECT;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_disconnect(&L, 0x40, BH_ST_REMOTE_USER_TERMINATED, g_now) == 0);
	run();
	S.bad_op = 0;
	g_now += BH_RETRY_NS + MS;
	acl_in(0x2040, "late");
	CHECK(bh_links_next(&L) <= g_now);
	W.count = W.answered = 0;
	tick(0);
	CHECK(sent(BH_OP_DISCONNECT) == 1);
	// And for becoming invisible.
	up();
	CHECK(bh_link_connectable(&L, true, false) == 0);
	run();
	S.bad_op = BH_OP_WRITE_SCAN_ENABLE;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	classic_up(A, 0x40);
	CHECK(bh_link_connectable(&L, false, false) == 0);
	run();
	g_now += BH_RETRY_NS + MS;
	acl_in(0x2040, "late");
	CHECK(bh_links_next(&L) <= g_now);
}

static void a_classic_encrypt(void)
{
	up();
	classic_up(A, 0x40);
	enc_ev(0, 0x40, 1, 4);
	CHECK(!bh_link_find(&L, 0x40)->encrypted && count_ev(ENC) == 0); // not before the key size
	CHECK(sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 1 && get16(params(BH_OP_READ_ENCRYPTION_KEY_SIZE)) == 0x40);
	enc_ev(0, 0x40, 1, 4); // again while reading
	CHECK(sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 1);
	run();
	const struct bh_link *l = bh_link_find(&L, 0x40);
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == 0 && l->encrypted && !l->aes_ccm && l->key_size == 16);
	bh_link_le_key_size(&L, l->handle, 7); // a classic link's the controller says
	CHECK(bh_link_find(&L, l->handle)->key_size == 16);
	enc_ev(0, 0x40, 2, 4);
	run();
	CHECK(bh_link_find(&L, 0x40)->aes_ccm && count_ev(ENC) == 2 && sent(BH_OP_DISCONNECT) == 0);
	refresh_ev(0, 0x40, 3); // a classic key refresh keeps everything
	run();
	CHECK(count_ev(ENC) == 2 && sent(BH_OP_DISCONNECT) == 0);
	// encryption that stops ends the link
	enc_ev(0, 0x40, 0, 4);
	run();
	CHECK(count_ev(ENC) == 3 && last_ev(ENC)->status == BH_ST_INSUFFICIENT_SECURITY && !last_ev(ENC)->link.encrypted);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && params(BH_OP_DISCONNECT)[2] == BH_ST_AUTHENTICATION_FAILURE);

	up();
	classic_up(A, 0x40);
	enc_ev(0, 0x40, 0, 4); // off, and it was never on
	enc_ev(0, 0x40, 3, 4); // no such value
	enc_ev(0, 0x40, 1, 3); // short
	enc_ev(0, 0x40, 1, 5); // long
	run();
	CHECK(count_ev(ENC) == 0 && sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0 && sent(BH_OP_DISCONNECT) == 0);
	enc_ev(0x06, 0x40, 0, 4);
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == 0x06 && !last_ev(ENC)->link.encrypted &&
	      sent(BH_OP_DISCONNECT) == 0);
}

static void bad_key(void)
{
	acl_in(0x2040, "before"); // unencrypted data still flows while the size is read
	CHECK(count_ev(ACL) == 1);
	enc_ev(0, 0x40, 1, 4);
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == BH_ST_INSUFFICIENT_SECURITY && !last_ev(ENC)->link.encrypted);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && params(BH_OP_DISCONNECT)[2] == BH_ST_AUTHENTICATION_FAILURE);
	acl_in(0x2040, "after");
	CHECK(count_ev(ACL) == 1);
	enc_ev(0, 0x40, 1, 4); // and nothing can talk it round
	run();
	CHECK(count_ev(ENC) == 1 && sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 1);
}

static void a_short_key(void)
{
	static const uint8_t sizes[] = { 0, 1, 7, 15, 17, 255 };
	for (unsigned i = 0; i < sizeof sizes; i++) {
		up();
		classic_up(A, 0x40);
		S.key_size = sizes[i];
		bad_key();
	}
	up(); // the command fails
	classic_up(A, 0x40);
	S.bad_op = BH_OP_READ_ENCRYPTION_KEY_SIZE;
	S.bad_status = 0x01;
	bad_key();
	up(); // answers too little
	classic_up(A, 0x40);
	S.short_op = BH_OP_READ_ENCRYPTION_KEY_SIZE;
	bad_key();
	up(); // answers for another link
	classic_up(A, 0x40);
	S.ks_wrong_handle = 1;
	bad_key();
	up(); // fails, but answers as if it had not
	classic_up(A, 0x40);
	S.bad_op = BH_OP_READ_ENCRYPTION_KEY_SIZE;
	S.bad_status = 0x0C;
	S.bad_keeps_answer = true;
	bad_key();
	up(); // answers too much
	classic_up(A, 0x40);
	S.long_op = BH_OP_READ_ENCRYPTION_KEY_SIZE;
	bad_key();
}

static bool holds_key(const void *mem, size_t n)
{
	const uint8_t *m = mem;
	for (size_t i = 0; i + 16 <= n; i++)
		if (!memcmp(m + i, KEY, 16))
			return true;
	return false;
}

static void a_le_encrypt(void)
{
	up();
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 7, KEY) == -BH_E_NOENT);
	classic_up(A, 0x42);
	CHECK(bh_link_encrypt_le(&L, 0x42, RAND, 7, KEY) == -BH_E_INVAL); // classic
	bh_link_le_key_size(&L, 0x42, 7); // not a classic one's to say
	CHECK(bh_link_find(&L, 0x42)->key_size == 0);
	le_up(B, 0x40);
	bh_link_le_key_size(&L, 0x40, 16); // nor an unencrypted one's
	CHECK(bh_link_find(&L, 0x40)->key_size == 0);
	bh_link_le_key_size(&L, 0xEEE, 16);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0x1234, KEY) == 0);
	const uint8_t *p = params(BH_OP_LE_ENABLE_ENCRYPTION);
	CHECK(plen(BH_OP_LE_ENABLE_ENCRYPTION) == 28 && get16(p) == 0x40 && !memcmp(p + 2, RAND, 8) &&
	      get16(p + 10) == 0x1234 && !memcmp(p + 12, KEY, 16));
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0x1234, KEY) == -BH_E_AGAIN);
	run();
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0x1234, KEY) == -BH_E_AGAIN); // until the event
	CHECK(!holds_key(&H, sizeof H) && !holds_key(&L, sizeof L));
	enc_ev(0, 0x40, 1, 4);
	run();
	const struct bh_link *l = bh_link_find(&L, 0x40);
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == 0 && l->encrypted && l->aes_ccm && l->key_size == 0 &&
	      sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0);
	// whoever gave the key says its size
	bh_link_le_key_size(&L, 0x40, 16);
	CHECK(bh_link_find(&L, 0x40)->key_size == 16);
	// encrypting again ends with a key refresh
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	run();
	refresh_ev(0, 0x40, 2); // short
	refresh_ev(0, 0x40, 4); // long
	CHECK(count_ev(ENC) == 1);
	refresh_ev(0, 0x40, 3);
	CHECK(count_ev(ENC) == 2 && last_ev(ENC)->status == 0 && bh_link_find(&L, 0x40)->encrypted);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	run();
	refresh_ev(0x06, 0x40, 3);
	CHECK(count_ev(ENC) == 3 && last_ev(ENC)->status == 0x06);

	// a refresh of a link that was never encrypted does not make it so
	up();
	le_up(B, 0x40);
	refresh_ev(0, 0x40, 3);
	CHECK(count_ev(ENC) == 0 && !bh_link_find(&L, 0x40)->encrypted);

	// the command fails
	up();
	le_up(B, 0x40);
	S.bad_op = BH_OP_LE_ENABLE_ENCRYPTION;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == BH_ST_COMMAND_DISALLOWED &&
	      !bh_link_find(&L, 0x40)->encrypted);
	S.bad_op = 0;
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);

	// as peripheral we do not start it
	up();
	le_peripheral_up(A, 0x40);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == -BH_E_INVAL);
}

static void a_disconnect_while_encrypting(void)
{
	up();
	le_up(A, 0x40);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	disc_ev(0, 0x40, 0x08, 4);
	CHECK(count_ev(DOWN) == 1);
	run(); // the command status arrives after it
	enc_ev(0, 0x40, 1, 4);
	CHECK(count_ev(ENC) == 0);
	// the handle is used again: the old command's answer is not taken for the new link's
	le_up(B, 0x40);
	CHECK(count_ev(ENC) == 0 && !bh_link_find(&L, 0x40)->encrypted);

	// classic, with the key size still being read
	up();
	classic_up(A, 0x40);
	enc_ev(0, 0x40, 1, 4);
	disc_ev(0, 0x40, 0x08, 4);
	classic_up(B, 0x40);
	CHECK(count_ev(ENC) == 0 && !bh_link_find(&L, 0x40)->encrypted && sent(BH_OP_DISCONNECT) == 0);

	// we asked to disconnect: no new encryption on it
	up();
	le_up(A, 0x40);
	CHECK(bh_link_disconnect(&L, 0x40, 0x13, g_now) == 0);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == -BH_E_NOENT);
}

static void a_ltk(void)
{
	up();
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == -BH_E_NOENT);
	le_peripheral_up(A, 0x40);
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == -BH_E_NOENT); // not asked
	ltk_ev(0x40, 0x4321, 12); // short
	ltk_ev(0x40, 0x4321, 14); // long
	CHECK(count_ev(LTK) == 0);
	ltk_ev(0x40, 0x4321, 13);
	CHECK(count_ev(LTK) == 1 && last_ev(LTK)->ediv == 0x4321 && !memcmp(last_ev(LTK)->rand, RAND, 8) &&
	      last_ev(LTK)->link.handle == 0x40);
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == 0);
	CHECK(plen(BH_OP_LE_LTK_REPLY) == 18 && get16(params(BH_OP_LE_LTK_REPLY)) == 0x40 &&
	      !memcmp(params(BH_OP_LE_LTK_REPLY) + 2, KEY, 16));
	run();
	CHECK(!holds_key(&H, sizeof H) && !holds_key(&L, sizeof L));
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == -BH_E_NOENT);
	ltk_ev(0x40, 0, 13);
	CHECK(bh_link_ltk_reply(&L, 0x40, NULL) == 0);
	CHECK(plen(BH_OP_LE_LTK_NEGATIVE_REPLY) == 2 && get16(params(BH_OP_LE_LTK_NEGATIVE_REPLY)) == 0x40);

	// no room for the reply: it can be given again
	up();
	le_peripheral_up(A, 0x40);
	ltk_ev(0x40, 0, 13);
	H.credits = 0;
	for (unsigned i = 0; i < BH_CMD_QUEUE; i++)
		CHECK(bh_hci_cmd(&H, BH_OP_READ_LOCAL_VERSION, NULL, 0, i) == 0);
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == -BH_E_AGAIN);
	H.qn = 0;
	H.credits = 1;
	CHECK(bh_link_ltk_reply(&L, 0x40, KEY) == 0);

	// nobody to ask: there is no key
	up();
	L.io.ltk_wanted = NULL;
	le_peripheral_up(A, 0x40);
	ltk_ev(0x40, 0, 13);
	CHECK(sent(BH_OP_LE_LTK_NEGATIVE_REPLY) == 1);
	// a central is not asked for its key
	up();
	le_up(A, 0x40);
	ltk_ev(0x40, 0, 13);
	CHECK(count_ev(LTK) == 0 && sent(BH_OP_LE_LTK_NEGATIVE_REPLY) == 0 &&
	      bh_link_ltk_reply(&L, 0x40, KEY) == -BH_E_NOENT);
}

// An answer that comes after its link has gone, when the slot has a new one.
static void a_stale_answer(void)
{
	up();
	le_up(A, 0x40);
	S.silent_op = BH_OP_LE_ENABLE_ENCRYPTION;
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	disc_ev(0, 0x40, 0x08, 4);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0, 0 }, 3); // a credit
	le_up(B, 0x41);
	evt(BH_EV_COMMAND_COMPLETE, (const uint8_t[]){ 1, 0, 0 }, 3);
	CHECK(bh_link_encrypt_le(&L, 0x41, RAND, 0, KEY) == 0 && sent(BH_OP_LE_ENABLE_ENCRYPTION) == 2);
	uint8_t old[4] = { BH_ST_COMMAND_DISALLOWED, 1, (uint8_t)BH_OP_LE_ENABLE_ENCRYPTION,
			   (uint8_t)(BH_OP_LE_ENABLE_ENCRYPTION >> 8) };
	evt(BH_EV_COMMAND_STATUS, old, 4);
	CHECK(count_ev(ENC) == 0 && bh_link_encrypt_le(&L, 0x41, RAND, 0, KEY) == -BH_E_AGAIN);
}

// What the core would have held back is refused here too.
static void a_malformed(void)
{
	up();
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	uint8_t cc[12] = { 0, 0x40, 0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 1, 0, 0 };
	direct(BH_EV_CONNECTION_COMPLETE, cc, 10);
	direct(BH_EV_CONNECTION_COMPLETE, cc, 12);
	direct(BH_EV_CONNECTION_COMPLETE, cc, 0);
	CHECK(n_ev == 0);
	// an LE completion does not end a classic attempt
	le_conn(0x3E, 0, 0, 0, A);
	le_conn(0, 0x44, 0, 0, A);
	CHECK(count_ev(U) == 0 && count_ev(FAILED) == 0);
	conn(0, 0x40, A);
	run();
	CHECK(count_ev(U) == 1);
	// nothing happens to a link that is up when a completion names its device or handle
	int sent_before = W.count;
	conn(BH_ST_PAGE_TIMEOUT, 0, A);
	CHECK(count_ev(FAILED) == 0 && bh_link_find(&L, 0x40) != NULL);
	cc[3] = 0xB1; // the same handle, another device
	direct(BH_EV_CONNECTION_COMPLETE, cc, 11);
	uint8_t lc[20] = { BH_LE_EV_CONNECTION_COMPLETE, 0, 0x40, 0, 0, 0 };
	direct(BH_EV_LE_META, lc, 19);
	run();
	CHECK(W.count == sent_before && n_ev == 1);
	lc[2] = 0x45;
	direct(BH_EV_LE_META, lc, 18);
	direct(BH_EV_LE_META, lc, 20);
	direct(BH_EV_LE_META, lc, 1);
	direct(BH_EV_LE_META, NULL, 0);
	run();
	CHECK(W.count == sent_before && n_ev == 1);
	uint8_t dc[5] = { 0, 0x40, 0, 0x13, 0 };
	direct(BH_EV_DISCONNECTION_COMPLETE, dc, 3);
	direct(BH_EV_DISCONNECTION_COMPLETE, dc, 5);
	CHECK(count_ev(DOWN) == 0);
}

// ---- data, unknown handles, resets ----
static void a_acl_data(void)
{
	up();
	classic_up(A, 0x40);
	acl_in(0x2040, "one"); // 0b10: the start of a frame
	CHECK(count_ev(ACL) == 1 && last_ev(ACL)->first && last_ev(ACL)->len == 3 && !memcmp(last_ev(ACL)->data, "one", 3) &&
	      last_ev(ACL)->link.handle == 0x40);
	acl_in(0x1040, "two"); // 0b01: a continuation
	CHECK(count_ev(ACL) == 2 && !last_ev(ACL)->first);
	acl_in(0x6040, "broadcast");
	acl_in(0xA040, "reserved");
	CHECK(count_ev(ACL) == 2);
}

static void a_unknown_handle(void)
{
	up();
	classic_up(A, 0x40);
	le_up(B, 0x41);
	W.count = W.answered = 0;
	int before = n_ev;
	disc_ev(0, 0x99, 0x13, 4);
	disc_ev(1, 0x99, 0x13, 4);
	enc_ev(0, 0x99, 1, 4);
	enc_ev(5, 0x99, 0, 4);
	refresh_ev(0, 0x99, 3);
	ltk_ev(0x99, 0, 13);
	acl_in(0x2099, "x");
	bh_links_acl(&L, 0x99, 0x2000, (const uint8_t *)"x", 1, g_now);
	evt(BH_EV_NUM_COMPLETED_PACKETS, (const uint8_t[]){ 1, 0x99, 0, 1, 0 }, 5);
	CHECK(bh_link_encrypt_le(&L, 0x99, RAND, 0, KEY) == -BH_E_NOENT);
	CHECK(bh_link_disconnect(&L, 0x99, 0x13, g_now) == -BH_E_NOENT);
	run();
	CHECK(n_ev == before && W.count == 0 && bh_link_find(&L, 0x40) && bh_link_find(&L, 0x41) &&
	      !bh_link_find(&L, 0x99));
}

// LE_Connection_Update (7.8.18), on a link we made.
static void a_le_update(void)
{
	boot();
	bh_hci_link(&H, false, g_now);
	CHECK(bh_link_update_le(&L, 0x40, 24, 40, 0, 500) == -BH_E_NODEV);
	up();
	CHECK(bh_link_update_le(&L, 0x40, 24, 40, 0, 500) == -BH_E_NOENT);
	classic_up(A, 0x42);
	CHECK(bh_link_update_le(&L, 0x42, 24, 40, 0, 500) == -BH_E_INVAL);
	le_peripheral_up(A, 0x41);
	CHECK(bh_link_update_le(&L, 0x41, 24, 40, 0, 500) == -BH_E_INVAL);
	le_up(B, 0x40);
	CHECK(bh_link_update_le(&L, 0x40, 24, 40, 3, 500) == 0);
	const uint8_t *p = params(BH_OP_LE_CONNECTION_UPDATE);
	CHECK(plen(BH_OP_LE_CONNECTION_UPDATE) == 14 && get16(p) == 0x40 && get16(p + 2) == 24 && get16(p + 4) == 40 &&
	      get16(p + 6) == 3 && get16(p + 8) == 500 && get16(p + 10) == 0 && get16(p + 12) == 0);
	CHECK(BH_OP_LE_CONNECTION_UPDATE == 0x2013);
}

static void a_reset(void)
{
	up();
	classic_up(A, 0x40);
	le_up(B, 0x41);
	uint8_t c[6] = { 9, 9, 9, 9, 9, 9 };
	CHECK(bh_link_connect(&L, BH_CLASSIC, c, false, g_now) == 0);
	bh_hci_lost(&H, g_now);
	CHECK(count_ev(DOWN) == 2 && count_ev(FAILED) == 1 && last_ev(FAILED)->status == BH_R_RESET &&
	      last_ev(DOWN)->status == BH_ST_LOCAL_HOST_TERMINATED);
	CHECK(!bh_link_find(&L, 0x40) && !bh_link_find(&L, 0x41) && bh_links_next(&L) == UINT64_MAX);
	run();
	CHECK(H.state == BH_HCI_READY && bh_link_connect(&L, BH_CLASSIC, c, false, g_now) == 0);
	// switched off
	bh_hci_block(&H, true, g_now);
	CHECK(count_ev(FAILED) == 2 && last_ev(FAILED)->status == BH_R_OFF);
	// the controller pulled out
	up();
	classic_up(A, 0x40);
	bh_hci_link(&H, false, g_now);
	CHECK(count_ev(DOWN) == 1 && !bh_link_find(&L, 0x40));
}

// ---- callbacks that call back ----
static int hook_rc = 1;
static void reconnect_hook(int what, const struct bh_link *l)
{
	(void)l;
	if (what == DOWN)
		hook_rc = bh_link_connect(&L, BH_CLASSIC, A, false, g_now);
}
static void hang_up_hook(int what, const struct bh_link *l)
{
	if (what == U)
		hook_rc = bh_link_disconnect(&L, l->handle, 0x13, g_now);
}
static void encrypt_hook(int what, const struct bh_link *l)
{
	if (what == ENC)
		hook_rc = bh_link_encrypt_le(&L, l->handle, RAND, 0, KEY);
}
static void a_reentry(void)
{
	up();
	classic_up(A, 0x40);
	hook = reconnect_hook;
	disc_ev(0, 0x40, 0x13, 4);
	run();
	CHECK(hook_rc == 0 && sent(BH_OP_CREATE_CONNECTION) == 2);
	up();
	hook = hang_up_hook;
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	conn(0, 0x40, A);
	run();
	CHECK(hook_rc == 0 && sent(BH_OP_DISCONNECT) == 1);
	up();
	classic_up(A, 0x40);
	hook = reconnect_hook;
	hook_rc = 1;
	bh_hci_lost(&H, g_now);
	CHECK(hook_rc == -BH_E_NODEV);
	run();
	// from a failed encryption of a weak link: the key can not be set on it again
	up();
	le_up(A, 0x40);
	CHECK(bh_link_encrypt_le(&L, 0x40, RAND, 0, KEY) == 0);
	run();
	enc_ev(0, 0x40, 1, 4);
	hook = encrypt_hook;
	hook_rc = 1;
	enc_ev(0, 0x40, 0, 4);
	CHECK(hook_rc == -BH_E_NOENT);
}

static void a_spec_literals(void)
{
	CHECK(BH_OP_CREATE_CONNECTION == 0x0405 && BH_OP_CREATE_CONNECTION_CANCEL == 0x0408);
	CHECK(BH_OP_ACCEPT_CONNECTION_REQUEST == 0x0409 && BH_OP_REJECT_CONNECTION_REQUEST == 0x040A);
	CHECK(BH_OP_REJECT_SYNC_CONNECTION == 0x042A && BH_OP_READ_ENCRYPTION_KEY_SIZE == 0x1408);
	CHECK(BH_OP_LE_CREATE_CONNECTION_CANCEL == 0x200E && BH_OP_LE_ENABLE_ENCRYPTION == 0x2019);
	CHECK(BH_OP_LE_LTK_REPLY == 0x201A && BH_OP_LE_LTK_NEGATIVE_REPLY == 0x201B);
	CHECK(BH_EV_CONNECTION_COMPLETE == 0x03 && BH_EV_CONNECTION_REQUEST == 0x04);
	CHECK(BH_EV_ENCRYPTION_CHANGE == 0x08 && BH_EV_ENCRYPTION_KEY_REFRESH == 0x30);
	CHECK(BH_LE_EV_LONG_TERM_KEY_REQUEST == 0x05);
}

// ---- what pairing asks of the links ----
static void a_classic_turn_on(void)
{
	up();
	classic_up(A, 0x40);
	CHECK(bh_link_encrypt(&L, 0x41, g_now) == -BH_E_NOENT);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == 0);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == -BH_E_AGAIN);
	const uint8_t *p = params(BH_OP_SET_CONNECTION_ENCRYPTION);
	CHECK(sent(BH_OP_SET_CONNECTION_ENCRYPTION) == 1 && plen(BH_OP_SET_CONNECTION_ENCRYPTION) == 3 &&
	      get16(p) == 0x40 && p[2] == 1);
	run();
	enc_ev(0, 0x40, 1, 4);
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == 0 && bh_link_find(&L, 0x40)->encrypted);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == -BH_E_EXIST && sent(BH_OP_SET_CONNECTION_ENCRYPTION) == 1);

	up(); // the controller refuses: said once, and it can be tried again
	classic_up(A, 0x40);
	S.bad_op = BH_OP_SET_CONNECTION_ENCRYPTION;
	S.bad_status = BH_ST_COMMAND_DISALLOWED;
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == 0);
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == BH_ST_COMMAND_DISALLOWED && sent(BH_OP_DISCONNECT) == 0);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == 0);

	up(); // classic only, and not on a link being ended
	le_up(A, 0x41);
	CHECK(bh_link_encrypt(&L, 0x41, g_now) == -BH_E_INVAL);
	classic_up(B, 0x40);
	CHECK(bh_link_disconnect(&L, 0x40, BH_ST_REMOTE_USER_TERMINATED, g_now) == 0);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == -BH_E_NOENT && sent(BH_OP_SET_CONNECTION_ENCRYPTION) == 0);
	bh_hci_block(&H, true, g_now);
	CHECK(bh_link_encrypt(&L, 0x40, g_now) == -BH_E_NODEV);
}

// A key from Secure Connections: nothing but AES-CCM counts.
static void a_require_sc(void)
{
	up();
	classic_up(A, 0x40);
	CHECK(bh_link_require_sc(&L, 0x41, g_now) == -BH_E_NOENT);
	CHECK(bh_link_require_sc(&L, 0x40, g_now) == 0 && sent(BH_OP_DISCONNECT) == 0);
	enc_ev(0, 0x40, 2, 4);
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == 0 && bh_link_find(&L, 0x40)->encrypted);

	up();
	classic_up(A, 0x40);
	CHECK(bh_link_require_sc(&L, 0x40, g_now) == 0);
	enc_ev(0, 0x40, 1, 4); // E0
	run();
	CHECK(count_ev(ENC) == 1 && last_ev(ENC)->status == BH_ST_INSUFFICIENT_SECURITY && !last_ev(ENC)->link.encrypted);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && sent(BH_OP_READ_ENCRYPTION_KEY_SIZE) == 0);

	up(); // asked when it is already on with E0
	classic_up(A, 0x40);
	enc_ev(0, 0x40, 1, 4);
	run();
	// distrusted at once, and no callback from inside the call
	CHECK(bh_link_require_sc(&L, 0x40, g_now) == -BH_E_PIPE);
	CHECK(count_ev(ENC) == 1 && !bh_link_find(&L, 0x40)->encrypted && sent(BH_OP_DISCONNECT) == 1);

	up(); // LE encryption is AES-CCM, whatever the event says
	le_up(A, 0x41);
	CHECK(bh_link_require_sc(&L, 0x41, g_now) == -BH_E_INVAL);
}

static void a_distrust(void)
{
	up();
	classic_up(A, 0x40);
	bh_link_distrust(&L, 0x41, g_now);
	CHECK(sent(BH_OP_DISCONNECT) == 0);
	bh_link_distrust(&L, 0x40, g_now);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && params(BH_OP_DISCONNECT)[2] == BH_ST_AUTHENTICATION_FAILURE);
	enc_ev(0, 0x40, 2, 4); // too late: never encrypted, no data, nothing said
	acl_in(0x2040, "after");
	run();
	CHECK(count_ev(ENC) == 0 && count_ev(ACL) == 0 && !bh_link_find(&L, 0x40)->encrypted);

	up();
	classic_up(A, 0x40);
	enc_ev(0, 0x40, 2, 4);
	run();
	bh_link_distrust(&L, 0x40, g_now);
	CHECK(!bh_link_find(&L, 0x40)->encrypted && sent(BH_OP_DISCONNECT) == 1);
}

static void a_by_address(void)
{
	up();
	CHECK(bh_link_classic(&L, A) == NULL);
	CHECK(bh_link_connect(&L, BH_CLASSIC, A, false, g_now) == 0);
	run();
	const struct bh_link *l = bh_link_classic(&L, A); // being made: no handle yet
	CHECK(l && !l->used && !memcmp(l->addr, A, 6));
	conn(0, 0x40, A);
	run();
	l = bh_link_classic(&L, A);
	CHECK(l && l->used && l->handle == 0x40 && bh_link_classic(&L, B) == NULL);
	le_up(B, 0x41);
	CHECK(bh_link_classic(&L, B) == NULL); // LE is another thing
	up(); // one that was not asked for, on its way out, is nobody's
	conn(0, 0x40, A);
	CHECK(bh_link_classic(&L, A) == NULL);
	// it is kept without an address, and an event may name the address of all zeroes
	static const uint8_t zero[6];
	CHECK(bh_link_classic(&L, zero) == NULL);
}

int main(void)
{
	a_spec_literals();
	a_classic_connect();
	a_command_refused();
	a_le_connect();
	a_cancel();
	a_cancel_race();
	a_connect_timeout();
	a_connectable();
	a_incoming();
	a_unasked();
	a_same_handle();
	a_full();
	a_disconnect();
	a_disconnect_refused();
	a_queue_full();
	a_retry_outlives_traffic();
	a_classic_encrypt();
	a_classic_turn_on();
	a_require_sc();
	a_distrust();
	a_by_address();
	a_short_key();
	a_le_encrypt();
	a_le_update();
	a_disconnect_while_encrypting();
	a_ltk();
	a_stale_answer();
	a_malformed();
	a_acl_data();
	a_unknown_handle();
	a_reset();
	a_reentry();
	return check_done();
}
