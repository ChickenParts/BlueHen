// Controller core: see include/bluehen/hci.h. Everything from the controller is hostile
// input; every length is checked before it is used.
#include "bluehen/hci.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include <string.h>

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static void put64(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)(v >> (8 * i));
}

static bool running(const struct bh_hci *h)
{
	return h->state == BH_HCI_INIT || h->state == BH_HCI_READY || h->state == BH_HCI_FAILED;
}

static void set_state(struct bh_hci *h, enum bh_hci_state to)
{
	if (h->state == to)
		return;
	h->state = to;
	if (h->io.state)
		h->io.state(h->io.ctx, to);
}

// ---- connections and ACL data ----
static struct bh_hci_conn *conn_find(const struct bh_hci *h, uint16_t handle)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (h->conns[i].used && h->conns[i].handle == handle)
			return (struct bh_hci_conn *)&h->conns[i];
	return NULL;
}

// Drop the queued fragments of one connection, keeping the others in order.
static void acl_purge(struct bh_hci *h, uint16_t handle)
{
	unsigned keep = 0;
	for (unsigned i = 0; i < h->acl_n; i++) {
		struct bh_hci_acl_ent *e = &h->aclq[(h->acl_head + i) % BH_ACL_QUEUE];
		if (e->handle == handle)
			continue;
		if (keep != i)
			h->aclq[(h->acl_head + keep) % BH_ACL_QUEUE] = *e;
		keep++;
	}
	h->acl_n = keep;
}

static void conn_drop(struct bh_hci *h, struct bh_hci_conn *c, uint8_t reason)
{
	uint16_t handle = c->handle;
	h->acl_out -= c->outstanding < h->acl_out ? c->outstanding : h->acl_out;
	acl_purge(h, handle);
	memset(c, 0, sizeof *c);
	h->st.conn_down++;
	if (h->io.conn)
		h->io.conn(h->io.ctx, handle, false, reason);
}

static void conns_clear(struct bh_hci *h)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (h->conns[i].used)
			conn_drop(h, &h->conns[i], BH_ST_LOCAL_HOST_TERMINATED);
	h->acl_head = h->acl_n = h->acl_out = 0;
}

// ---- commands ----
static void q_remove(struct bh_hci *h, unsigned i)
{
	memmove(&h->q[i], &h->q[i + 1], (h->qn - i - 1) * sizeof h->q[0]);
	h->qn--;
}

// Every command queued now ends with `status`. The caller's own hear of it; a callback
// cannot submit a new one meanwhile.
static void cmds_flush(struct bh_hci *h, int status)
{
	bool was = h->flushing;
	h->flushing = true;
	while (h->qn) {
		uint16_t op = h->q[0].op;
		uint32_t cookie = h->q[0].cookie;
		bool internal = h->q[0].internal;
		q_remove(h, 0);
		h->st.cmds_flushed++;
		if (!internal && h->io.cmd_done)
			h->io.cmd_done(h->io.ctx, cookie, op, status, NULL, 0);
	}
	h->flushing = was;
}

// The transport refused a packet: nothing more can be said to this controller until
// the transport comes back.
static void broke(struct bh_hci *h)
{
	h->st.send_failed++;
	cmds_flush(h, BH_R_OFF);
	conns_clear(h);
	h->credits = 0;
	h->step = -1;
	h->retry_at = 0;
	h->tries = BH_INIT_TRIES;
	set_state(h, BH_HCI_FAILED);
}

static int send_cmd(struct bh_hci *h, const struct bh_hci_cmd_ent *e)
{
	uint8_t p[4 + 255];
	p[0] = BH_H4_COMMAND;
	p[1] = (uint8_t)e->op;
	p[2] = (uint8_t)(e->op >> 8);
	p[3] = e->plen;
	memcpy(p + 4, e->params, e->plen);
	return h->io.send(h->io.ctx, p, 4u + e->plen);
}

static void cmd_pump(struct bh_hci *h)
{
	unsigned flying = 0;
	for (unsigned i = 0; i < h->qn; i++) {
		struct bh_hci_cmd_ent *e = &h->q[i];
		if (e->sent) {
			flying++;
			continue;
		}
		if (BH_BOUND(BH_B_CREDIT, h->credits == 0))
			break;
		if (send_cmd(h, e) < 0) {
			broke(h);
			return;
		}
		e->sent = true;
		e->stamped = false;
		h->credits--;
		h->st.cmds_sent++;
		flying++;
	}
	if (flying > h->st.max_inflight)
		h->st.max_inflight = flying;
}

static void acl_pump(struct bh_hci *h)
{
	while (h->acl_n > 0 && !BH_BOUND(BH_B_ACL_CREDITS, h->acl_out >= h->pool_pkts)) {
		struct bh_hci_acl_ent *e = &h->aclq[h->acl_head];
		h->acl_head = (h->acl_head + 1) % BH_ACL_QUEUE;
		h->acl_n--;
		struct bh_hci_conn *c = conn_find(h, e->handle);
		if (!c)
			continue;
		uint8_t p[5 + BH_ACL_FRAG_MAX];
		uint16_t hf = (uint16_t)((e->handle & BH_ACL_HANDLE_MASK) | e->flags);
		p[0] = BH_H4_ACL;
		p[1] = (uint8_t)hf;
		p[2] = (uint8_t)(hf >> 8);
		p[3] = (uint8_t)e->len;
		p[4] = (uint8_t)(e->len >> 8);
		memcpy(p + 5, e->data, e->len);
		if (h->io.send(h->io.ctx, p, 5u + e->len) < 0) {
			broke(h);
			return;
		}
		c->outstanding++;
		h->acl_out++;
		h->st.acl_sent++;
		if (h->acl_out > h->st.max_acl_inflight)
			h->st.max_acl_inflight = h->acl_out;
	}
}

static int cmd_add(struct bh_hci *h, uint16_t op, const void *params, size_t plen, uint32_t cookie, bool internal)
{
	if (BH_BOUND(BH_B_CMD_PLEN, plen > sizeof h->q[0].params))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_CMD_QFULL, h->qn >= BH_CMD_QUEUE))
		return -BH_E_AGAIN;
	struct bh_hci_cmd_ent *e = &h->q[h->qn++];
	memset(e, 0, sizeof *e);
	e->op = op;
	e->plen = (uint8_t)plen;
	e->cookie = cookie;
	e->internal = internal;
	if (plen)
		memcpy(e->params, params, plen);
	unsigned failed = h->st.send_failed;
	cmd_pump(h);
	return h->st.send_failed != failed ? -BH_E_PIPE : 0;
}

int bh_hci_cmd(struct bh_hci *h, uint16_t op, const void *params, size_t len, uint32_t cookie)
{
	if (BH_BOUND(BH_B_CMD_NOTREADY, h->state != BH_HCI_READY || h->flushing))
		return -BH_E_NODEV;
	return cmd_add(h, op, params, len, cookie, false);
}

// ---- initialization by capability ----
enum need { NEED_NONE, NEED_LE, NEED_BREDR, NEED_DUAL, NEED_INQUIRY_MODE };
struct step {
	uint16_t op;
	int8_t octet, bit; // octet < 0: sent to every controller
	uint8_t need;
	uint8_t retlen; // exact length of the return parameters, 0 = not used
};
enum {
	S_RESET, S_VERSION, S_COMMANDS, S_FEATURES, S_BDADDR, S_CLASS, S_BUFSIZE, S_EVMASK, S_LE_EVMASK, S_LE_HOST,
	S_INQUIRY_MODE, S_LE_BUF, S_LE_FEAT, S_LE_ACCEPT, S_COUNT
};
static const struct step steps[S_COUNT] = {
	[S_RESET] = { BH_OP_RESET, -1, 0, NEED_NONE, 0 },
	[S_VERSION] = { BH_OP_READ_LOCAL_VERSION, -1, 0, NEED_NONE, 8 },
	[S_COMMANDS] = { BH_OP_READ_LOCAL_COMMANDS, -1, 0, NEED_NONE, 64 },
	[S_FEATURES] = { BH_OP_READ_LOCAL_FEATURES, -1, 0, NEED_NONE, 8 },
	[S_BDADDR] = { BH_OP_READ_BD_ADDR, BH_CMD_READ_BD_ADDR, NEED_NONE, 6 },
	[S_CLASS] = { BH_OP_READ_CLASS_OF_DEVICE, BH_CMD_READ_CLASS_OF_DEVICE, NEED_BREDR, 3 },
	[S_BUFSIZE] = { BH_OP_READ_BUFFER_SIZE, BH_CMD_READ_BUFFER_SIZE, NEED_NONE, 7 },
	[S_EVMASK] = { BH_OP_SET_EVENT_MASK, BH_CMD_SET_EVENT_MASK, NEED_NONE, 0 },
	[S_LE_EVMASK] = { BH_OP_LE_SET_EVENT_MASK, BH_CMD_LE_SET_EVENT_MASK, NEED_LE, 0 },
	[S_LE_HOST] = { BH_OP_WRITE_LE_HOST_SUPPORT, BH_CMD_WRITE_LE_HOST_SUPPORT, NEED_DUAL, 0 },
	[S_INQUIRY_MODE] = { BH_OP_WRITE_INQUIRY_MODE, BH_CMD_WRITE_INQUIRY_MODE, NEED_INQUIRY_MODE, 0 },
	[S_LE_BUF] = { BH_OP_LE_READ_BUFFER_SIZE, BH_CMD_LE_READ_BUFFER_SIZE, NEED_LE, 3 },
	[S_LE_FEAT] = { BH_OP_LE_READ_LOCAL_FEATURES, BH_CMD_LE_READ_LOCAL_FEATURES, NEED_LE, 8 },
	[S_LE_ACCEPT] = { BH_OP_LE_READ_ACCEPT_LIST_SIZE, BH_CMD_LE_READ_ACCEPT_LIST_SIZE, NEED_LE, 1 },
};

bool bh_hci_has(const struct bh_hci *h, unsigned octet, unsigned bit)
{
	if (BH_BOUND(BH_B_HAS_RANGE, octet >= sizeof h->supported || bit > 7))
		return false;
	return (h->supported[octet] >> bit) & 1u;
}

static bool feature(const struct bh_hci *h, unsigned byte, unsigned bit) { return (h->features[byte] >> bit) & 1u; }

static bool applies(const struct bh_hci *h, const struct step *s)
{
	if (s->octet < 0)
		return true;
	if (BH_BOUND(BH_B_CAP, !bh_hci_has(h, (unsigned)s->octet, (unsigned)s->bit)))
		return false;
	bool le = s->need == NEED_LE || s->need == NEED_DUAL;
	bool bredr = s->need == NEED_BREDR || s->need == NEED_DUAL || s->need == NEED_INQUIRY_MODE;
	if (le && BH_BOUND(BH_B_CAP_LE, !h->le))
		return false;
	if (bredr && BH_BOUND(BH_B_CAP_BREDR, !h->bredr))
		return false;
	return s->need != NEED_INQUIRY_MODE || feature(h, BH_FEAT_RSSI_INQUIRY) || feature(h, BH_FEAT_EXTENDED_INQUIRY);
}

static void init_issue(struct bh_hci *h, int step)
{
	uint8_t p[8];
	size_t n = 0;
	h->step = step;
	switch (step) {
	case S_EVMASK:
		put64(p, BH_EVENT_MASK);
		n = 8;
		break;
	case S_LE_EVMASK:
		put64(p, BH_LE_EVENT_MASK);
		n = 8;
		break;
	case S_LE_HOST: // 7.3.79: LE_Supported_Host, then an ignored octet
		p[0] = 1;
		p[1] = 0;
		n = 2;
		break;
	case S_INQUIRY_MODE: // 7.3.50: 2 = extended results, 1 = results with RSSI
		p[0] = feature(h, BH_FEAT_EXTENDED_INQUIRY) ? 2 : 1;
		n = 1;
		break;
	}
	cmd_add(h, steps[step].op, p, n, 0, true);
}

static void init_failed(struct bh_hci *h)
{
	cmds_flush(h, BH_R_RESET);
	conns_clear(h);
	h->step = -1;
	h->credits = 0;
	h->tries++;
	h->st.init_failed++;
	h->retry_at = BH_BOUND(BH_B_INIT_RETRIES, h->tries >= BH_INIT_TRIES) ? 0 : h->now + BH_RETRY_NS;
	set_state(h, BH_HCI_FAILED);
}

static void init_done(struct bh_hci *h)
{
	h->step = -1;
	h->tries = 0;
	h->st.init_done++;
	// Data is paced against the LE buffers when the controller has them, else the shared ones.
	if (h->le && h->le_acl_pkts && h->le_acl_len) {
		h->pool_len = h->le_acl_len;
		h->pool_pkts = h->le_acl_pkts;
	} else {
		h->pool_len = h->acl_len;
		h->pool_pkts = h->acl_pkts;
	}
	set_state(h, BH_HCI_READY);
}

// The answer to the initialization step in flight. `ret` follows the status octet.
static void init_complete(struct bh_hci *h, int status, const uint8_t *ret, size_t rl)
{
	int s = h->step;
	if (BH_BOUND(BH_B_INIT_STATUS, status != 0) ||
	    BH_BOUND(BH_B_INIT_RETLEN, steps[s].retlen != 0 && rl != steps[s].retlen)) {
		init_failed(h);
		return;
	}
	// A mutated build may get here with a short answer: never read past it.
	if (rl < steps[s].retlen)
		return;
	switch (s) {
	case S_VERSION: // 7.4.1: HCI version, subversion (2), LMP version, company (2), subversion (2)
		h->hci_version = ret[0];
		h->lmp_version = ret[3];
		h->manufacturer = get16(ret + 4);
		break;
	case S_COMMANDS:
		memcpy(h->supported, ret, 64);
		break;
	case S_FEATURES:
		memcpy(h->features, ret, 8);
		h->le = feature(h, BH_FEAT_LE_CONTROLLER);
		h->bredr = !feature(h, BH_FEAT_NO_BREDR);
		break;
	case S_BDADDR:
		memcpy(h->bdaddr, ret, 6);
		h->have_bdaddr = true;
		break;
	case S_CLASS:
		memcpy(h->class_of_device, ret, 3);
		break;
	case S_BUFSIZE: // 7.4.5: ACL length (2), SCO length, ACL count (2), SCO count (2)
		h->acl_len = get16(ret);
		h->acl_pkts = get16(ret + 3);
		break;
	case S_LE_BUF: // 7.8.2: length (2), count
		h->le_acl_len = get16(ret);
		h->le_acl_pkts = ret[2];
		break;
	case S_LE_FEAT:
		memcpy(h->le_features, ret, 8);
		break;
	case S_LE_ACCEPT:
		h->accept_size = ret[0];
		break;
	}
	while (++s < S_COUNT && !applies(h, &steps[s]))
		;
	if (s >= S_COUNT)
		init_done(h);
	else
		init_issue(h, s);
}

static void forget_controller(struct bh_hci *h)
{
	h->le = h->bredr = h->have_bdaddr = false;
	memset(h->supported, 0, sizeof h->supported);
	memset(h->features, 0, sizeof h->features);
	memset(h->le_features, 0, sizeof h->le_features);
	memset(h->class_of_device, 0, sizeof h->class_of_device);
	h->acl_len = h->acl_pkts = h->le_acl_len = h->le_acl_pkts = h->pool_len = h->pool_pkts = 0;
	h->accept_size = 0;
}

static void begin_init(struct bh_hci *h)
{
	// A Reset already on its way (sent when the controller was switched off) is reused:
	// no second command may follow it before it completes (7.3.2).
	struct bh_hci_cmd_ent pending;
	bool reuse = h->qn == 1 && h->q[0].sent && h->q[0].internal && h->q[0].op == BH_OP_RESET && h->step < 0;
	if (reuse) {
		pending = h->q[0];
		h->qn = 0;
	}
	cmds_flush(h, BH_R_RESET);
	conns_clear(h);
	forget_controller(h);
	h->retry_at = 0;
	h->st.init_started++;
	if (reuse) {
		h->q[h->qn++] = pending;
		h->step = S_RESET;
		set_state(h, BH_HCI_INIT);
		return;
	}
	h->step = -1;
	h->credits = BH_INITIAL_CREDITS;
	set_state(h, BH_HCI_INIT);
	if (h->state == BH_HCI_INIT)
		init_issue(h, S_RESET);
}

static void stop(struct bh_hci *h)
{
	cmds_flush(h, BH_R_OFF);
	conns_clear(h);
	h->credits = 0;
	h->step = -1;
	h->retry_at = 0;
	h->tries = 0;
}

// Reset the controller so that nothing it was doing goes on. A failure to send does
// not matter: a switched-off radio refuses packets.
static void reset_for_block(struct bh_hci *h)
{
	struct bh_hci_cmd_ent *e = &h->q[h->qn++];
	memset(e, 0, sizeof *e);
	e->op = BH_OP_RESET;
	e->internal = e->sent = true;
	h->credits = 0;
	if (send_cmd(h, e) < 0)
		h->qn--;
	else
		h->st.cmds_sent++;
}

// Timeouts of commands sent since the time was last known start at `now`.
static void stamp(struct bh_hci *h, uint64_t now)
{
	h->now = now;
	for (unsigned i = 0; i < h->qn; i++) {
		if (h->q[i].sent && !h->q[i].stamped) {
			h->q[i].stamped = true;
			h->q[i].sent_at = now;
		}
	}
}

void bh_hci_init(struct bh_hci *h, const struct bh_hci_io *io)
{
	memset(h, 0, sizeof *h);
	h->io = *io;
	h->step = -1;
}

void bh_hci_link(struct bh_hci *h, bool up, uint64_t now)
{
	h->now = now;
	if (up == h->link)
		return;
	h->link = up;
	if (!up) {
		stop(h);
		forget_controller(h);
		set_state(h, BH_HCI_DOWN);
	} else if (h->blocked) {
		set_state(h, BH_HCI_BLOCKED);
	} else {
		h->tries = 0;
		begin_init(h);
	}
	stamp(h, now);
}

void bh_hci_block(struct bh_hci *h, bool blocked, uint64_t now)
{
	h->now = now;
	if (blocked == h->blocked)
		return;
	h->blocked = blocked;
	if (!h->link)
		return;
	if (blocked) {
		stop(h);
		set_state(h, BH_HCI_BLOCKED);
		if (h->state == BH_HCI_BLOCKED)
			reset_for_block(h);
	} else {
		h->tries = 0;
		begin_init(h);
	}
	stamp(h, now);
}

void bh_hci_lost(struct bh_hci *h, uint64_t now)
{
	h->now = now;
	h->st.lost++;
	// A lost packet may have been the answer to a command or a buffer count.
	if (running(h)) {
		h->tries = 0;
		begin_init(h);
	}
	stamp(h, now);
}

// ---- events and data from the controller ----
static int find_sent(const struct bh_hci *h, uint16_t op)
{
	for (unsigned i = 0; i < h->qn; i++)
		if (h->q[i].sent && h->q[i].op == op)
			return (int)i;
	return -1;
}

static void set_credits(struct bh_hci *h, unsigned n)
{
	h->credits = BH_BOUND(BH_B_NCMD_CLAMP, n > BH_MAX_CREDITS) ? BH_MAX_CREDITS : n;
}

static void cmd_completed(struct bh_hci *h, unsigned i, int status, const uint8_t *ret, size_t rl)
{
	uint16_t op = h->q[i].op;
	uint32_t cookie = h->q[i].cookie;
	bool internal = h->q[i].internal;
	q_remove(h, i);
	h->st.cmds_done++;
	if (internal) {
		if (h->step >= 0 && op == steps[h->step].op)
			init_complete(h, status, ret, rl);
	} else if (h->io.cmd_done) {
		h->io.cmd_done(h->io.ctx, cookie, op, status, ret, rl);
	}
}

// An answer with `op`, `ncmd` credits and, when has_status, a status.
static void answer(struct bh_hci *h, uint16_t op, uint8_t ncmd, bool has_status, int status, const uint8_t *ret,
		   size_t rl)
{
	if (op == 0) { // only a credit update, 7.7.14 and 7.7.15
		set_credits(h, ncmd);
		cmd_pump(h);
		return;
	}
	int i = find_sent(h, op);
	if (BH_BOUND(BH_B_CC_NOMATCH, i < 0)) {
		h->st.cmd_nomatch++;
		return;
	}
	if (!has_status) {
		h->st.bad_events++;
		return;
	}
	set_credits(h, ncmd);
	cmd_completed(h, (unsigned)i, status, ret, rl);
	cmd_pump(h);
}

// LE Connection Complete, 7.7.65.1: subevent, status, handle (2), role, peer address type,
// peer address (6), interval (2), latency (2), timeout (2), clock accuracy.
static void le_conn_complete(struct bh_hci *h, const uint8_t *p, size_t n)
{
	if (BH_BOUND(BH_B_LECONN_LEN, n != 19)) {
		h->st.bad_events++;
		return;
	}
	uint8_t status = p[1];
	uint16_t handle = (uint16_t)(get16(p + 2) & BH_ACL_HANDLE_MASK);
	if (status != 0) {
		if (h->io.conn)
			h->io.conn(h->io.ctx, handle, false, status);
		return;
	}
	if (BH_BOUND(BH_B_CONN_DUP, conn_find(h, handle) != NULL)) {
		h->st.bad_events++;
		return;
	}
	unsigned slot = 0;
	while (slot < BH_CONN_MAX && h->conns[slot].used)
		slot++;
	if (BH_BOUND(BH_B_CONN_FULL, slot >= BH_CONN_MAX)) {
		h->st.bad_events++;
		return;
	}
	h->conns[slot] = (struct bh_hci_conn){ .used = true, .handle = handle };
	h->st.conn_up++;
	if (h->io.conn)
		h->io.conn(h->io.ctx, handle, true, 0);
}

static void rx_event(struct bh_hci *h, const uint8_t *e, size_t n) // event code, length, parameters
{
	if (BH_BOUND(BH_B_EVT_SHORT, n < 2) || BH_BOUND(BH_B_EVT_LEN, n != 2u + e[1])) {
		h->st.bad_events++;
		return;
	}
	uint8_t code = e[0], plen = e[1];
	const uint8_t *p = e + 2;
	h->st.evts++;
	if (code == BH_EV_COMMAND_COMPLETE) { // number of commands, opcode (2), status, return parameters
		if (BH_BOUND(BH_B_CC_SHORT, plen < 3)) {
			h->st.bad_events++;
			return;
		}
		bool has = !BH_BOUND(BH_B_CC_STATUS, plen < 4);
		answer(h, get16(p + 1), p[0], has, has && plen >= 4 ? p[3] : 0, plen >= 4 ? p + 4 : NULL,
		       plen >= 4 ? plen - 4u : 0);
		return;
	}
	if (code == BH_EV_COMMAND_STATUS) { // status, number of commands, opcode (2)
		if (BH_BOUND(BH_B_CS_LEN, plen != 4)) {
			h->st.bad_events++;
			return;
		}
		answer(h, get16(p + 2), p[1], true, p[0], NULL, 0);
		return;
	}
	if (h->state == BH_HCI_BLOCKED)
		return;
	switch (code) {
	case BH_EV_NUM_COMPLETED_PACKETS: // 7.7.19: count, then {handle (2), packets (2)} pairs (5.2)
		if (BH_BOUND(BH_B_NOCP_LEN, plen < 1 || plen != 1u + 4u * p[0])) {
			h->st.bad_events++;
			return;
		}
		for (unsigned k = 0; k < p[0]; k++) {
			uint16_t handle = (uint16_t)(get16(p + 1 + 4 * k) & BH_ACL_HANDLE_MASK);
			unsigned cnt = get16(p + 3 + 4 * k);
			struct bh_hci_conn *c = conn_find(h, handle);
			if (BH_BOUND(BH_B_NOCP_UNKNOWN, c == NULL)) {
				h->st.nocp_unknown++;
				continue;
			}
			if (BH_BOUND(BH_B_NOCP_EXCESS, cnt > c->outstanding)) {
				h->st.nocp_excess++;
				cnt = c->outstanding;
			}
			c->outstanding -= cnt;
			h->acl_out -= cnt;
		}
		acl_pump(h);
		return;
	case BH_EV_DISCONNECTION_COMPLETE: { // status, handle (2), reason
		if (BH_BOUND(BH_B_DISC_LEN, plen != 4)) {
			h->st.bad_events++;
			return;
		}
		struct bh_hci_conn *c = conn_find(h, (uint16_t)(get16(p + 1) & BH_ACL_HANDLE_MASK));
		if (p[0] == 0 && c) {
			conn_drop(h, c, p[3]);
			acl_pump(h);
		}
		return;
	}
	case BH_EV_LE_META:
		if (BH_BOUND(BH_B_LEMETA_SHORT, plen < 1)) {
			h->st.bad_events++;
			return;
		}
		if (p[0] == BH_LE_EV_CONNECTION_COMPLETE) {
			le_conn_complete(h, p, plen);
			return;
		}
		break;
	}
	if (h->io.event)
		h->io.event(h->io.ctx, code, p, plen);
}

static void rx_acl(struct bh_hci *h, const uint8_t *p, size_t n) // handle and flags (2), length (2), data
{
	if (BH_BOUND(BH_B_ACL_SHORT, n < 4) || BH_BOUND(BH_B_ACL_LEN, (size_t)get16(p + 2) != n - 4)) {
		h->st.acl_bad++;
		return;
	}
	uint16_t hf = get16(p), len = get16(p + 2);
	uint16_t handle = hf & BH_ACL_HANDLE_MASK;
	if (BH_BOUND(BH_B_ACL_HANDLE, conn_find(h, handle) == NULL)) {
		h->st.acl_bad++;
		return;
	}
	h->st.acl_rx++;
	if (h->io.acl_rx)
		h->io.acl_rx(h->io.ctx, handle, (uint16_t)(hf & ~BH_ACL_HANDLE_MASK), p + 4, len);
}

void bh_hci_rx(struct bh_hci *h, const uint8_t *h4, size_t len, uint64_t now)
{
	stamp(h, now);
	if (h->state == BH_HCI_DOWN)
		return;
	if (BH_BOUND(BH_B_PKT_EMPTY, len < 1)) {
		h->st.bad_packets++;
		return;
	}
	if (h4[0] == BH_H4_EVENT)
		rx_event(h, h4 + 1, len - 1);
	else if (h4[0] == BH_H4_ACL && h->state != BH_HCI_BLOCKED)
		rx_acl(h, h4 + 1, len - 1);
	else if (h4[0] != BH_H4_ACL)
		h->st.other_h4++;
	stamp(h, now);
}

// ---- time ----
void bh_hci_tick(struct bh_hci *h, uint64_t now)
{
	stamp(h, now);
	for (unsigned i = 0; i < h->qn; i++) {
		struct bh_hci_cmd_ent *e = &h->q[i];
		if (!e->sent || !BH_BOUND(BH_B_CMD_TIMEOUT, now - e->sent_at >= BH_CMD_TIMEOUT_NS))
			continue;
		uint16_t op = e->op;
		uint32_t cookie = e->cookie;
		bool internal = e->internal;
		q_remove(h, i);
		h->st.cmds_timeout++;
		if (h->state == BH_HCI_BLOCKED)
			return;
		// The controller is hung: the owner hears of the timeout, the rest is dropped.
		if (!internal && h->io.cmd_done)
			h->io.cmd_done(h->io.ctx, cookie, op, BH_R_TIMEOUT, NULL, 0);
		init_failed(h);
		return;
	}
	if (h->retry_at && now >= h->retry_at && h->state == BH_HCI_FAILED)
		begin_init(h);
	stamp(h, now);
}

uint64_t bh_hci_next(const struct bh_hci *h)
{
	uint64_t best = h->retry_at ? h->retry_at : UINT64_MAX;
	for (unsigned i = 0; i < h->qn; i++) {
		const struct bh_hci_cmd_ent *e = &h->q[i];
		if (!e->sent)
			continue;
		if (!e->stamped)
			return 0;
		if (e->sent_at + BH_CMD_TIMEOUT_NS < best)
			best = e->sent_at + BH_CMD_TIMEOUT_NS;
	}
	return best;
}

bool bh_hci_idle(const struct bh_hci *h) { return h->qn == 0; }

// ---- ACL data from above ----
int bh_hci_acl_send(struct bh_hci *h, uint16_t handle, const void *data, size_t len)
{
	if (BH_BOUND(BH_B_ACL_STATE, h->state != BH_HCI_READY))
		return -BH_E_NODEV;
	if (BH_BOUND(BH_B_ACL_ZERO, len == 0))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_ACL_NOCONN, conn_find(h, handle) == NULL))
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_ACL_NOBUF, h->pool_pkts == 0 || h->pool_len == 0))
		return -BH_E_NOBUFS;
	size_t frag = h->pool_len < BH_ACL_FRAG_MAX ? h->pool_len : BH_ACL_FRAG_MAX;
	if (!frag)
		return -BH_E_NOBUFS;
	size_t nfrag = (len + frag - 1) / frag;
	if (BH_BOUND(BH_B_ACL_QFULL, nfrag > BH_ACL_QUEUE - h->acl_n))
		return -BH_E_AGAIN;
	const uint8_t *d = data;
	for (size_t i = 0; i < nfrag; i++) {
		size_t n = len - i * frag < frag ? len - i * frag : frag;
		struct bh_hci_acl_ent *e = &h->aclq[(h->acl_head + h->acl_n) % BH_ACL_QUEUE];
		e->handle = handle;
		e->flags = BH_BOUND(BH_B_ACL_FRAG, i > 0) ? BH_ACL_PB_CONT : BH_ACL_PB_FIRST;
		e->len = (uint16_t)n;
		memcpy(e->data, d + i * frag, n);
		h->acl_n++;
	}
	unsigned failed = h->st.send_failed;
	acl_pump(h);
	return h->st.send_failed != failed ? -BH_E_PIPE : 0;
}

unsigned bh_hci_acl_free(const struct bh_hci *h) { return h->acl_out < h->pool_pkts ? h->pool_pkts - h->acl_out : 0; }
unsigned bh_hci_credits(const struct bh_hci *h) { return h->credits; }
bool bh_hci_has_conn(const struct bh_hci *h, uint16_t handle) { return conn_find(h, handle) != NULL; }
