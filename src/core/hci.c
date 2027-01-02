// Controller core: see include/bluehen/hci.h. Everything from the controller is hostile
// input; every length is checked before it is used.
#include "bluehen/hci.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include <string.h>

#define NAME_MAX_HCI sizeof(((struct bh_hci *)0)->name) // Local_Name, 7.3.11
#define EIR_LEN 240                                   // 7.3.56
#define AD_NAME_SHORT 0x08                            // Assigned Numbers 2.3
#define AD_NAME 0x09
#define NO_ENTRY BH_ACL_QUEUE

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

// The pool a connection's data goes to: LE links have their own only when the
// controller keeps them apart.
static unsigned pool_of(const struct bh_hci *h, bool le) { return le && h->pool[1].pkts ? 1 : 0; }

static void acl_release(struct bh_hci *h, uint16_t i)
{
	bh_wipe(h->aclq[i].data, h->aclq[i].len);
	h->aclq[i].next = h->acl_free;
	h->acl_free = i;
	h->acl_n--;
}

// Takes the oldest queued fragment of a connection off its list.
static uint16_t acl_take(struct bh_hci *h, struct bh_hci_conn *c)
{
	uint16_t i = c->qhead;
	c->qhead = h->aclq[i].next;
	c->qn--;
	return i;
}

static void queue_clear(struct bh_hci *h)
{
	for (unsigned i = 0; i < BH_ACL_QUEUE; i++) {
		bh_wipe(h->aclq[i].data, sizeof h->aclq[i].data);
		h->aclq[i].next = (uint16_t)(i + 1); // the last one's is NO_ENTRY
	}
	h->acl_free = 0;
	h->acl_n = h->acl_out = 0;
	for (unsigned p = 0; p < 2; p++)
		h->pool[p].out = h->pool[p].last = 0;
}

static void conn_drop(struct bh_hci *h, struct bh_hci_conn *c, uint8_t reason)
{
	uint16_t handle = c->handle;
	struct bh_hci_pool *pool = &h->pool[pool_of(h, c->le)];
	pool->out -= c->outstanding < pool->out ? c->outstanding : pool->out;
	h->acl_out -= c->outstanding < h->acl_out ? c->outstanding : h->acl_out;
	while (c->qn)
		acl_release(h, acl_take(h, c));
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
	queue_clear(h);
}

// ---- commands ----
static void q_remove(struct bh_hci *h, unsigned i)
{
	memmove(&h->q[i], &h->q[i + 1], (h->qn - i - 1) * sizeof h->q[0]);
	h->qn--;
	bh_wipe(h->q[h->qn].params, sizeof h->q[0].params); // it may have held a key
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
	int rc = h->io.send(h->io.ctx, p, 4u + e->plen);
	bh_wipe(p, 4u + e->plen);
	return rc;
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

// The next connection of this pool with data waiting, taking turns after the one
// served last.
static struct bh_hci_conn *next_conn(struct bh_hci *h, unsigned p)
{
	for (unsigned k = 1; k <= BH_CONN_MAX; k++) {
		unsigned i = (h->pool[p].last + k) % BH_CONN_MAX;
		struct bh_hci_conn *c = &h->conns[i];
		if (c->used && c->qn && pool_of(h, c->le) == p) {
			h->pool[p].last = i;
			return c;
		}
	}
	return NULL;
}

static void acl_pump(struct bh_hci *h)
{
	for (unsigned p = 0; p < 2; p++) {
		struct bh_hci_pool *pool = &h->pool[p];
		struct bh_hci_conn *c;
		while (!BH_BOUND(BH_B_ACL_CREDITS, pool->out >= pool->pkts) && (c = next_conn(h, p)) != NULL) {
			uint16_t i = acl_take(h, c);
			struct bh_hci_acl_ent *e = &h->aclq[i];
			uint8_t pk[5 + BH_ACL_FRAG_MAX];
			size_t len = e->len;
			uint16_t hf = (uint16_t)((c->handle & BH_ACL_HANDLE_MASK) | e->flags);
			pk[0] = BH_H4_ACL;
			pk[1] = (uint8_t)hf;
			pk[2] = (uint8_t)(hf >> 8);
			pk[3] = (uint8_t)len;
			pk[4] = (uint8_t)(len >> 8);
			memcpy(pk + 5, e->data, len);
			acl_release(h, i);
			int rc = h->io.send(h->io.ctx, pk, 5u + len);
			bh_wipe(pk, 5u + len);
			if (rc < 0) {
				broke(h);
				return;
			}
			c->outstanding++;
			pool->out++;
			h->acl_out++;
			h->st.acl_sent++;
			if (h->acl_out > h->st.max_acl_inflight)
				h->st.max_acl_inflight = h->acl_out;
		}
	}
}

static int cmd_add(struct bh_hci *h, uint16_t op, const void *params, size_t plen, uint32_t cookie, bool internal)
{
	if (BH_BOUND(BH_B_CMD_PLEN, plen > sizeof h->q[0].params))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_CMD_QFULL, h->qn >= BH_CMD_QUEUE))
		return -BH_E_AGAIN;
	// What the random address register holds is not known until the controller answers.
	if (op == BH_OP_LE_SET_RANDOM_ADDRESS)
		h->random_known = false;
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
enum need { NEED_NONE, NEED_LE, NEED_BREDR, NEED_DUAL, NEED_INQUIRY_MODE, NEED_SSP };
struct step {
	uint16_t op;
	int8_t octet, bit; // octet < 0: sent to every controller
	uint8_t need;
	uint8_t retlen; // exact length of the return parameters, 0 = not used
};
enum {
	S_RESET, S_VERSION, S_COMMANDS, S_FEATURES, S_BDADDR, S_CLASS, S_BUFSIZE, S_EVMASK, S_LE_EVMASK, S_LE_HOST,
	S_INQUIRY_MODE, S_SSP, S_SC_HOST, S_NAME, S_EIR, S_LE_BUF, S_LE_FEAT, S_LE_ACCEPT, S_COUNT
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
	[S_SSP] = { BH_OP_WRITE_SIMPLE_PAIRING_MODE, BH_CMD_WRITE_SIMPLE_PAIRING_MODE, NEED_BREDR, 0 },
	[S_SC_HOST] = { BH_OP_WRITE_SC_HOST_SUPPORT, BH_CMD_WRITE_SC_HOST_SUPPORT, NEED_SSP, 0 },
	[S_NAME] = { BH_OP_WRITE_LOCAL_NAME, BH_CMD_WRITE_LOCAL_NAME, NEED_BREDR, 0 },
	[S_EIR] = { BH_OP_WRITE_EXTENDED_INQUIRY, BH_CMD_WRITE_EXTENDED_INQUIRY, NEED_BREDR, 0 },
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

// Some controllers list these and refuse them: go on without.
static bool optional(int step) { return step == S_SSP || step == S_SC_HOST || step == S_NAME || step == S_EIR; }

static bool feature(const struct bh_hci *h, unsigned byte, unsigned bit) { return (h->features[byte] >> bit) & 1u; }

static bool applies(const struct bh_hci *h, const struct step *s)
{
	if (s->octet < 0)
		return true;
	if (BH_BOUND(BH_B_CAP, !bh_hci_has(h, (unsigned)s->octet, (unsigned)s->bit)))
		return false;
	bool le = s->need == NEED_LE || s->need == NEED_DUAL;
	bool bredr = s->need == NEED_BREDR || s->need == NEED_DUAL || s->need == NEED_INQUIRY_MODE;
	if (s->need == NEED_SSP)
		return h->ssp;
	if (le && BH_BOUND(BH_B_CAP_LE, !h->le))
		return false;
	if (bredr && BH_BOUND(BH_B_CAP_BREDR, !h->bredr))
		return false;
	return s->need != NEED_INQUIRY_MODE || feature(h, BH_FEAT_RSSI_INQUIRY) || feature(h, BH_FEAT_EXTENDED_INQUIRY);
}

// How much of the name fits in `max` bytes without cutting a UTF-8 character.
static size_t name_cut(const char *name, size_t len, size_t max)
{
	if (!BH_BOUND(BH_B_NAME_LEN, len > max))
		return len;
	size_t n = max;
	while (n && ((uint8_t)name[n] & 0xC0) == 0x80)
		n--;
	return n;
}

// FEC_Required, then 240 bytes holding one AD structure with the name, Vol 3 Part C 8.
static size_t eir_params(const struct bh_hci *h, uint8_t p[1 + EIR_LEN])
{
	size_t n = name_cut(h->name, h->name_len, EIR_LEN - 2);
	memset(p, 0, 1 + EIR_LEN);
	if (n && n <= EIR_LEN - 2) {
		p[1] = (uint8_t)(n + 1);
		p[2] = n < h->name_len ? AD_NAME_SHORT : AD_NAME;
		memcpy(p + 3, h->name, n);
	}
	return 1 + EIR_LEN;
}

void bh_hci_set_name(struct bh_hci *h, const char *name, size_t len)
{
	h->name_len = (unsigned)name_cut(name, len, NAME_MAX_HCI);
	if (h->name_len > NAME_MAX_HCI) // a mutated build: stay inside
		h->name_len = NAME_MAX_HCI;
	memcpy(h->name, name, h->name_len);
}

static void init_issue(struct bh_hci *h, int step)
{
	uint8_t p[NAME_MAX_HCI];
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
	case S_SSP:
	case S_SC_HOST: // 7.3.59 and 7.3.92: enabled
		p[0] = 1;
		n = 1;
		break;
	case S_NAME:
		memset(p, 0, sizeof p);
		memcpy(p, h->name, h->name_len);
		n = NAME_MAX_HCI;
		break;
	case S_EIR:
		n = eir_params(h, p);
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
	// A controller with both radios and LE buffers paces each kind of link by its own
	// (4.1.1). One without LE buffers shares the others; one with LE only has them alone.
	bool le_bufs = h->le && h->le_acl_pkts && h->le_acl_len;
	bool apart = le_bufs && h->bredr;
	h->pool[0].len = le_bufs && !apart ? h->le_acl_len : h->acl_len;
	h->pool[0].pkts = le_bufs && !apart ? h->le_acl_pkts : h->acl_pkts;
	h->pool[1].len = apart ? h->le_acl_len : 0;
	h->pool[1].pkts = apart ? h->le_acl_pkts : 0;
	set_state(h, BH_HCI_READY);
}

// 7.4.6: a controller without a public address answers all zeroes. All ones is what
// memory that was never written reads as: no address either.
static bool public_address(const uint8_t a[6])
{
	bool zeros = true, ones = true;
	for (int i = 0; i < 6; i++) {
		zeros = zeros && a[i] == 0;
		ones = ones && a[i] == 0xFF;
	}
	return !BH_BOUND(BH_B_BDADDR_NONE, zeros || ones);
}

// The answer to the initialization step in flight. `ret` follows the status octet.
static void init_complete(struct bh_hci *h, int status, const uint8_t *ret, size_t rl)
{
	int s = h->step;
	if (BH_BOUND(BH_B_INIT_STATUS, status != 0 && !optional(s)) ||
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
		if (public_address(ret)) {
			memcpy(h->bdaddr, ret, 6);
			h->have_bdaddr = true;
		}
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
	case S_SSP:
		h->ssp = status == 0;
		break;
	case S_SC_HOST:
		h->secure_connections = status == 0;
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
	h->le = h->bredr = h->have_bdaddr = h->ssp = h->secure_connections = false;
	memset(h->bdaddr, 0, sizeof h->bdaddr);
	// A reset empties the register, and ends what used it. The owner's address stays.
	memset(h->random_addr, 0, sizeof h->random_addr);
	h->random_known = h->random_scanning = h->random_held = false;
	memset(h->supported, 0, sizeof h->supported);
	memset(h->features, 0, sizeof h->features);
	memset(h->le_features, 0, sizeof h->le_features);
	memset(h->class_of_device, 0, sizeof h->class_of_device);
	h->acl_len = h->acl_pkts = h->le_acl_len = h->le_acl_pkts = 0;
	memset(h->pool, 0, sizeof h->pool);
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
	queue_clear(h);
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

// The random address register after command `i`, which the controller accepted, unless
// another that sets it is still queued.
static void random_accepted(struct bh_hci *h, unsigned i)
{
	const struct bh_hci_cmd_ent *e = &h->q[i];
	if (e->plen != sizeof h->random_addr)
		return;
	for (unsigned k = i + 1; k < h->qn; k++)
		if (BH_BOUND(BH_B_RANDOM_QUEUED, h->q[k].op == BH_OP_LE_SET_RANDOM_ADDRESS))
			return;
	memcpy(h->random_addr, e->params, sizeof h->random_addr);
	h->random_known = true;
}

static void cmd_completed(struct bh_hci *h, unsigned i, int status, const uint8_t *ret, size_t rl)
{
	uint16_t op = h->q[i].op;
	uint32_t cookie = h->q[i].cookie;
	bool internal = h->q[i].internal;
	if (op == BH_OP_LE_SET_RANDOM_ADDRESS && BH_BOUND(BH_B_RANDOM_REFUSED, status == 0))
		random_accepted(h, i);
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

// Enters a new connection. False for an event to be ignored, such as one for a handle
// that is in use. With no room left it is not entered, but the owner of `event` hears of
// it and can end it.
static bool conn_add(struct bh_hci *h, uint16_t handle, bool le)
{
	// While it is being initialized the controller has no connections to keep.
	if (BH_BOUND(BH_B_CONN_EARLY, h->state != BH_HCI_READY))
		return false;
	if (BH_BOUND(BH_B_CONN_DUP, conn_find(h, handle) != NULL)) {
		h->st.bad_events++;
		return false;
	}
	unsigned slot = 0;
	while (slot < BH_CONN_MAX && h->conns[slot].used)
		slot++;
	if (BH_BOUND(BH_B_CONN_FULL, slot >= BH_CONN_MAX)) {
		h->st.bad_events++;
		return true;
	}
	h->conns[slot] = (struct bh_hci_conn){ .used = true, .le = le, .handle = handle };
	h->st.conn_up++;
	if (h->io.conn)
		h->io.conn(h->io.ctx, handle, true, 0);
	return true;
}

static void conn_failed(struct bh_hci *h, uint16_t handle, uint8_t status)
{
	if (h->io.conn)
		h->io.conn(h->io.ctx, handle, false, status);
}

// LE Connection Complete, 7.7.65.1: subevent, status, handle (2), role, peer address type,
// peer address (6), interval (2), latency (2), timeout (2), clock accuracy.
static bool le_conn_complete(struct bh_hci *h, const uint8_t *p, size_t n)
{
	if (BH_BOUND(BH_B_LECONN_LEN, n != 19)) {
		h->st.bad_events++;
		return false;
	}
	uint8_t status = p[1];
	uint16_t handle = (uint16_t)(get16(p + 2) & BH_ACL_HANDLE_MASK);
	if (status == 0)
		return conn_add(h, handle, true);
	conn_failed(h, handle, status);
	return true;
}

// Connection Complete, 7.7.3: status, handle (2), address (6), link type, encryption.
// Synchronous links (type 0) are not ACL connections.
static bool conn_complete(struct bh_hci *h, const uint8_t *p, size_t n)
{
	if (BH_BOUND(BH_B_CONN_LEN, n != 11)) {
		h->st.bad_events++;
		return false;
	}
	uint8_t status = p[0];
	uint16_t handle = (uint16_t)(get16(p + 1) & BH_ACL_HANDLE_MASK);
	if (BH_BOUND(BH_B_CONN_TYPE, p[9] != 1))
		return true;
	if (status == 0)
		return conn_add(h, handle, false);
	conn_failed(h, handle, status);
	return true;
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
			h->pool[pool_of(h, c->le)].out -= cnt;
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
		break; // the owner hears of it too
	}
	case BH_EV_CONNECTION_COMPLETE:
		if (!conn_complete(h, p, plen))
			return;
		break;
	case BH_EV_LE_META:
		if (BH_BOUND(BH_B_LEMETA_SHORT, plen < 1)) {
			h->st.bad_events++;
			return;
		}
		if (p[0] == BH_LE_EV_CONNECTION_COMPLETE && !le_conn_complete(h, p, plen))
			return;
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
// Whether the queue takes that many more fragments for this connection.
static bool fits(const struct bh_hci *h, const struct bh_hci_conn *c, size_t nfrag)
{
	return !BH_BOUND(BH_B_ACL_QFULL, nfrag > BH_ACL_QUEUE - h->acl_n) &&
	       !BH_BOUND(BH_B_ACL_PER_HANDLE, nfrag > BH_ACL_PER_HANDLE - c->qn);
}

int bh_hci_acl_send(struct bh_hci *h, uint16_t handle, const void *data, size_t len)
{
	if (BH_BOUND(BH_B_ACL_STATE, h->state != BH_HCI_READY))
		return -BH_E_NODEV;
	if (BH_BOUND(BH_B_ACL_ZERO, len == 0))
		return -BH_E_INVAL;
	struct bh_hci_conn *c = conn_find(h, handle);
	if (BH_BOUND(BH_B_ACL_NOCONN, c == NULL))
		return -BH_E_NOENT;
	const struct bh_hci_pool *pool = &h->pool[pool_of(h, c->le)];
	if (BH_BOUND(BH_B_ACL_NOBUF, pool->pkts == 0 || pool->len == 0))
		return -BH_E_NOBUFS;
	size_t frag = pool->len < BH_ACL_FRAG_MAX ? pool->len : BH_ACL_FRAG_MAX;
	if (!frag)
		return -BH_E_NOBUFS;
	size_t nfrag = (len + frag - 1) / frag;
	if (!fits(h, c, nfrag))
		return -BH_E_AGAIN;
	const uint8_t *d = data;
	for (size_t i = 0; i < nfrag && h->acl_free != NO_ENTRY; i++) {
		size_t n = len - i * frag < frag ? len - i * frag : frag;
		uint16_t at = h->acl_free;
		struct bh_hci_acl_ent *e = &h->aclq[at];
		h->acl_free = e->next;
		e->flags = BH_BOUND(BH_B_ACL_FRAG, i > 0) ? BH_ACL_PB_CONT : BH_ACL_PB_FIRST;
		e->len = (uint16_t)n;
		memcpy(e->data, d + i * frag, n);
		if (c->qn++)
			h->aclq[c->qtail].next = at;
		else
			c->qhead = at;
		c->qtail = at;
		h->acl_n++;
	}
	unsigned failed = h->st.send_failed;
	acl_pump(h);
	return h->st.send_failed != failed ? -BH_E_PIPE : 0;
}

bool bh_hci_acl_room(const struct bh_hci *h, uint16_t handle, size_t len)
{
	const struct bh_hci_conn *c = conn_find(h, handle);
	if (BH_BOUND(BH_B_ACL_ROOM_NOCONN, !c))
		return false;
	const struct bh_hci_pool *pool = &h->pool[pool_of(h, c->le)];
	size_t frag = pool->len < BH_ACL_FRAG_MAX ? pool->len : BH_ACL_FRAG_MAX;
	if (BH_BOUND(BH_B_ACL_ROOM_NOBUF, !frag || !pool->pkts))
		return false;
	return fits(h, c, (len + frag - 1) / frag);
}

unsigned bh_hci_acl_free(const struct bh_hci *h, bool le)
{
	const struct bh_hci_pool *pool = &h->pool[pool_of(h, le)];
	return pool->out < pool->pkts ? pool->pkts - pool->out : 0;
}

// ---- secrets ----
bool bh_hci_secret(const uint8_t *h4, size_t len, size_t *from, size_t *n)
{
	// Where the key or passkey lies, counted from the packet type byte. Commands: opcode
	// at 1, parameters from 4. Events: code at 1, parameters from 3. Core 6.0 Vol 4 Part E.
	static const struct {
		uint8_t type;
		uint16_t code;
		uint8_t from, n;
	} at[] = {
		{ BH_H4_COMMAND, BH_OP_LE_ENABLE_ENCRYPTION, 16, 16 }, // 7.8.24: handle, rand, ediv, key
		{ BH_H4_COMMAND, BH_OP_LE_LTK_REPLY, 6, 16 },          // 7.8.25: handle, key
		{ BH_H4_COMMAND, BH_OP_LINK_KEY_REPLY, 10, 16 },       // 7.1.10: address, key
		{ BH_H4_COMMAND, BH_OP_PIN_CODE_REPLY, 10, 17 },       // 7.1.12: address, length, PIN
		{ BH_H4_COMMAND, BH_OP_USER_PASSKEY_REPLY, 10, 4 },    // 7.1.32: address, passkey
		{ BH_H4_EVENT, BH_EV_LINK_KEY_NOTIFICATION, 9, 16 },   // 7.7.24: address, key, type
		{ BH_H4_EVENT, BH_EV_USER_PASSKEY_NOTIFICATION, 9, 4 }, // 7.7.48: address, passkey
	};
	for (size_t i = 0; i < sizeof at / sizeof at[0]; i++) {
		size_t head = at[i].type == BH_H4_COMMAND ? 3 : 2;
		if (BH_BOUND(BH_B_SECRET_HEAD, len < head) || h4[0] != at[i].type)
			continue;
		uint16_t code = at[i].type == BH_H4_COMMAND ? get16(h4 + 1) : h4[1];
		if (code != at[i].code || BH_BOUND(BH_B_SECRET_SHORT, len <= at[i].from))
			continue;
		*from = at[i].from;
		*n = BH_BOUND(BH_B_SECRET_LEN, at[i].n > len - at[i].from) ? len - at[i].from : at[i].n;
		return true;
	}
	return false;
}

// Security Manager PDUs with a key or a random value after the code: Pairing Random,
// Encryption, Central, Identity and Signing Information (Core 6.0 Vol 3 Part H 3.5, 3.6).
static bool smp_secret(uint8_t code) { return code == 4 || (code >= 6 && code <= 8) || code == 10; }

#define TRACE_USED 0x4000u
#define TRACE_OUT 0x8000u
#define SMP_CID 6u
#define ACL_ENTRIES (2 * BH_CONN_MAX)

bool bh_trace_secret(struct bh_hci_trace *t, bool to_controller, const uint8_t *h4, size_t len, size_t *from,
		     size_t *n)
{
	if (len < 1 || h4[0] != BH_H4_ACL)
		return bh_hci_secret(h4, len, from, n);
	if (BH_BOUND(BH_B_TRACE_SHORT, len <= 5))
		return false;
	uint16_t key = (uint16_t)((get16(h4 + 1) & 0x0FFF) | TRACE_USED |
				  (BH_BOUND(BH_B_TRACE_WAY, to_controller) ? TRACE_OUT : 0));
	bool first = (h4[2] >> 4 & 3) != 1;
	unsigned i = 0;
	while (i < ACL_ENTRIES && t->acl[i].key != key)
		i++;
	if (i == ACL_ENTRIES) {
		if (BH_BOUND(BH_B_TRACE_UNSEEN, !first)) { // it may be anything
			*from = 5;
			*n = len - 5;
			return true;
		}
		for (i = 0; i < ACL_ENTRIES && t->acl[i].key; i++)
			;
		if (i == ACL_ENTRIES)
			i = t->next++ % ACL_ENTRIES;
		t->acl[i].key = key;
		t->acl[i].got = 0;
	}
	if (BH_BOUND(BH_B_TRACE_AGAIN, first))
		t->acl[i].got = 0;
	// L2CAP length (2), channel (2), then the code
	for (size_t at = 5; at < len; at++) {
		unsigned pos = t->acl[i].got;
		if (pos < UINT8_MAX)
			t->acl[i].got++;
		if (pos == 2 || pos == 3) {
			t->acl[i].cid[pos - 2] = h4[at];
		} else if (pos == 4) {
			t->acl[i].code = h4[at];
		} else if (pos > 4 && !BH_BOUND(BH_B_TRACE_CID, t->acl[i].cid[0] != SMP_CID || t->acl[i].cid[1]) &&
			   !BH_BOUND(BH_B_TRACE_CODE, !smp_secret(t->acl[i].code))) {
			*from = at;
			*n = len - at;
			return true;
		}
	}
	return false;
}
unsigned bh_hci_credits(const struct bh_hci *h) { return h->credits; }
bool bh_hci_has_conn(const struct bh_hci *h, uint16_t handle) { return conn_find(h, handle) != NULL; }
