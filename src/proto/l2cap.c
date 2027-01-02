// L2CAP: see l2cap.h. Section numbers are Core 6.0 Vol 3 Part A.
//
// Everything from the other side is hostile input. Answers to its requests wait in a
// short queue per link; when that is full, a request is ignored. Our own requests are
// noted on their channel and built when there is room, so none is ever lost.
#include "proto/l2cap.h"
#include "core/bound.h"
#include "core/secret.h"
#include <string.h>

enum { LINK_FREE, LINK_UP, LINK_GOING };
enum {
	RX_IDLE,
	RX_FRAME,
	RX_LONG, // a signaling frame too long to take: waiting for its first command
	RX_SKIP, // the rest of a frame that was dropped
};
enum {
	C_FREE,
	C_CONN,   // asked for, no answer yet
	C_CONFIG, // 6.1.4, and again when reconfigured
	C_OPEN,
	C_DISC, // we asked for it to end
	C_DEAD, // closed before anything was sent: closed() is owed
};

// 4: signaling channels and codes
enum {
	CID_CLASSIC_SIG = 0x0001,
	CID_LE_SIG = 0x0005,
	CID_DYNAMIC = 0x0040,
};
enum {
	S_REJECT = 0x01,
	S_CONN_REQ,
	S_CONN_RSP,
	S_CONF_REQ,
	S_CONF_RSP,
	S_DISC_REQ,
	S_DISC_RSP,
	S_ECHO_REQ,
	S_ECHO_RSP,
	S_INFO_REQ,
	S_INFO_RSP,
	S_PARAM_REQ = 0x12,
	S_PARAM_RSP,
	S_LE_CREDIT_RSP = 0x15,
	S_CREDIT_IND,
	S_CREDIT_RSP = 0x18,
	S_RECONFIGURE_RSP = 0x1A,
};
enum { NOT_UNDERSTOOD = 0, MTU_EXCEEDED = 1, INVALID_CID = 2 };         // 4.1
enum { CONN_OK, CONN_PENDING, CONN_NO_PSM, CONN_SECURITY, CONN_NO_ROOM, // 4.3
       CONN_BAD_SCID = 6, CONN_SCID_USED = 7 };
enum { CONF_OK, CONF_UNACCEPTABLE, CONF_REJECTED, CONF_UNKNOWN, CONF_PENDING }; // 4.5
enum { OPT_MTU = 1, OPT_FLUSH, OPT_QOS, OPT_MODE, OPT_FCS, OPT_FLOW_SPEC, OPT_WINDOW }; // 5

#define MIN_MTU 48u      // 5.1, classic
#define DEFAULT_MTU 672u // 5.1
#define CONFIG_TRIES 2u  // refused this often, a channel is given up
#define NEVER UINT64_MAX
#define CHANNELS (BH_CHANNELS_MAX + BH_CONN_MAX * BH_L2CAP_FIXED)
#define GEN_MAX 0x7FFFFFu
static_assert(CHANNELS <= 256, "a channel's name has eight bits for its place");

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static void put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

// ---- links and channels ----
static struct bh_l2cap_link *link_by_handle(const struct bh_l2cap *l, uint16_t handle)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (l->link[i].state == LINK_UP && l->link[i].handle == handle)
			return (struct bh_l2cap_link *)&l->link[i];
	return NULL;
}

static unsigned link_index(const struct bh_l2cap *l, const struct bh_l2cap_link *lk) { return (unsigned)(lk - l->link); }

static bool encrypted(const struct bh_l2cap *l, const struct bh_l2cap_link *lk)
{
	const struct bh_link *b = bh_link_find(l->links, lk->handle);
	return b && b->encrypted;
}

static int name_of(const struct bh_l2cap *l, const struct bh_l2cap_chan *c)
{
	return (int)(c->gen << 8 | (unsigned)(c - l->chan));
}

static struct bh_l2cap_chan *find(const struct bh_l2cap *l, int ch)
{
	if (ch <= 0 || (unsigned)(ch & 0xFF) >= CHANNELS)
		return NULL;
	const struct bh_l2cap_chan *c = &l->chan[ch & 0xFF];
	if (c->state == C_FREE || c->gen != (uint32_t)ch >> 8)
		return NULL;
	return (struct bh_l2cap_chan *)c;
}

// A dynamic channel of this link by our CID, or by the other side's.
static struct bh_l2cap_chan *by_cid(struct bh_l2cap *l, unsigned li, uint16_t cid, bool theirs)
{
	for (unsigned i = 0; i < BH_CHANNELS_MAX; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state != C_FREE && c->link == li && (theirs ? c->dcid : c->scid) == cid)
			return c;
	}
	return NULL;
}

// Whether the channel waits for an answer to a request it has sent.
static bool awaiting(const struct bh_l2cap_chan *c)
{
	return (c->state == C_CONN || c->state == C_DISC || (c->state == C_CONFIG && !c->ours_ok)) && !c->owe;
}

// The channel of this link waiting for an answer with this identifier.
static struct bh_l2cap_chan *by_ident(struct bh_l2cap *l, unsigned li, uint8_t ident)
{
	for (unsigned i = 0; i < BH_CHANNELS_MAX; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state != C_FREE && c->link == li && awaiting(c) && c->ident == ident)
			return c;
	}
	return NULL;
}

// 4: never 0, and not one still waiting for its answer.
static uint8_t new_ident(struct bh_l2cap *l, struct bh_l2cap_link *lk)
{
	for (unsigned i = 0; i < 256; i++) {
		uint8_t id = ++lk->next_ident;
		if (id && !BH_BOUND(BH_B_L2_IDENT_BUSY, by_ident(l, link_index(l, lk), id) != NULL))
			return id;
	}
	return 1;
}

static void chan_take(struct bh_l2cap *l, struct bh_l2cap_chan *c, unsigned li)
{
	memset(c, 0, sizeof *c);
	c->link = (uint8_t)li;
	l->gen = l->gen >= GEN_MAX ? 1 : l->gen + 1;
	c->gen = l->gen;
	c->peer_mtu = DEFAULT_MTU;
	c->rtx = c->limit = NEVER;
}

// A CID of ours for a dynamic channel: in turn, so that what still comes for one that
// timed out does not reach the next one.
static uint16_t new_cid(struct bh_l2cap *l, unsigned li)
{
	do
		l->last_cid = l->last_cid < CID_DYNAMIC || l->last_cid == 0xFFFF ? CID_DYNAMIC : l->last_cid + 1;
	while (BH_BOUND(BH_B_L2_CID_USED, by_cid(l, li, l->last_cid, false) != NULL));
	return l->last_cid;
}

// A free dynamic channel this link may have: at most BH_CHANNELS_PER_LINK, and never one
// that another classic link is still owed.
static struct bh_l2cap_chan *chan_new(struct bh_l2cap *l, unsigned li)
{
	unsigned has[BH_CONN_MAX] = { 0 }, used = 0, owed = 0;
	struct bh_l2cap_chan *empty = NULL;
	for (unsigned i = 0; i < BH_CHANNELS_MAX; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state == C_FREE) {
			if (!empty)
				empty = c;
		} else {
			has[c->link]++;
			used++;
		}
	}
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (i != li && l->link[i].state == LINK_UP && !l->link[i].le && has[i] < BH_CHANNELS_RESERVED)
			owed += BH_CHANNELS_RESERVED - has[i];
	if (BH_BOUND(BH_B_L2_PER_LINK, has[li] >= BH_CHANNELS_PER_LINK) ||
	    BH_BOUND(BH_B_L2_RESERVED, used + owed >= BH_CHANNELS_MAX) || !empty)
		return NULL;
	uint16_t cid = new_cid(l, li);
	chan_take(l, empty, li);
	empty->scid = cid;
	return empty;
}

// The channel is over. Freed first: the callback may use it again.
static void finish(struct bh_l2cap *l, struct bh_l2cap_chan *c, int reason)
{
	const struct bh_chan_ops *ops = c->ops;
	void *arg = c->arg;
	bool told = c->told;
	int ch = name_of(l, c);
	if (c->reason)
		reason = c->reason;
	memset(c, 0, sizeof *c);
	if (told && ops && ops->closed)
		ops->closed(arg, ch, reason);
}

// ---- sending ----
// One B-frame or C-frame.
static int frame(struct bh_l2cap *l, uint16_t handle, uint16_t cid, const void *data, size_t len)
{
	if (len > BH_L2CAP_MTU)
		return -BH_E_INVAL;
	put16(l->tx, (unsigned)len);
	put16(l->tx + 2, cid);
	if (len)
		memcpy(l->tx + 4, data, len);
	int rc = bh_hci_acl_send(l->hci, handle, l->tx, 4 + len);
	bh_wipe(l->tx, 4 + len);
	return rc;
}

static uint16_t sig_cid(const struct bh_l2cap_link *lk) { return lk->le ? CID_LE_SIG : CID_CLASSIC_SIG; }

// Puts a signaling command behind the others. False: no room to keep it.
static bool sig(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t code, uint8_t ident, const void *data,
		size_t len)
{
	if (BH_BOUND(BH_B_L2_SIG_QUEUE, lk->sq_n >= BH_L2CAP_SIG_QUEUE) || len > BH_L2CAP_SIG_MAX - 4) {
		l->st.sig_full++;
		return false;
	}
	struct bh_l2cap_sig *e = &lk->sq[(lk->sq_head + lk->sq_n) % BH_L2CAP_SIG_QUEUE];
	e->data[0] = code;
	e->data[1] = ident;
	put16(e->data + 2, (unsigned)len);
	if (len)
		memcpy(e->data + 4, data, len);
	e->len = (uint8_t)(4 + len);
	lk->sq_n++;
	return true;
}

static void sig_pair(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t code, uint8_t ident, uint16_t a, uint16_t b)
{
	uint8_t d[4];
	put16(d, a);
	put16(d + 2, b);
	sig(l, lk, code, ident, d, sizeof d);
}

static void reject(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, uint16_t reason)
{
	uint8_t d[2];
	put16(d, reason);
	sig(l, lk, S_REJECT, ident, d, sizeof d);
}

// 4.1: our end first, then the other's.
static void reject_cid(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, uint16_t ours, uint16_t theirs)
{
	uint8_t d[6];
	put16(d, INVALID_CID);
	put16(d + 2, ours);
	put16(d + 4, theirs);
	sig(l, lk, S_REJECT, ident, d, sizeof d);
}

// The request a channel owes: its code, and its data's length.
static size_t request(const struct bh_l2cap_chan *c, uint8_t *code, uint8_t d[8])
{
	if (c->state == C_CONN) { // 4.2
		*code = S_CONN_REQ;
		put16(d, c->psm);
		put16(d + 2, c->scid);
		return 4;
	}
	if (c->state == C_DISC) { // 4.6
		*code = S_DISC_REQ;
		put16(d, c->dcid);
		put16(d + 2, c->scid);
		return 4;
	}
	*code = S_CONF_REQ; // 4.4: nothing but our MTU to say
	put16(d, c->dcid);
	put16(d + 2, 0);
	if (c->more)
		return 4;
	d[4] = OPT_MTU;
	d[5] = 2;
	put16(d + 6, BH_L2CAP_MTU);
	return 8;
}

// Sends what waits: each link's answers, then its channels' requests.
static void flush(struct bh_l2cap *l)
{
	if (l->flushing)
		return;
	l->flushing = true;
	for (unsigned li = 0; li < BH_CONN_MAX; li++) {
		struct bh_l2cap_link *lk = &l->link[li];
		uint16_t serial = lk->serial;
		// A failing transport takes links down from inside a send.
		while (lk->state == LINK_UP && lk->serial == serial && lk->sq_n) {
			const struct bh_l2cap_sig *e = &lk->sq[lk->sq_head];
			if (frame(l, lk->handle, sig_cid(lk), e->data, e->len) == -BH_E_AGAIN)
				break;
			if (lk->state != LINK_UP || lk->serial != serial)
				break;
			lk->sq_head = (uint8_t)((lk->sq_head + 1) % BH_L2CAP_SIG_QUEUE);
			lk->sq_n--;
		}
		for (unsigned i = 0; i < BH_CHANNELS_MAX; i++) {
			struct bh_l2cap_chan *c = &l->chan[i];
			if (lk->state != LINK_UP || lk->serial != serial || lk->sq_n)
				break;
			if (c->state == C_FREE || c->link != li || !c->owe)
				continue;
			uint8_t cmd[12], code;
			size_t n = request(c, &code, cmd + 4);
			cmd[0] = code;
			cmd[1] = new_ident(l, lk);
			put16(cmd + 2, (unsigned)n);
			if (frame(l, lk->handle, sig_cid(lk), cmd, 4 + n) == -BH_E_AGAIN)
				break;
			if (c->state == C_FREE)
				break;
			c->owe = false;
			c->ident = cmd[1];
		}
	}
	l->flushing = false;
}

// Asks for the channel to end; finish() follows the answer.
static void disconnect(struct bh_l2cap_chan *c, int reason)
{
	c->state = C_DISC;
	if (!c->reason)
		c->reason = (uint8_t)reason;
	c->owe = true;
	c->reconfig = c->want_write = false;
	c->rtx = 0; // from the next tick
	c->limit = NEVER;
}

static void opened(struct bh_l2cap *l, struct bh_l2cap_chan *c)
{
	c->state = C_OPEN;
	c->rtx = c->limit = NEVER;
	if (c->reconfig) { // the user knows the channel already
		c->reconfig = false;
		return;
	}
	c->told = true;
	int ch = name_of(l, c);
	flush(l); // our answers before the user's data
	if (find(l, ch) && c->ops && c->ops->open)
		c->ops->open(c->arg, ch, c->mtu_out);
}

// ---- connecting (4.2, 4.3) ----
static bool psm_valid(uint16_t psm) { return (psm & 0x0101) == 0x0001; }

static struct bh_l2cap_server *server(struct bh_l2cap *l, uint16_t psm, bool fixed)
{
	for (unsigned i = 0; i < BH_L2CAP_SERVERS + BH_L2CAP_FIXED; i++) {
		struct bh_l2cap_server *s = &l->servers[i];
		if (s->used && s->fixed == fixed && s->psm == psm)
			return s;
	}
	return NULL;
}

static void conn_answer(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, uint16_t dcid, uint16_t scid,
			uint16_t result)
{
	uint8_t d[8];
	put16(d, dcid);
	put16(d + 2, scid);
	put16(d + 4, result);
	put16(d + 6, 0);
	sig(l, lk, S_CONN_RSP, ident, d, sizeof d);
}

static void conn_req(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t psm = get16(d), scid = get16(d + 2);
	unsigned li = link_index(l, lk);
	if (BH_BOUND(BH_B_L2_CONN_SCID, scid < CID_DYNAMIC)) {
		conn_answer(l, lk, ident, 0, scid, CONN_BAD_SCID);
		return;
	}
	const struct bh_l2cap_chan *have = by_cid(l, li, scid, true);
	// The same request again gets the same answer.
	if (have && BH_BOUND(BH_B_L2_CONN_AGAIN, have->incoming && have->state == C_CONFIG &&
							 have->peer_ident == ident && have->psm == psm)) {
		conn_answer(l, lk, ident, have->scid, scid, CONN_OK);
		return;
	}
	if (BH_BOUND(BH_B_L2_CONN_USED, have != NULL)) {
		conn_answer(l, lk, ident, 0, scid, CONN_SCID_USED);
		return;
	}
	const struct bh_l2cap_server *s = server(l, psm, false);
	bool told = BH_BOUND(BH_B_L2_UNENCRYPTED_TOLD, psm != BH_PSM_SDP && !encrypted(l, lk)) && l->unencrypted;
	uint16_t handle = lk->handle;
	if (BH_BOUND(BH_B_L2_CONN_NOPSM, !s)) {
		conn_answer(l, lk, ident, 0, scid, CONN_NO_PSM);
		if (told)
			l->unencrypted(l->unencrypted_ctx, handle);
		return;
	}
	if (!s)
		return; // a mutated build may get here
	if (BH_BOUND(BH_B_L2_CONN_SECURITY, (psm != BH_PSM_SDP || s->need_encryption) && !encrypted(l, lk))) {
		conn_answer(l, lk, ident, 0, scid, CONN_SECURITY);
		if (told)
			l->unencrypted(l->unencrypted_ctx, handle);
		return;
	}
	struct bh_l2cap_chan *c = chan_new(l, li);
	if (!c) {
		conn_answer(l, lk, ident, 0, scid, CONN_NO_ROOM);
		return;
	}
	c->state = C_CONFIG;
	c->incoming = true;
	c->psm = psm;
	c->dcid = scid;
	c->peer_ident = ident;
	c->ops = s->ops;
	c->arg = s->arg;
	c->owe = true;
	c->rtx = l->now + BH_L2CAP_RTX_NS;
	c->limit = l->now + BH_L2CAP_SETUP_NS;
	conn_answer(l, lk, ident, c->scid, scid, CONN_OK);
}

static int refusal(uint16_t result)
{
	switch (result) {
	case CONN_NO_PSM:
		return BH_L2CAP_REFUSED_PSM;
	case CONN_SECURITY:
		return BH_L2CAP_REFUSED_SECURITY;
	case CONN_NO_ROOM:
		return BH_L2CAP_REFUSED_RESOURCES;
	}
	return BH_L2CAP_REFUSED;
}

static void conn_rsp(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t dcid = get16(d), scid = get16(d + 2), result = get16(d + 4);
	struct bh_l2cap_chan *c = by_ident(l, link_index(l, lk), ident);
	if (!c || BH_BOUND(BH_B_L2_RSP_STATE, c->state != C_CONN))
		return;
	if (result == CONN_PENDING) { // 6.2.2: the CIDs need not mean anything yet
		if (BH_BOUND(BH_B_L2_PENDING_MAX, c->limit == NEVER))
			c->limit = l->now + BH_L2CAP_ERTX_MAX_NS;
		c->rtx = l->now + BH_L2CAP_ERTX_NS;
		return;
	}
	if (result != CONN_OK) {
		finish(l, c, refusal(result));
		return;
	}
	if (BH_BOUND(BH_B_L2_RSP_SCID, scid != c->scid))
		return;
	if (BH_BOUND(BH_B_L2_RSP_DCID, dcid < CID_DYNAMIC) ||
	    BH_BOUND(BH_B_L2_RSP_DCID_USED, by_cid(l, c->link, dcid, true) != NULL)) {
		finish(l, c, BH_L2CAP_PROTOCOL); // no channel was made
		return;
	}
	c->dcid = dcid;
	if (c->closing) {
		disconnect(c, BH_L2CAP_LOCAL);
		return;
	}
	c->state = C_CONFIG;
	c->owe = true;
	c->rtx = l->now + BH_L2CAP_RTX_NS;
	c->limit = l->now + BH_L2CAP_SETUP_NS;
}

// ---- configuration (4.4, 4.5, 5, 7.1) ----
#define OPTS_MAX 32u // of the options a refusal names
struct options {
	bool rejected;
	uint16_t mtu; // 0: none given
	uint8_t unknown[OPTS_MAX], bad[OPTS_MAX];
	size_t n_unknown, n_bad;
};

// Adds an option to a list for the answer; with no room for its data, its name alone.
static void name_option(uint8_t *list, size_t *n, uint8_t type, const uint8_t *data, uint8_t len)
{
	if (BH_BOUND(BH_B_L2_OPT_NAME_DATA, len > OPTS_MAX - *n - 2 || OPTS_MAX - *n < 2))
		len = 0;
	if (OPTS_MAX - *n < 2u + len)
		return;
	list[*n] = type;
	list[*n + 1] = len;
	if (len)
		memcpy(list + *n + 2, data, len);
	*n += 2u + len;
}

// A known option of the wrong length.
static bool wrong(struct options *o, bool bad)
{
	o->rejected |= bad;
	return bad;
}

static void options_read(const uint8_t *p, size_t len, struct options *o)
{
	memset(o, 0, sizeof *o);
	for (size_t i = 0; i < len;) {
		if (BH_BOUND(BH_B_L2_OPT_HEAD, len - i < 2)) {
			o->rejected = true;
			return;
		}
		if (len - i < 2)
			return; // a mutated build may get here
		uint8_t type = p[i], n = p[i + 1];
		if (BH_BOUND(BH_B_L2_OPT_LEN, n > len - i - 2)) {
			o->rejected = true;
			return;
		}
		if (n > len - i - 2)
			return; // a mutated build may get here: never read past the packet
		const uint8_t *d = p + i + 2;
		i += 2u + n;
		switch (type) {
		case OPT_MTU: // 5.1
			if (wrong(o, BH_BOUND(BH_B_L2_OPT_MTU_LEN, n != 2)) || n < 2)
				break;
			if (BH_BOUND(BH_B_L2_OPT_MTU_MIN, get16(d) < MIN_MTU)) {
				const uint8_t least[2] = { MIN_MTU, 0 };
				name_option(o->bad, &o->n_bad, type, least, 2);
			} else {
				o->mtu = get16(d);
			}
			break;
		case OPT_FLUSH: // 5.2: theirs to choose
			wrong(o, BH_BOUND(BH_B_L2_OPT_FLUSH_LEN, n != 2));
			break;
		case OPT_QOS: // 5.3: best effort, or no traffic
			if (wrong(o, BH_BOUND(BH_B_L2_OPT_QOS_LEN, n != 22)) || n < 2)
				break;
			if (BH_BOUND(BH_B_L2_OPT_QOS, d[1] > 1)) {
				uint8_t q[22] = { 0 };
				memcpy(q, d, n < sizeof q ? n : sizeof q);
				q[1] = 1;
				name_option(o->bad, &o->n_bad, type, q, sizeof q);
			}
			break;
		case OPT_MODE: // 5.4: basic mode only
			if (wrong(o, BH_BOUND(BH_B_L2_OPT_MODE_LEN, n != 9)) || n < 1)
				break;
			if (BH_BOUND(BH_B_L2_OPT_MODE, d[0] != 0)) {
				const uint8_t basic[9] = { 0 };
				name_option(o->bad, &o->n_bad, type, basic, sizeof basic);
			}
			break;
		case OPT_FCS: // 5.5: says nothing in basic mode
			wrong(o, BH_BOUND(BH_B_L2_OPT_FCS_LEN, n != 1));
			break;
		case OPT_FLOW_SPEC: // 5.6: never offered
			if (BH_BOUND(BH_B_L2_OPT_FLOW, true))
				o->rejected = true;
			break;
		case OPT_WINDOW: // 5.7: ignored in basic mode
			wrong(o, BH_BOUND(BH_B_L2_OPT_WINDOW_LEN, n != 2));
			break;
		default: // 5: a hint may be ignored, anything else refuses the request
			if (!BH_BOUND(BH_B_L2_OPT_HINT, type & 0x80))
				name_option(o->unknown, &o->n_unknown, type, d, n);
		}
	}
}

static void conf_answer(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, uint16_t dcid, uint16_t flags,
			uint16_t result, const uint8_t *opts, size_t n)
{
	uint8_t d[6 + OPTS_MAX];
	put16(d, dcid);
	put16(d + 2, flags);
	put16(d + 4, result);
	if (n)
		memcpy(d + 6, opts, n);
	sig(l, lk, S_CONF_RSP, ident, d, 6 + n);
}

static void conf_req(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d, size_t len)
{
	uint16_t cid = get16(d);
	uint16_t more = BH_BOUND(BH_B_L2_CONF_MORE, get16(d + 2) & 1) ? 1 : 0;
	struct bh_l2cap_chan *c = by_cid(l, link_index(l, lk), cid, false);
	if (BH_BOUND(BH_B_L2_CONF_CID, !c || (c->state != C_CONFIG && c->state != C_OPEN)) || !c) {
		reject_cid(l, lk, ident, cid, 0);
		return;
	}
	if (c->state == C_CONFIG && c->ours_ok) // the other side is still at it
		c->rtx = l->now + BH_L2CAP_RTX_NS;
	struct options o;
	options_read(d + 4, len - 4, &o);
	uint16_t result = CONF_OK;
	const uint8_t *named = NULL;
	size_t n = 0;
	if (o.rejected) {
		result = CONF_REJECTED;
	} else if (o.n_unknown) {
		result = CONF_UNKNOWN;
		named = o.unknown;
		n = o.n_unknown;
	} else if (o.n_bad) {
		result = CONF_UNACCEPTABLE;
		named = o.bad;
		n = o.n_bad;
	}
	if (more) { // a piece: answered, and the whole judged at its end
		if (result != CONF_OK)
			c->cfg_bad = true;
		else if (o.mtu)
			c->cfg_mtu = o.mtu;
		conf_answer(l, lk, ident, c->dcid, more, result, named, n);
		return;
	}
	if (result == CONF_OK && BH_BOUND(BH_B_L2_CONF_BAD, c->cfg_bad))
		result = CONF_REJECTED;
	c->cfg_bad = false;
	if (result != CONF_OK) {
		c->cfg_mtu = 0;
		conf_answer(l, lk, ident, c->dcid, 0, result, named, n);
		if (BH_BOUND(BH_B_L2_CONF_TRIES, ++c->refused >= CONFIG_TRIES))
			disconnect(c, BH_L2CAP_CONFIG);
		return;
	}
	c->refused = 0;
	if (o.mtu || c->cfg_mtu)
		c->peer_mtu = o.mtu ? o.mtu : c->cfg_mtu;
	c->cfg_mtu = 0;
	c->mtu_out = BH_BOUND(BH_B_L2_CONF_MTU_CAP, c->peer_mtu > BH_L2CAP_MTU) ? BH_L2CAP_MTU : c->peer_mtu;
	uint8_t mtu[4] = { OPT_MTU, 2 };
	put16(mtu + 2, c->mtu_out);
	conf_answer(l, lk, ident, c->dcid, 0, CONF_OK, mtu, sizeof mtu);
	if (c->state == C_OPEN) { // 6.1.5: configured again, both ways
		c->state = C_CONFIG;
		c->reconfig = true;
		c->ours_ok = c->more = false;
		c->theirs_ok = true;
		c->owe = true;
		c->rtx = l->now + BH_L2CAP_RTX_NS;
		c->limit = l->now + BH_L2CAP_SETUP_NS;
		return;
	}
	c->theirs_ok = true;
	if (c->ours_ok)
		opened(l, c);
}

static void conf_rsp(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t cid = get16(d), flags = get16(d + 2), result = get16(d + 4);
	struct bh_l2cap_chan *c = by_cid(l, link_index(l, lk), cid, false);
	if (!c || BH_BOUND(BH_B_L2_CRSP_STATE, c->state != C_CONFIG || !awaiting(c)) ||
	    BH_BOUND(BH_B_L2_CRSP_IDENT, ident != c->ident))
		return;
	if (result == CONF_PENDING) {
		c->rtx = l->now + BH_L2CAP_ERTX_NS;
		return;
	}
	if (result != CONF_OK) { // we ask for nothing we could give up
		disconnect(c, BH_L2CAP_CONFIG);
		return;
	}
	c->rtx = l->now + BH_L2CAP_RTX_NS;
	if (BH_BOUND(BH_B_L2_CRSP_MORE, flags & 1)) { // 4.4: ask for the rest
		c->more = c->owe = true;
		return;
	}
	c->ours_ok = true;
	if (c->theirs_ok)
		opened(l, c);
}

// ---- ending (4.6, 4.7) ----
static void disc_req(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t ours = get16(d), theirs = get16(d + 2);
	struct bh_l2cap_chan *c = by_cid(l, link_index(l, lk), ours, false);
	if (BH_BOUND(BH_B_L2_DISC_CID, !c || c->state == C_CONN || c->state == C_DEAD) || !c) {
		reject_cid(l, lk, ident, ours, theirs);
		return;
	}
	if (BH_BOUND(BH_B_L2_DISC_SCID, theirs != c->dcid))
		return;
	sig_pair(l, lk, S_DISC_RSP, ident, ours, theirs);
	int ch = name_of(l, c);
	flush(l);
	if (find(l, ch))
		finish(l, c, BH_L2CAP_PEER);
}

static void disc_rsp(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t theirs = get16(d), ours = get16(d + 2);
	struct bh_l2cap_chan *c = by_cid(l, link_index(l, lk), ours, false);
	if (!c || BH_BOUND(BH_B_L2_DRSP_STATE, c->state != C_DISC || c->owe) ||
	    BH_BOUND(BH_B_L2_DRSP_IDENT, ident != c->ident) || BH_BOUND(BH_B_L2_DRSP_CID, theirs != c->dcid))
		return;
	finish(l, c, BH_L2CAP_LOCAL);
}

// 4.1: the other side would not take a request of ours.
static void rejected(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	struct bh_l2cap_chan *c = by_ident(l, link_index(l, lk), ident);
	if (!c)
		return;
	if (c->state == C_CONN)
		finish(l, c, BH_L2CAP_REFUSED);
	else if (c->state == C_DISC || BH_BOUND(BH_B_L2_REJ_CID, get16(d) == INVALID_CID))
		finish(l, c, BH_L2CAP_PROTOCOL); // it has no such channel
	else
		disconnect(c, BH_L2CAP_PROTOCOL);
}

// ---- the rest (4.8 to 4.11, 4.20) ----
static void info_req(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	uint16_t type = get16(d);
	uint8_t r[12] = { 0 };
	size_t n = 4;
	put16(r, type);
	if (type == 2) { // 4.12: fixed channels (bit 7), and no other feature
		r[4] = 0x80;
		n = 8;
	} else if (type == 3) { // 4.13: the signaling channel
		r[4] = 0x02;
		n = 12;
	} else {
		put16(r + 2, 1); // not supported
	}
	sig(l, lk, S_INFO_RSP, ident, r, n);
}

// 4.20: the field ranges are those of LE_Connection_Update (Vol 4 Part E 7.8.18), and the
// timeout must be more than twice the longest silence (Vol 6 Part B 4.5.2).
static bool parameters_ok(unsigned min, unsigned max, unsigned latency, unsigned timeout)
{
	return !BH_BOUND(BH_B_L2_PARAM_MIN, min < 6) && !BH_BOUND(BH_B_L2_PARAM_MAX, max > 3200) &&
	       !BH_BOUND(BH_B_L2_PARAM_ORDER, min > max) && !BH_BOUND(BH_B_L2_PARAM_LATENCY, latency > 499) &&
	       !BH_BOUND(BH_B_L2_PARAM_TIMEOUT_MIN, timeout < 10) &&
	       !BH_BOUND(BH_B_L2_PARAM_TIMEOUT_MAX, timeout > 3200) &&
	       // interval in 1.25 ms, timeout in 10 ms
	       !BH_BOUND(BH_B_L2_PARAM_SILENCE, (latency + 1) * max >= timeout * 4);
}

static void param_req(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t ident, const uint8_t *d)
{
	if (BH_BOUND(BH_B_L2_PARAM_ROLE, !lk->central)) { // only a central takes these
		reject(l, lk, ident, NOT_UNDERSTOOD);
		return;
	}
	uint16_t min = get16(d), max = get16(d + 2), latency = get16(d + 4), timeout = get16(d + 6);
	bool ok = parameters_ok(min, max, latency, timeout) &&
		  !BH_BOUND(BH_B_L2_PARAM_SENT,
			    bh_link_update_le(l->links, lk->handle, min, max, latency, timeout) != 0);
	uint8_t r[2];
	put16(r, ok ? 0 : 1);
	sig(l, lk, S_PARAM_RSP, ident, r, sizeof r);
}

// ---- signaling frames ----
// Data lengths: exactly `len`, or at least.
static const struct {
	uint8_t code, len;
	bool exact, request, classic, le;
} commands[] = {
	{ S_REJECT, 2, false, false, true, true },   { S_CONN_REQ, 4, true, true, true, false },
	{ S_CONN_RSP, 8, true, false, true, false }, { S_CONF_REQ, 4, false, true, true, false },
	{ S_CONF_RSP, 6, false, false, true, false }, { S_DISC_REQ, 4, true, true, true, true },
	{ S_DISC_RSP, 4, true, false, true, true },  { S_ECHO_REQ, 0, false, true, true, false },
	{ S_ECHO_RSP, 0, false, false, true, false }, { S_INFO_REQ, 2, true, true, true, false },
	{ S_INFO_RSP, 4, false, false, true, false }, { S_PARAM_REQ, 8, true, true, false, true },
	{ S_PARAM_RSP, 2, true, false, false, true },
};

// 4.1: answers are never answered, known or not.
static bool is_answer(uint8_t code)
{
	switch (code) {
	case S_REJECT:
	case S_CONN_RSP:
	case S_CONF_RSP:
	case S_DISC_RSP:
	case S_ECHO_RSP:
	case S_INFO_RSP:
	case S_PARAM_RSP:
	case S_LE_CREDIT_RSP:
	case S_CREDIT_IND:
	case S_CREDIT_RSP:
	case S_RECONFIGURE_RSP:
		return true;
	}
	return false;
}

static void command(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t code, uint8_t ident, const uint8_t *d,
		    size_t len)
{
	if (BH_BOUND(BH_B_L2_IDENT_ZERO, ident == 0)) {
		l->st.bad_signals++;
		return;
	}
	unsigned i = 0;
	while (i < sizeof commands / sizeof *commands && commands[i].code != code)
		i++;
	if (i == sizeof commands / sizeof *commands ||
	    BH_BOUND(BH_B_L2_SIG_CHANNEL, !(lk->le ? commands[i].le : commands[i].classic))) {
		if (!BH_BOUND(BH_B_L2_SIG_ANSWER, is_answer(code)))
			reject(l, lk, ident, NOT_UNDERSTOOD);
		return;
	}
	if (BH_BOUND(BH_B_L2_SIG_LEN, commands[i].exact ? len != commands[i].len : len < commands[i].len) ||
	    len < commands[i].len) {
		l->st.bad_signals++;
		if (commands[i].request)
			reject(l, lk, ident, NOT_UNDERSTOOD);
		return;
	}
	if (commands[i].request && BH_BOUND(BH_B_L2_SIG_ROOM, lk->sq_n >= BH_L2CAP_SIG_QUEUE)) {
		l->st.sig_full++; // its answer could not be kept: as if it never came
		return;
	}
	switch (code) {
	case S_REJECT:
		rejected(l, lk, ident, d);
		break;
	case S_CONN_REQ:
		conn_req(l, lk, ident, d);
		break;
	case S_CONN_RSP:
		conn_rsp(l, lk, ident, d);
		break;
	case S_CONF_REQ:
		conf_req(l, lk, ident, d, len);
		break;
	case S_CONF_RSP:
		conf_rsp(l, lk, ident, d);
		break;
	case S_DISC_REQ:
		disc_req(l, lk, ident, d);
		break;
	case S_DISC_RSP:
		disc_rsp(l, lk, ident, d);
		break;
	case S_ECHO_REQ: // 4.9: the data need not come back
		sig(l, lk, S_ECHO_RSP, ident, d, BH_BOUND(BH_B_L2_ECHO_LEN, len > BH_L2CAP_SIG_MAX - 4) ? 0 : len);
		break;
	case S_INFO_REQ:
		info_req(l, lk, ident, d);
		break;
	case S_PARAM_REQ:
		param_req(l, lk, ident, d);
		break;
	}
}

// A C-frame (4): several commands on a classic link, one on LE.
static void signals(struct bh_l2cap *l, struct bh_l2cap_link *lk, const uint8_t *p, size_t len)
{
	uint16_t serial = lk->serial;
	if (lk->le && len >= 4 && BH_BOUND(BH_B_L2_SIG_ONE, len > 4u + get16(p + 2))) {
		l->st.bad_signals++;
		return;
	}
	for (size_t at = 0; at < len;) {
		if (BH_BOUND(BH_B_L2_SIG_SCRAP, len - at < 4)) {
			l->st.bad_signals++;
			return;
		}
		if (len - at < 4)
			return;
		uint8_t code = p[at], ident = p[at + 1];
		size_t n = get16(p + at + 2), left = len - at - 4;
		if (BH_BOUND(BH_B_L2_SIG_OVER, n > left)) {
			l->st.bad_signals++;
			if (ident && !is_answer(code))
				reject(l, lk, ident, NOT_UNDERSTOOD);
			return;
		}
		if (n > left)
			n = left; // a mutated build may get here
		command(l, lk, code, ident, p + at + 4, n);
		// A callback may have taken the link down.
		if (lk->state != LINK_UP || lk->serial != serial)
			return;
		flush(l);
		if (lk->state != LINK_UP || lk->serial != serial)
			return;
		at += 4 + n;
	}
}

// ---- receiving ----
static void deliver(struct bh_l2cap *l, struct bh_l2cap_link *lk)
{
	size_t len = get16(lk->rx);
	uint16_t cid = get16(lk->rx + 2);
	const uint8_t *p = lk->rx + 4;
	if (cid == sig_cid(lk)) {
		signals(l, lk, p, len);
		return;
	}
	unsigned li = link_index(l, lk);
	for (unsigned i = 0; i < CHANNELS; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state == C_FREE || c->link != li || c->scid != cid)
			continue;
		// While configured again, data still arrives (6.1.4).
		if (BH_BOUND(BH_B_L2_RX_STATE, c->state != C_OPEN && !(c->state == C_CONFIG && c->reconfig)))
			return;
		if (c->ops && c->ops->rx)
			c->ops->rx(c->arg, name_of(l, c), p, len);
		return;
	}
	l->st.unknown_cid++;
}

static void dropped(struct bh_l2cap *l, struct bh_l2cap_link *lk, uint8_t rest)
{
	l->st.dropped_frames++;
	lk->rx_state = rest;
}

void bh_l2cap_acl(struct bh_l2cap *l, uint16_t handle, bool first, const uint8_t *d, size_t len, uint64_t now)
{
	l->now = now;
	struct bh_l2cap_link *lk = link_by_handle(l, handle);
	if (!lk)
		return;
	if (first) {
		if (BH_BOUND(BH_B_L2_RX_INSIDE, lk->rx_state == RX_FRAME || lk->rx_state == RX_LONG))
			dropped(l, lk, RX_IDLE);
		lk->rx_state = RX_FRAME;
		lk->got = 0;
	} else if (BH_BOUND(BH_B_L2_RX_STRAY, lk->rx_state == RX_IDLE)) {
		l->st.dropped_frames++;
		return;
	}
	if (lk->rx_state == RX_SKIP || lk->rx_state == RX_IDLE)
		return;
	// the header, which may come a byte at a time (7.2.2)
	while (lk->got < 4 && len) {
		lk->rx[lk->got++] = *d++;
		len--;
	}
	if (lk->got < 4)
		return;
	size_t all = 4u + get16(lk->rx);
	if (lk->rx_state == RX_FRAME && BH_BOUND(BH_B_L2_RX_LONG, all > 4 + BH_L2CAP_MTU)) {
		l->st.dropped_frames++;
		// A signaling frame gets a Command Reject, which names its first command.
		lk->rx_state = get16(lk->rx + 2) == sig_cid(lk) ? RX_LONG : RX_SKIP;
		if (lk->rx_state == RX_SKIP)
			return;
	}
	if (lk->rx_state == RX_LONG) {
		while (lk->got < 6 && len) {
			lk->rx[lk->got++] = *d++;
			len--;
		}
		if (lk->got < 6)
			return;
		lk->rx_state = RX_SKIP;
		uint8_t code = lk->rx[4], ident = lk->rx[5], mtu[4];
		put16(mtu, MTU_EXCEEDED);
		put16(mtu + 2, BH_L2CAP_MTU);
		if (ident && !BH_BOUND(BH_B_L2_RX_LONG_ANSWER, is_answer(code))) {
			sig(l, lk, S_REJECT, ident, mtu, sizeof mtu);
			flush(l);
		}
		return;
	}
	if (BH_BOUND(BH_B_L2_RX_OVER, lk->got + len > all)) {
		dropped(l, lk, RX_IDLE);
		return;
	}
	if (lk->got + len > sizeof lk->rx)
		return; // a mutated build may get here
	if (len)
		memcpy(lk->rx + lk->got, d, len);
	lk->got = (uint16_t)(lk->got + len);
	if (lk->got < all)
		return;
	lk->rx_state = RX_IDLE;
	uint16_t serial = lk->serial, got = lk->got;
	deliver(l, lk);
	// it may have held keys
	if (lk->serial == serial)
		bh_wipe(lk->rx, got);
	flush(l);
}

// ---- links ----
void bh_l2cap_link_up(struct bh_l2cap *l, const struct bh_link *link, uint64_t now)
{
	l->now = now;
	if (BH_BOUND(BH_B_L2_LINK_DUP, link_by_handle(l, link->handle) != NULL))
		return;
	struct bh_l2cap_link *lk = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX && !lk; i++)
		if (l->link[i].state == LINK_FREE)
			lk = &l->link[i];
	if (BH_BOUND(BH_B_L2_LINK_FULL, !lk))
		return;
	memset(lk, 0, sizeof *lk);
	lk->state = LINK_UP;
	lk->handle = link->handle;
	lk->le = link->kind == BH_LE;
	lk->central = link->outgoing;
	lk->serial = ++l->serial;
	if (!lk->le)
		return;
	unsigned li = link_index(l, lk);
	int ch[BH_L2CAP_FIXED];
	unsigned n = 0;
	for (unsigned i = 0; i < BH_L2CAP_SERVERS + BH_L2CAP_FIXED && n < BH_L2CAP_FIXED; i++) {
		const struct bh_l2cap_server *s = &l->servers[i];
		if (!s->used || !s->fixed)
			continue;
		struct bh_l2cap_chan *c = &l->chan[BH_CHANNELS_MAX + li * BH_L2CAP_FIXED + n];
		chan_take(l, c, li);
		c->state = C_OPEN;
		c->scid = c->dcid = s->psm;
		c->mtu_out = BH_L2CAP_MTU;
		c->ops = s->ops;
		c->arg = s->arg;
		ch[n++] = name_of(l, c);
	}
	for (unsigned i = 0; i < n; i++) { // after all of them exist
		struct bh_l2cap_chan *c = find(l, ch[i]);
		if (!c)
			continue;
		c->told = true; // closed() is owed only from here on
		if (c->ops && c->ops->open)
			c->ops->open(c->arg, ch[i], c->mtu_out);
	}
}

void bh_l2cap_link_down(struct bh_l2cap *l, uint16_t handle, uint64_t now)
{
	l->now = now;
	struct bh_l2cap_link *lk = link_by_handle(l, handle);
	if (!lk)
		return;
	unsigned li = link_index(l, lk);
	lk->state = LINK_GOING; // nothing new for it, and its slot not yet free
	for (unsigned i = 0; i < CHANNELS; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state != C_FREE && c->link == li) {
			c->reason = 0;
			finish(l, c, BH_L2CAP_LINK);
		}
	}
	bh_wipe(lk, sizeof *lk); // also: LINK_FREE
}

// ---- the user ----
void bh_l2cap_init(struct bh_l2cap *l, struct bh_hci *hci, struct bh_links *links)
{
	memset(l, 0, sizeof *l);
	l->hci = hci;
	l->links = links;
}

static int serve(struct bh_l2cap *l, uint16_t psm, bool fixed, bool need_encryption, const struct bh_chan_ops *ops,
		 void *arg)
{
	for (unsigned i = 0; i < BH_L2CAP_SERVERS + BH_L2CAP_FIXED; i++) {
		struct bh_l2cap_server *s = &l->servers[i];
		if (s->used)
			continue;
		*s = (struct bh_l2cap_server){ .psm = psm, .used = true, .fixed = fixed,
					       .need_encryption = need_encryption, .ops = ops, .arg = arg };
		return 0;
	}
	return -BH_E_NOBUFS;
}

int bh_l2cap_fixed(struct bh_l2cap *l, uint16_t cid, const struct bh_chan_ops *ops, void *arg)
{
	if (BH_BOUND(BH_B_L2_FIXED_CID, cid != BH_CID_ATT && cid != BH_CID_SMP))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_L2_FIXED_DUP, server(l, cid, true) != NULL))
		return -BH_E_EXIST;
	return serve(l, cid, true, false, ops, arg);
}

void bh_l2cap_on_unencrypted(struct bh_l2cap *l, void (*told)(void *ctx, uint16_t handle), void *ctx)
{
	l->unencrypted = told;
	l->unencrypted_ctx = ctx;
}

int bh_l2cap_listen(struct bh_l2cap *l, uint16_t psm, bool need_encryption, const struct bh_chan_ops *ops, void *arg)
{
	if (BH_BOUND(BH_B_L2_LISTEN_PSM, !psm_valid(psm)))
		return -BH_E_INVAL;
	if (BH_BOUND(BH_B_L2_LISTEN_DUP, server(l, psm, false) != NULL))
		return -BH_E_EXIST;
	unsigned n = 0;
	for (unsigned i = 0; i < BH_L2CAP_SERVERS + BH_L2CAP_FIXED; i++)
		n += l->servers[i].used && !l->servers[i].fixed;
	if (BH_BOUND(BH_B_L2_LISTEN_FULL, n >= BH_L2CAP_SERVERS))
		return -BH_E_NOBUFS;
	return serve(l, psm, false, need_encryption, ops, arg);
}

int bh_l2cap_connect(struct bh_l2cap *l, uint16_t handle, uint16_t psm, const struct bh_chan_ops *ops, void *arg)
{
	struct bh_l2cap_link *lk = link_by_handle(l, handle);
	if (!lk)
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_L2_CONNECT_LE, lk->le) || BH_BOUND(BH_B_L2_CONNECT_PSM, !psm_valid(psm)) ||
	    BH_BOUND(BH_B_L2_CONNECT_CLEAR, psm != BH_PSM_SDP && !encrypted(l, lk)))
		return -BH_E_INVAL;
	struct bh_l2cap_chan *c = chan_new(l, link_index(l, lk));
	if (!c)
		return -BH_E_NOBUFS;
	c->state = C_CONN;
	c->psm = psm;
	c->ops = ops;
	c->arg = arg;
	c->told = c->owe = true;
	c->rtx = 0; // from the next tick
	int ch = name_of(l, c);
	flush(l);
	return ch;
}

int bh_l2cap_send(struct bh_l2cap *l, int ch, const void *data, size_t len)
{
	struct bh_l2cap_chan *c = find(l, ch);
	if (!c)
		return -BH_E_NOENT;
	const struct bh_l2cap_link *lk = &l->link[c->link];
	if (!(c->state == C_CONFIG && c->reconfig)) { // 7.1: held back while configured again
		if (BH_BOUND(BH_B_L2_SEND_STATE, c->state != C_OPEN))
			return -BH_E_PIPE;
		if (BH_BOUND(BH_B_L2_SEND_MTU, len > c->mtu_out) || len > BH_L2CAP_MTU)
			return -BH_E_INVAL;
		// Answers that wait go first.
		if (!BH_BOUND(BH_B_L2_SEND_ORDER, lk->sq_n)) {
			int rc = frame(l, lk->handle, c->dcid, data, len);
			if (rc != -BH_E_AGAIN)
				return rc == 0 ? 0 : -BH_E_PIPE;
		}
	}
	if (len > BH_L2CAP_MTU)
		return -BH_E_INVAL;
	if (c->ops && c->ops->writable) {
		c->want_write = true;
		c->blocked_len = (uint16_t)len;
	}
	return -BH_E_AGAIN;
}

void bh_l2cap_close(struct bh_l2cap *l, int ch)
{
	struct bh_l2cap_chan *c = find(l, ch);
	if (!c || BH_BOUND(BH_B_L2_CLOSE_FIXED, c >= l->chan + BH_CHANNELS_MAX))
		return;
	c->closing = true;
	c->want_write = false;
	if (c->state == C_CONN) {
		c->reason = BH_L2CAP_LOCAL;
		// Never sent: nothing to take back. Else the answer is waited for.
		if (BH_BOUND(BH_B_L2_CLOSE_UNSENT, c->owe)) {
			c->owe = false;
			c->state = C_DEAD;
		}
	} else if (c->state == C_CONFIG || c->state == C_OPEN) {
		disconnect(c, BH_L2CAP_LOCAL);
		flush(l);
	}
}

int bh_l2cap_handle(const struct bh_l2cap *l, int ch)
{
	const struct bh_l2cap_chan *c = find(l, ch);
	return c ? l->link[c->link].handle : -BH_E_NOENT;
}

uint16_t bh_l2cap_mtu(const struct bh_l2cap *l, int ch)
{
	const struct bh_l2cap_chan *c = find(l, ch);
	return c ? c->mtu_out : 0;
}

// ---- time, and room to send ----
// No answer in time (6.2): the channel goes without waiting for the other side.
static void expired(struct bh_l2cap *l, struct bh_l2cap_chan *c)
{
	if (c->state == C_CONFIG || c->state == C_OPEN) { // tell it, if there is room
		struct bh_l2cap_link *lk = &l->link[c->link];
		sig_pair(l, lk, S_DISC_REQ, new_ident(l, lk), c->dcid, c->scid);
	}
	finish(l, c, BH_L2CAP_TIMEOUT);
}

static bool can_write(const struct bh_l2cap *l, const struct bh_l2cap_chan *c)
{
	const struct bh_l2cap_link *lk = &l->link[c->link];
	return c->state == C_OPEN && c->want_write && !lk->sq_n &&
	       bh_hci_acl_room(l->hci, lk->handle, 4u + c->blocked_len);
}

void bh_l2cap_tick(struct bh_l2cap *l, uint64_t now)
{
	l->now = now;
	for (unsigned i = 0; i < CHANNELS; i++) {
		struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state == C_FREE)
			continue;
		if (c->state == C_DEAD) {
			finish(l, c, BH_L2CAP_LOCAL);
			continue;
		}
		if (c->rtx == 0)
			c->rtx = now + BH_L2CAP_RTX_NS;
		if (BH_BOUND(BH_B_L2_RTX, now >= c->rtx) || BH_BOUND(BH_B_L2_LIMIT, now >= c->limit))
			expired(l, c);
	}
	flush(l);
	// each at most once a tick, and not always the same one first
	unsigned first = l->turn++ % CHANNELS;
	for (unsigned k = 0; k < CHANNELS; k++) {
		struct bh_l2cap_chan *c = &l->chan[(first + k) % CHANNELS];
		if (c->state == C_FREE || !can_write(l, c))
			continue;
		c->want_write = false;
		c->ops->writable(c->arg, name_of(l, c));
	}
}

uint64_t bh_l2cap_next(const struct bh_l2cap *l)
{
	uint64_t next = NEVER;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_l2cap_link *lk = &l->link[i];
		if (lk->state == LINK_UP && lk->sq_n &&
		    bh_hci_acl_room(l->hci, lk->handle, 4u + lk->sq[lk->sq_head].len))
			return l->now;
	}
	for (unsigned i = 0; i < CHANNELS; i++) {
		const struct bh_l2cap_chan *c = &l->chan[i];
		if (c->state == C_FREE)
			continue;
		if (c->state == C_DEAD || c->rtx == 0 || can_write(l, c))
			return l->now;
		if (c->owe) {
			const struct bh_l2cap_link *lk = &l->link[c->link];
			uint8_t code, d[8];
			size_t n = request(c, &code, d);
			if (!lk->sq_n && bh_hci_acl_room(l->hci, lk->handle, 8 + n))
				return l->now;
		}
		if (c->rtx < next)
			next = c->rtx;
		if (c->limit < next)
			next = c->limit;
	}
	return next;
}
