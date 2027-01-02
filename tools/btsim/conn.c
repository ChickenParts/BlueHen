// Connections, classic and LE, to scripted peers and to other controllers, and the
// data on them. Section numbers are Core 6.0 Vol 4 Part E; the order of events is that
// of Vol 2 Part F 3 and Vol 6 Part D.
#include "int.h"

#define OP_ROLE_CHANGE 0x12 // event, 7.7.18

struct btsim_conn *btsim_conn_find(struct btsim *s, uint16_t handle)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++)
		if (s->conn[c].used && s->conn[c].handle == handle)
			return &s->conn[c];
	return NULL;
}

struct btsim_conn *btsim_conn_of(struct btsim *s, const struct btsim_link *l)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++)
		if (s->conn[c].used && s->conn[c].link == l)
			return &s->conn[c];
	return NULL;
}

static struct btsim_conn *conn_new(struct btsim *s)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++) {
		if (s->conn[c].used)
			continue;
		while (btsim_conn_find(s, s->next_handle))
			s->next_handle++;
		s->conn[c] = (struct btsim_conn){ .used = true, .handle = s->next_handle };
		s->next_handle = (uint16_t)(s->next_handle >= 0x0EFF ? 0x0040 : s->next_handle + 1); // 5.4.2
		return &s->conn[c];
	}
	return NULL;
}

static bool conn_room(const struct btsim *s)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++)
		if (!s->conn[c].used)
			return true;
	return false;
}

// This end lets go; the link is forgotten when both have.
static void conn_free(struct btsim_conn *c)
{
	struct btsim_link *l = c->link;
	if (l) {
		l->end[c->side] = NULL;
		if (!l->end[0] && !l->end[1])
			l->state = LK_FREE;
	}
	memset(c, 0, sizeof *c);
}

static void disconnected(struct btsim *s, uint16_t handle, uint8_t reason) // 7.7.5
{
	uint8_t m[4] = { ST_OK, (uint8_t)handle, (uint8_t)(handle >> 8), reason };
	btsim_evt(s, BH_EV_DISCONNECTION_COMPLETE, m, sizeof m);
}

void btsim_conn_end(struct btsim *s, struct btsim_conn *c, uint8_t reason)
{
	uint16_t handle = c->handle;
	conn_free(c);
	disconnected(s, handle, reason);
}

// Gone without a word, as after HCI_Reset: the others find out by the supervision timeout.
void btsim_leave(struct btsim *s)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++) {
		struct btsim_link *l = s->conn[c].used ? s->conn[c].link : NULL;
		if (l && !l->lost_at && s->air)
			l->lost_at = s->air->now + l->supervision;
		if (s->conn[c].used)
			conn_free(&s->conn[c]);
	}
	for (unsigned i = 0; s->air && i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &s->air->link[i];
		if (l->state == LK_PAGING && (l->end[0] == s || l->end[1] == s))
			l->state = LK_FREE;
	}
}

// ---- classic connections ----
// 7.7.3: status, handle, address, link type ACL, encryption off. To `to`, from `from`.
static void cc_event(uint8_t m[11], uint8_t status, uint16_t handle, const uint8_t addr[6])
{
	m[0] = status;
	put16(m + 1, handle);
	memcpy(m + 3, addr, 6);
	m[9] = 1;
	m[10] = 0;
}

static void connect_failed(struct btsim *s, uint8_t status, const uint8_t addr[6])
{
	uint8_t m[11];
	cc_event(m, status, 0, addr);
	btsim_evt(s, BH_EV_CONNECTION_COMPLETE, m, sizeof m);
}

static int scripted_classic(const struct btsim *s, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (s->cfg.peers[i].classic && memcmp(s->cfg.peers[i].addr, addr, 6) == 0)
			return (int)i;
	return -1;
}

static struct btsim_conn *classic_to(struct btsim *s, const uint8_t addr[6])
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++) {
		struct btsim_conn *x = &s->conn[c];
		if (!x->used || x->le)
			continue;
		if (!x->link) {
			if (memcmp(s->cfg.peers[x->peer].addr, addr, 6) == 0)
				return x;
		} else {
			const struct btsim *o = x->link->end[!x->side];
			if (o && memcmp(o->cfg.addr, addr, 6) == 0)
				return x;
		}
	}
	return NULL;
}

// 7.1.5: address, packet types, repetition mode, reserved, clock offset, role switch.
static void create_classic(struct btsim *s, uint16_t op, const uint8_t *a)
{
	if (BH_BOUND(BH_B_SIM_PAGE_BUSY, s->page.pending)) {
		btsim_cs(s, op, ST_DISALLOWED);
		return;
	}
	if (BH_BOUND(BH_B_SIM_PAGE_EXISTS, classic_to(s, a) != NULL)) {
		btsim_cs(s, op, ST_CONN_EXISTS);
		return;
	}
	btsim_cs(s, op, ST_OK);
	s->page.pending = true;
	s->page.asked = false;
	s->page.switch_ok = a[12] != 0;
	memcpy(s->page.addr, a, 6);
	s->page.at = s->now + NAME_DELAY;
	s->page.timeout = s->now + PAGE_TIMEOUT;
}

static void page_tick(struct btsim *s)
{
	if (!s->page.pending || s->now < s->page.at)
		return;
	int pi = scripted_classic(s, s->page.addr);
	if (!s->page.asked && pi >= 0) {
		struct btsim_conn *c = conn_new(s);
		s->page.pending = false;
		if (BH_BOUND(BH_B_SIM_PAGE_SLOTS, !c)) {
			connect_failed(s, ST_CONN_LIMIT, s->page.addr);
			return;
		}
		if (!c)
			return;
		c->central = true;
		c->peer = (uint8_t)pi;
		uint8_t m[11];
		cc_event(m, ST_OK, c->handle, s->page.addr);
		btsim_evt(s, BH_EV_CONNECTION_COMPLETE, m, sizeof m);
		return;
	}
	for (unsigned i = 0; !s->page.asked && s->air && i < s->air->n; i++) {
		struct btsim *o = btsim_other(s, i);
		if (!o || !(o->scan_enable & 2u) || memcmp(o->cfg.addr, s->page.addr, 6))
			continue;
		struct btsim_link *l = btsim_link_new(s->air);
		if (!l)
			break;
		l->state = LK_PAGING;
		l->end[0] = s;
		l->end[1] = o;
		l->switch_ok = s->page.switch_ok;
		l->deadline = s->now + ACCEPT_TIMEOUT;
		l->supervision = SUPERVISION;
		uint8_t m[10]; // 7.7.4: address, class of device, link type ACL
		memcpy(m, s->cfg.addr, 6);
		memcpy(m + 6, s->class_of_dev, 3);
		m[9] = 1;
		btsim_post(o, s, l->id, M_EVENT, BH_EV_CONNECTION_REQUEST, m, sizeof m, s->now + BTSIM_AIR_DELAY_NS);
		s->page.asked = true;
		s->page.link = l->id;
		s->page.timeout = s->now + ACCEPT_TIMEOUT + 100 * MS; // the answer may be lost
	}
	if (s->now >= s->page.timeout) {
		struct btsim_link *l = s->page.asked ? btsim_link_by_id(s->air, s->page.link) : NULL;
		if (l && l->state == LK_PAGING)
			l->state = LK_FREE;
		s->page.pending = false;
		connect_failed(s, ST_PAGE_TIMEOUT, s->page.addr);
		return;
	}
	s->page.at = s->air && !s->page.asked ? s->now + AIR_POLL : s->page.timeout;
}

static void create_cancel(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.7
{
	if (BH_BOUND(BH_B_SIM_PAGE_CANCEL, !s->page.pending || memcmp(s->page.addr, a, 6))) {
		btsim_cc(s, op, classic_to(s, a) ? ST_CONN_EXISTS : ST_UNKNOWN_CONN, a, 6);
		return;
	}
	struct btsim_link *l = s->page.asked ? btsim_link_by_id(s->air, s->page.link) : NULL;
	if (l && l->state == LK_PAGING) { // the other end heard of it: it hears that it is off
		uint8_t m[11];
		cc_event(m, ST_USER_TERMINATED, 0, s->cfg.addr);
		btsim_post(l->end[1], s, 0, M_EVENT, BH_EV_CONNECTION_COMPLETE, m, sizeof m, s->now + BTSIM_AIR_DELAY_NS);
		l->state = LK_FREE;
	}
	s->page.pending = false;
	btsim_cc(s, op, ST_OK, a, 6);
	connect_failed(s, ST_UNKNOWN_CONN, a);
}

// The link on which `s` is being asked for a connection by `addr`.
static struct btsim_link *asking(struct btsim *s, const uint8_t addr[6])
{
	for (unsigned i = 0; s->air && i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &s->air->link[i];
		if (l->state == LK_PAGING && l->end[1] == s && !memcmp(l->end[0]->cfg.addr, addr, 6))
			return l;
	}
	return NULL;
}

// A connection that was not made: both ends are told.
static void page_refused(struct btsim_link *l, uint8_t status)
{
	struct btsim *a = l->end[0], *b = l->end[1];
	uint8_t m[11];
	cc_event(m, status, 0, b->cfg.addr);
	if (btsim_reach(a, b->air_index)) { // out of range, the caller's page times out
		btsim_post(a, b, 0, M_EVENT, BH_EV_CONNECTION_COMPLETE, m, sizeof m, b->now + BTSIM_AIR_DELAY_NS);
		a->page.pending = false;
	}
	l->state = LK_FREE;
	connect_failed(b, status, a->cfg.addr);
}

static void role_change(uint8_t m[8], const uint8_t addr[6], uint8_t role)
{
	m[0] = ST_OK;
	memcpy(m + 1, addr, 6);
	m[7] = role;
}

static void accept_connection(struct btsim *b, uint16_t op, const uint8_t *a) // 7.1.8: address, role
{
	struct btsim_link *l = asking(b, a);
	if (BH_BOUND(BH_B_SIM_ACCEPT_UNASKED, !l)) {
		btsim_cs(b, op, ST_UNKNOWN_CONN);
		return;
	}
	if (!l)
		return;
	btsim_cs(b, op, ST_OK);
	struct btsim *c = l->end[0]; // who called
	uint8_t m[11];
	if (!btsim_reach(b, c->air_index)) { // nobody hears the answer
		l->state = LK_FREE;
		connect_failed(b, ST_CONN_TIMEOUT, a);
		return;
	}
	if (BH_BOUND(BH_B_SIM_ACCEPT_SLOTS, !conn_room(b) || !conn_room(c))) {
		page_refused(l, ST_CONN_LIMIT);
		return;
	}
	struct btsim_conn *bc = conn_new(b), *cc = conn_new(c);
	if (!bc || !cc)
		return;
	bool swap = a[6] == 0 && l->switch_ok; // the one who answers asks to be central
	l->state = LK_UP;
	l->deadline = 0;
	bc->link = cc->link = l;
	bc->side = 1;
	bc->central = swap;
	cc->central = !swap;
	c->page.pending = false;
	uint64_t at = b->now + BTSIM_AIR_DELAY_NS;
	if (swap) { // Vol 2 Part F 3.1: the roles change before the connection is reported
		uint8_t r[8];
		role_change(r, b->cfg.addr, 1);
		btsim_post(c, b, l->id, M_EVENT, OP_ROLE_CHANGE, r, sizeof r, at);
		role_change(r, c->cfg.addr, 0);
		btsim_evt(b, OP_ROLE_CHANGE, r, sizeof r);
	}
	cc_event(m, ST_OK, cc->handle, b->cfg.addr);
	btsim_post(c, b, l->id, M_EVENT, BH_EV_CONNECTION_COMPLETE, m, sizeof m, at);
	cc_event(m, ST_OK, bc->handle, c->cfg.addr);
	btsim_evt(b, BH_EV_CONNECTION_COMPLETE, m, sizeof m);
}

static void reject(struct btsim *s, uint16_t op, const uint8_t *a) // 7.1.9: address, reason
{
	struct btsim_link *l = asking(s, a);
	if (BH_BOUND(BH_B_SIM_REJECT_REASON, a[6] < 0x0D || a[6] > 0x0F)) {
		btsim_cs(s, op, ST_INVALID);
		return;
	}
	if (BH_BOUND(BH_B_SIM_REJECT_UNASKED, !l)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	if (!l)
		return;
	btsim_cs(s, op, ST_OK);
	page_refused(l, a[6]);
}

// ---- LE connections ----
// 7.7.65.1: status, handle, role, peer address type and address, interval, latency,
// timeout, clock accuracy. The connection gets what was asked for.
static void le_complete(uint8_t m[18], uint8_t status, uint16_t handle, uint8_t role, uint8_t type,
			const uint8_t *addr, const uint8_t *req)
{
	memset(m, 0, 18);
	m[0] = status;
	put16(m + 1, handle);
	m[3] = role;
	m[4] = type;
	if (addr)
		memcpy(m + 5, addr, 6);
	if (req) {
		memcpy(m + 11, req + 13, 2);
		memcpy(m + 13, req + 17, 2);
		memcpy(m + 15, req + 19, 2);
	}
}

static bool in_accept(const struct btsim *s, uint8_t type, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->n_accept; i++)
		if (s->accept[i][0] == type && memcmp(s->accept[i] + 1, addr, 6) == 0)
			return true;
	return false;
}

// Whether the request `a` (7.8.12) is for this address.
static bool wanted(const struct btsim *s, const uint8_t *a, bool random, const uint8_t addr[6])
{
	if (a[4] == 1) // initiator filter policy: the accept list names the peers
		return in_accept(s, random, addr);
	return (a[5] & 1u) == random && memcmp(a + 6, addr, 6) == 0;
}

static void le_connect_scripted(struct btsim *s, const uint8_t *a, unsigned pi)
{
	const struct btsim_peer *p = &s->cfg.peers[pi];
	struct btsim_conn *c = conn_new(s);
	uint8_t m[18];
	s->creating.pending = false;
	if (BH_BOUND(BH_B_SIM_CONN_SLOTS, !c)) {
		le_complete(m, ST_LIMITED_RES, 0, 0, p->random, p->addr, NULL);
	} else if (c) {
		c->le = c->central = true;
		c->peer = (uint8_t)pi;
		le_complete(m, ST_OK, c->handle, 0, p->random, p->addr, a);
	} else {
		return;
	}
	btsim_le_evt(s, BH_LE_EV_CONNECTION_COMPLETE, m, sizeof m);
}

static bool le_connected(const struct btsim *s, const struct btsim *o)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++) {
		const struct btsim_conn *x = &s->conn[c];
		if (x->used && x->le && x->link && x->link->end[!x->side] == o)
			return true;
	}
	return false;
}

// Another controller that advertises connectably and is wanted.
static struct btsim *advertiser(const struct btsim *s, const uint8_t *a)
{
	const uint8_t *me = (a[12] & 1u) ? s->random_addr : s->cfg.addr;
	for (unsigned i = 0; s->air && i < s->air->n; i++) {
		struct btsim *o = btsim_other(s, i);
		if (!o || !o->adv.enabled)
			continue;
		bool random = o->adv.own_type & 1u;
		uint8_t t = o->adv.type;
		if (BH_BOUND(BH_B_SIM_CONNECTABLE, t == 2 || t == 3) || !wanted(s, a, random, random ? o->random_addr : o->cfg.addr))
			continue;
		if ((t == 1 || t == 4) && // directed: to us only
		    BH_BOUND(BH_B_SIM_DIRECTED, o->adv.peer_type != (a[12] & 1u) || memcmp(o->adv.peer, me, 6)))
			continue;
		return o;
	}
	return NULL;
}

static void le_connect_air(struct btsim *s, const uint8_t *a, struct btsim *o)
{
	if (!conn_room(s) || !conn_room(o) || le_connected(s, o))
		return;
	struct btsim_link *l = btsim_link_new(s->air);
	struct btsim_conn *mine = l ? conn_new(s) : NULL, *theirs = l ? conn_new(o) : NULL;
	if (!l || !mine || !theirs)
		return;
	l->state = LK_UP;
	l->le = true;
	l->end[0] = s;
	l->end[1] = o;
	l->supervision = get16(a + 19) * 10 * MS;
	mine->link = theirs->link = l;
	mine->le = theirs->le = true;
	mine->central = true;
	theirs->side = 1;
	s->creating.pending = false;
	o->adv.enabled = false; // 7.8.9: advertising stops when it leads to a connection
	bool orandom = o->adv.own_type & 1u, srandom = a[12] & 1u;
	uint8_t m[18];
	le_complete(m, ST_OK, theirs->handle, 1, srandom, srandom ? s->random_addr : s->cfg.addr, a);
	btsim_post(o, s, l->id, M_LE, BH_LE_EV_CONNECTION_COMPLETE, m, sizeof m, s->now + BTSIM_AIR_DELAY_NS);
	le_complete(m, ST_OK, mine->handle, 0, orandom, orandom ? o->random_addr : o->cfg.addr, a);
	btsim_le_evt(s, BH_LE_EV_CONNECTION_COMPLETE, m, sizeof m);
}

static void le_try(struct btsim *s)
{
	const uint8_t *a = s->creating.params;
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (s->cfg.peers[i].le && wanted(s, a, s->cfg.peers[i].random, s->cfg.peers[i].addr)) {
			le_connect_scripted(s, a, i);
			return;
		}
	struct btsim *o = advertiser(s, a);
	if (o)
		le_connect_air(s, a, o);
}

static void create_le(struct btsim *s, uint16_t op, const uint8_t *a) // 7.8.12
{
	if (BH_BOUND(BH_B_SIM_CREATE_PENDING, s->creating.pending)) {
		btsim_cs(s, op, ST_DISALLOWED);
		return;
	}
	if (BH_BOUND(BH_B_SIM_CREATE_ADDR, !btsim_has_own_address(s, a[12]))) {
		btsim_cs(s, op, ST_INVALID);
		return;
	}
	for (unsigned i = 0; s->air && a[4] == 0 && i < s->air->n; i++) {
		const struct btsim *o = s->air->dev[i];
		bool random = a[5] & 1u;
		if (le_connected(s, o) && BH_BOUND(BH_B_SIM_LE_EXISTS, !memcmp(random ? o->random_addr : o->cfg.addr, a + 6, 6))) {
			btsim_cs(s, op, ST_CONN_EXISTS);
			return;
		}
	}
	btsim_cs(s, op, ST_OK);
	s->creating.pending = true; // until somebody answers, or it is cancelled
	memcpy(s->creating.params, a, sizeof s->creating.params);
	s->creating.at = s->now + AIR_POLL;
	le_try(s);
}

// 7.8.18: handle, interval minimum and maximum, latency, timeout, event lengths.
static void connection_update(struct btsim *s, uint16_t op, const uint8_t *a)
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	uint16_t min = get16(a + 2), max = get16(a + 4), latency = get16(a + 6), timeout = get16(a + 8);
	if (BH_BOUND(BH_B_SIM_UPDATE_HANDLE, !c || !c->le)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	if (BH_BOUND(BH_B_SIM_UPDATE_PARAM, min < 6 || max > 0x0C80 || min > max || latency > 499 || timeout < 10 ||
							    timeout > 0x0C80)) {
		btsim_cs(s, op, ST_INVALID);
		return;
	}
	btsim_cs(s, op, ST_OK);
	if (!c)
		return;
	uint8_t m[9]; // 7.7.65.3: status, handle, interval, latency, timeout
	m[0] = ST_OK;
	put16(m + 3, max);
	put16(m + 5, latency);
	put16(m + 7, timeout);
	struct btsim_link *l = c->link;
	struct btsim *o = l ? l->end[!c->side] : NULL;
	if (l)
		l->supervision = timeout * 10 * MS;
	if (o) {
		put16(m + 1, btsim_conn_of(o, l)->handle);
		btsim_post(o, s, l->id, M_LE, 0x03, m, sizeof m, s->now + BTSIM_AIR_DELAY_NS);
	}
	put16(m + 1, c->handle);
	btsim_post(s, o ? o : s, l ? l->id : 0, M_LE, 0x03, m, sizeof m, s->now + BTSIM_AIR_DELAY_NS);
}

// ---- remote features ----
// 7.1.21 and 7.1.22; the events are 7.7.11 and 7.7.34.
static void remote_features(struct btsim *s, uint16_t op, const uint8_t *a)
{
	struct btsim_conn *c = btsim_conn_find(s, get16(a));
	if (BH_BOUND(BH_B_SIM_FEATURE_HANDLE, !c || c->le)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	btsim_cs(s, op, ST_OK);
	if (!c)
		return;
	struct btsim *o = c->link ? c->link->end[!c->side] : NULL;
	if (c->link && !o)
		return; // it has left; the link will time out
	uint8_t m[13] = { ST_OK };
	put16(m + 1, c->handle);
	bool extended = op == OP(0x01, 0x001C);
	size_t n = extended ? 13 : 11;
	if (extended) {
		m[3] = a[2];
		m[4] = 2;
	}
	if (o)
		btsim_features(o, extended ? a[2] : 0, m + n - 8);
	uint64_t at = s->now + BTSIM_AIR_DELAY_NS;
	if (o)
		btsim_post(s, o, c->link->id, M_EVENT, extended ? 0x23 : 0x0B, m, n, at);
	else // a scripted peer: no features to speak of
		btsim_evt(s, extended ? 0x23 : 0x0B, m, n);
}

// ---- disconnecting ----
// 7.1.6: the reasons a host may give.
static bool reason_allowed(uint8_t r)
{
	return r == 0x05 || (r >= 0x13 && r <= 0x15) || r == 0x1A || r == 0x29 || r == 0x3B;
}

static void disconnect(struct btsim *s, uint16_t op, const uint8_t *a)
{
	uint16_t h = get16(a) & BH_ACL_HANDLE_MASK;
	struct btsim_conn *c = btsim_conn_find(s, h);
	if (BH_BOUND(BH_B_SIM_DISC_REASON, !reason_allowed(a[2]))) {
		btsim_cs(s, op, ST_INVALID);
		return;
	}
	if (BH_BOUND(BH_B_SIM_DISC_HANDLE, !c)) {
		btsim_cs(s, op, ST_UNKNOWN_CONN);
		return;
	}
	btsim_cs(s, op, ST_OK);
	if (!c)
		return;
	struct btsim_link *l = c->link;
	struct btsim *o = l ? l->end[!c->side] : NULL;
	if (o)
		btsim_post(o, s, l->id, M_DROP, 0, a + 2, 1, s->now + BTSIM_AIR_DELAY_NS);
	btsim_conn_end(s, c, ST_LOCAL_TERMINATED);
}

bool btsim_conn_cmd(struct btsim *s, uint16_t op, const uint8_t *a)
{
	switch (op) {
	case BH_OP_CREATE_CONNECTION:
		create_classic(s, op, a);
		break;
	case BH_OP_CREATE_CONNECTION_CANCEL:
		create_cancel(s, op, a);
		break;
	case BH_OP_ACCEPT_CONNECTION_REQUEST:
		accept_connection(s, op, a);
		break;
	case BH_OP_REJECT_CONNECTION_REQUEST:
		reject(s, op, a);
		break;
	case BH_OP_DISCONNECT:
		disconnect(s, op, a);
		break;
	case OP(0x01, 0x001B):
	case OP(0x01, 0x001C):
		remote_features(s, op, a);
		break;
	case BH_OP_LE_CREATE_CONNECTION:
		create_le(s, op, a);
		break;
	case BH_OP_LE_CREATE_CONNECTION_CANCEL:
		if (BH_BOUND(BH_B_SIM_CREATE_CANCEL, !s->creating.pending)) {
			btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			uint8_t m[18];
			s->creating.pending = false;
			btsim_cc(s, op, ST_OK, NULL, 0);
			le_complete(m, ST_UNKNOWN_CONN, 0, 0, 0, NULL, NULL);
			btsim_le_evt(s, BH_LE_EV_CONNECTION_COMPLETE, m, sizeof m);
		}
		break;
	case OP(0x08, 0x0013):
		connection_update(s, op, a);
		break;
	default:
		return false;
	}
	return true;
}

// ---- data ----
static void completed(struct btsim *s, uint16_t handle) // 7.7.19
{
	uint8_t done[5] = { 1, (uint8_t)handle, (uint8_t)(handle >> 8), 1, 0 };
	btsim_evt(s, BH_EV_NUM_COMPLETED_PACKETS, done, sizeof done);
}

static void acl_to_host(struct btsim *s, uint16_t handle, unsigned pb, const uint8_t *data, size_t len)
{
	uint8_t p[5 + BTSIM_ACL_LEN];
	if (pb == 0)
		pb = 2; // 5.4.2: controller to host, first fragments are 0b10
	p[0] = BH_H4_ACL;
	put16(p + 1, handle | pb << 12);
	put16(p + 3, (unsigned)len);
	if (len > BTSIM_ACL_LEN) // a mutated build: stay inside the buffer
		return;
	memcpy(p + 5, data, len);
	s->send(s->ctx, p, 5 + len);
}

// How many of the host's packets of one kind the other ends have not taken yet.
static unsigned buffered(const struct btsim *s, bool le)
{
	unsigned n = 0;
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++)
		if (s->conn[c].used && s->conn[c].le == le)
			n += s->conn[c].out;
	return n;
}

void btsim_acl(struct btsim *s, const uint8_t *p, size_t len) // handle and flags (2), length (2), data
{
	if (BH_BOUND(BH_B_SIM_ACL_SHORT, len < 4) || BH_BOUND(BH_B_SIM_ACL_LEN, len != 4u + get16(p + 2))) {
		s->st.bad_packets++;
		return;
	}
	s->st.acl_in++;
	size_t dlen = len - 4;
	uint16_t hf = get16(p), h = hf & BH_ACL_HANDLE_MASK;
	if (BH_BOUND(BH_B_SIM_ACL_TOOLONG, dlen > BTSIM_ACL_LEN)) {
		s->st.acl_too_long++;
		return;
	}
	struct btsim_conn *c = btsim_conn_find(s, h);
	if (BH_BOUND(BH_B_SIM_ACL_HANDLE, !c)) {
		s->st.acl_bad_handle++;
		return;
	}
	if (!c || !c->link) { // a scripted peer takes it and sends it back
		completed(s, h);
		acl_to_host(s, h, (hf >> 12) & 3u, p + 4, dlen);
		s->st.acl_echo++;
		return;
	}
	if (BH_BOUND(BH_B_SIM_ACL_BUFFERS, buffered(s, c->le) >= BTSIM_ACL_PKTS)) {
		s->st.acl_no_buffer++;
		return;
	}
	c->out++;
	struct btsim *o = c->link->end[!c->side];
	if (o)
		btsim_post(o, s, c->link->id, M_ACL, (uint8_t)((hf >> 12) & 3u), p + 4, dlen, s->now + BTSIM_AIR_DELAY_NS);
}

// What came over the air for a connection this end has.
void btsim_conn_msg(struct btsim *s, const struct btsim_msg *m)
{
	struct btsim_link *l = btsim_link_by_id(s->air, m->link_id);
	struct btsim_conn *c = l ? btsim_conn_of(s, l) : NULL;
	if (!c)
		return;
	if (m->kind == M_DROP) {
		btsim_conn_end(s, c, m->data[0]);
	} else if (m->kind == M_DONE) {
		if (c->out) {
			c->out--;
			completed(s, c->handle);
		}
	} else if (m->kind == M_ACL) {
		struct btsim_air *air = s->air;
		if (!air->drop_every || ++air->acl_seen % air->drop_every)
			acl_to_host(s, c->handle, m->code, m->data, m->len);
		struct btsim *o = l->end[!c->side];
		if (o)
			btsim_post(o, s, l->id, M_DONE, 0, NULL, 0, s->now);
	}
}

// ---- time ----
void btsim_conn_tick(struct btsim *s)
{
	for (unsigned i = 0; s->air && i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &s->air->link[i];
		if (l->state == LK_PAGING && l->end[1] == s && s->now >= l->deadline)
			page_refused(l, ST_ACCEPT_TIMEOUT);
		else if (l->state == LK_UP && l->deadline && (l->end[0] == s || l->end[1] == s) && s->now >= l->deadline)
			btsim_sec_timeout(l, s->now);
	}
	for (unsigned i = 0; i < BTSIM_MAX_CONN; i++) {
		struct btsim_conn *c = &s->conn[i];
		if (c->used && c->link && c->link->lost_at && s->now >= c->link->lost_at)
			btsim_conn_end(s, c, ST_CONN_TIMEOUT);
	}
	page_tick(s);
	if (s->creating.pending && s->air && s->now >= s->creating.at) {
		s->creating.at = s->now + AIR_POLL;
		le_try(s);
	}
}

uint64_t btsim_conn_next(const struct btsim *s)
{
	uint64_t best = UINT64_MAX;
	for (unsigned i = 0; s->air && i < BTSIM_AIR_LINKS; i++) {
		const struct btsim_link *l = &s->air->link[i];
		bool mine = l->end[0] == s || l->end[1] == s;
		if ((l->state == LK_PAGING && l->end[1] == s) || (l->state == LK_UP && l->deadline && mine))
			earlier(&best, l->deadline);
	}
	for (unsigned i = 0; i < BTSIM_MAX_CONN; i++) {
		const struct btsim_conn *c = &s->conn[i];
		if (c->used && c->link && c->link->lost_at)
			earlier(&best, c->link->lost_at);
	}
	if (s->page.pending)
		earlier(&best, s->page.at);
	if (s->creating.pending && s->air)
		earlier(&best, s->creating.at);
	return best;
}
