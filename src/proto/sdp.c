// SDP: see sdp.h. Section numbers are Core 6.0 Vol 3 Part B.
//
// An answer is gathered from its parts, checked as a whole (without recursion, to a fixed
// depth) and only then read, so that nothing is taken from one that is wrong anywhere.
// The server's continuation state is kept with the channel: only the one last given out
// there, for the request it was given for, is accepted.
#include "proto/sdp.h"
#include "core/adv.h"
#include "core/bound.h"
#include <string.h>

// 4.2, 4.4.1
enum { ERROR_RSP = 1, SEARCH_REQ, SEARCH_RSP, ATTR_REQ, ATTR_RSP, SEARCH_ATTR_REQ, SEARCH_ATTR_RSP };
enum { BAD_HANDLE = 2, BAD_SYNTAX = 3, BAD_SIZE = 4, BAD_CONTINUATION = 5 };
enum { T_NIL, T_UINT, T_INT, T_UUID, T_TEXT, T_BOOL, T_SEQ, T_ALT, T_URL }; // 3.2
// Assigned Numbers: service classes, protocols and attributes
enum { UUID_L2CAP = 0x0100, UUID_BROWSE_ROOT = 0x1002, UUID_PNP = 0x1200 };
enum { ATTR_CLASSES = 0x0001, ATTR_VENDOR = 0x0201, ATTR_PRODUCT, ATTR_VERSION, ATTR_PRIMARY, ATTR_SOURCE };

enum { J_FREE, J_OPENING, J_ASKING, J_OWED, J_REPORTING };
enum { Q_BROWSE, Q_L2CAP, Q_PNP }; // what a browse asks by

#define CONT_MAX 16u   // 4.3
#define PATTERN_MAX 12u // 4.5.1
#define CONT_OURS 6u   // an offset and a hash
#define ASK_MAX (BH_L2CAP_MTU - 32u) // bytes of lists in one response: header, count and state fit too
#define NEVER UINT64_MAX
static_assert(BH_L2CAP_MTU >= 80 && BH_SDP_BYTES_MAX >= 64, "an answer must fit");

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)be16(p) << 16 | be16(p + 2); }
static void put_be16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

// ---- data elements (3) ----
struct element {
	uint8_t type, head;
	uint32_t len;
	const uint8_t *data;
};
// The element at p, if all of it is within the n bytes there. Nothing past them is read.
static bool element(const uint8_t *p, size_t n, struct element *e)
{
	if (!n) // only an empty answer comes here with nothing
		return false;
	uint8_t type = p[0] >> 3, size = p[0] & 7;
	size_t head = 1;
	uint32_t len = 0;
	if (size >= 5) {
		head = 1u + (1u << (size - 5));
		if (BH_BOUND(BH_B_SDP_ELEM_HEAD, head > n))
			return false;
		for (size_t i = 1; i < head && i < n; i++)
			len = len << 8 | p[i];
		if (head > n)
			head = n; // a mutated build may get here
	} else {
		len = type == T_NIL ? 0 : 1u << size;
	}
	bool fits = false; // Table 3.1
	switch (type) {
	case T_NIL:
		fits = !BH_BOUND(BH_B_SDP_ELEM_NIL, size != 0);
		break;
	case T_UINT:
	case T_INT:
		fits = !BH_BOUND(BH_B_SDP_ELEM_INT, size > 4);
		break;
	case T_UUID:
		fits = !BH_BOUND(BH_B_SDP_ELEM_UUID, size != 1 && size != 2 && size != 4);
		break;
	case T_BOOL:
		fits = !BH_BOUND(BH_B_SDP_ELEM_BOOL, size != 0);
		break;
	case T_TEXT:
	case T_SEQ:
	case T_ALT:
	case T_URL:
		fits = !BH_BOUND(BH_B_SDP_ELEM_VAR, size < 5);
		break;
	default:
		fits = !BH_BOUND(BH_B_SDP_ELEM_TYPE, true);
	}
	if (!fits)
		return false;
	if (BH_BOUND(BH_B_SDP_ELEM_LEN, len > n - head))
		return false;
	if (len > n - head)
		len = (uint32_t)(n - head); // a mutated build may get here
	*e = (struct element){ type, (uint8_t)head, len, p + head };
	return true;
}

// Every element of the n bytes, whatever is inside what, without recursion.
static bool well_formed(const uint8_t *p, size_t n)
{
	size_t end[BH_SDP_DEPTH + 5];
	unsigned depth = 0;
	end[0] = n;
	for (size_t at = 0;;) {
		if (at == end[depth]) {
			if (!depth)
				return true;
			depth--;
			continue;
		}
		struct element e;
		if (!element(p + at, end[depth] - at, &e))
			return false;
		if (e.type == T_SEQ || e.type == T_ALT) {
			if (BH_BOUND(BH_B_SDP_DEPTH, depth >= BH_SDP_DEPTH))
				return false;
			if (depth >= BH_SDP_DEPTH + 4)
				return false; // a mutated build may get here
			end[++depth] = at + e.head + e.len;
			at += e.head;
		} else {
			at += e.head + e.len;
		}
	}
}

static void uuid_of(uint8_t out[16], const struct element *e)
{
	if (e->len == 16) {
		memcpy(out, e->data, 16);
		return;
	}
	bh_uuid16(out, e->len == 2 ? be16(e->data) : 0);
	if (e->len == 4)
		memcpy(out, e->data, 4);
}

// The next element of a sequence's contents: false at its end.
static bool next(const uint8_t **p, size_t *n, struct element *e)
{
	if (!*n || !element(*p, *n, e))
		return false;
	size_t all = (size_t)e->head + e->len;
	*p += all;
	*n -= all;
	return true;
}

// ---- the client: reading an answer ----
// Lists of pairs of a 16 bit attribute ID and a value, service classes being a sequence
// of UUIDs (4.7.2, 5.1.2). The elements are known to be well formed.
static bool shape_ok(const uint8_t *p, size_t n)
{
	struct element top, list, id, value, u;
	if (!element(p, n, &top) || BH_BOUND(BH_B_SDP_TOP_TYPE, top.type != T_SEQ) ||
	    BH_BOUND(BH_B_SDP_TOP_LEN, (size_t)top.head + top.len != n))
		return false;
	const uint8_t *lists = top.data;
	size_t n_lists = top.len;
	while (next(&lists, &n_lists, &list)) {
		if (BH_BOUND(BH_B_SDP_LIST_TYPE, list.type != T_SEQ))
			return false;
		const uint8_t *a = list.data;
		size_t na = list.len;
		while (next(&a, &na, &id)) {
			if (BH_BOUND(BH_B_SDP_ID_TYPE, id.type != T_UINT) || BH_BOUND(BH_B_SDP_ID_LEN, id.len != 2) ||
			    id.len < 2)
				return false;
			if (BH_BOUND(BH_B_SDP_ID_VALUE, !next(&a, &na, &value)))
				return false;
			if (be16(id.data) != ATTR_CLASSES)
				continue;
			if (BH_BOUND(BH_B_SDP_CLASSES_TYPE, value.type != T_SEQ))
				return false;
			const uint8_t *c = value.data;
			size_t nc = value.len;
			while (next(&c, &nc, &u))
				if (BH_BOUND(BH_B_SDP_CLASS_TYPE, u.type != T_UUID))
					return false;
		}
	}
	return true;
}

static void add_uuid(struct bh_services *r, const uint8_t u[16])
{
	unsigned i = 0;
	while (i < r->n_uuids && memcmp(r->uuids[i], u, 16))
		i++;
	if (i < r->n_uuids)
		return;
	if (BH_BOUND(BH_B_SDP_UUIDS_FULL, r->n_uuids >= BH_DEV_UUIDS)) {
		r->cut = true;
		return;
	}
	memcpy(r->uuids[r->n_uuids++], u, 16);
}

// One record: its service classes, and what it says if it identifies the device. True if
// it is a Device Identification record.
static bool record(struct bh_sdp_job *j, const uint8_t *a, size_t na)
{
	struct element id, value, u;
	uint8_t pnp[16];
	bh_uuid16(pnp, UUID_PNP);
	bool is_pnp = false, primary = false;
	struct bh_device_id d = { 0 };
	unsigned has = 0;
	while (next(&a, &na, &id) && next(&a, &na, &value) && id.len == 2) {
		uint16_t attr = be16(id.data);
		bool u16 = value.type == T_UINT && value.len == 2;
		uint16_t v = u16 ? be16(value.data) : 0;
		if (attr == ATTR_CLASSES) {
			const uint8_t *c = value.data;
			size_t nc = value.len;
			while (next(&c, &nc, &u)) {
				if (u.type != T_UUID)
					break;
				uint8_t full[16];
				uuid_of(full, &u);
				add_uuid(&j->result, full);
				is_pnp |= !memcmp(full, pnp, 16);
			}
		} else if (attr == ATTR_VENDOR && u16) {
			d.vendor = v, has |= 1;
		} else if (attr == ATTR_PRODUCT && u16) {
			d.product = v, has |= 2;
		} else if (attr == ATTR_VERSION && u16) {
			d.version = v;
		} else if (attr == ATTR_SOURCE && u16) {
			d.source = v; // 0, which is no source, if it is missing
		} else if (attr == ATTR_PRIMARY && value.type == T_BOOL && value.len == 1) {
			primary = value.data[0] != 0;
		}
	}
	// other classes use these attribute numbers for other things
	if (!BH_BOUND(BH_B_SDP_DI_CLASS, !is_pnp) && !BH_BOUND(BH_B_SDP_DI_VENDOR, !(has & 1)) &&
	    !BH_BOUND(BH_B_SDP_DI_PRODUCT, !(has & 2)) &&
	    !BH_BOUND(BH_B_SDP_DI_SOURCE_RANGE, d.source != 1 && d.source != 2) &&
	    (!j->result.has_id || (primary && !j->primary))) {
		j->result.has_id = true;
		j->result.id = d;
		j->primary = primary;
	}
	return is_pnp;
}

// ---- the client: a browse ----
static void report(struct bh_sdp_job *j)
{
	j->state = J_REPORTING; // not yet free: done() may start another
	if (j->done)
		j->done(j->arg, j->err, &j->result);
	j->state = J_FREE;
}

static void finish(struct bh_sdp_job *j, int err)
{
	if (j->state != J_OPENING && j->state != J_ASKING)
		return;
	int ch = j->ch;
	j->ch = 0;
	j->err = err;
	j->state = J_OWED;
	if (ch)
		bh_l2cap_close(j->sdp->l2cap, ch);
	if (BH_BOUND(BH_B_SDP_STARTING, j->starting)) {
		j->deadline = 0; // from the next tick: not from inside bh_sdp_browse()
		return;
	}
	report(j);
}

// The Service Search Attribute Request (4.7.1) for where the browse is.
static void send_request(struct bh_sdp_job *j)
{
	static const uint16_t by[] = { UUID_BROWSE_ROOT, UUID_L2CAP, UUID_PNP };
	uint8_t p[5 + 17 + 1 + CONT_MAX];
	p[0] = SEARCH_ATTR_REQ;
	put_be16(p + 1, j->tid);
	uint8_t *q = p + 5;
	q[0] = 0x35, q[1] = 3, q[2] = 0x19;
	put_be16(q + 3, by[j->query]);
	put_be16(q + 5, ASK_MAX);
	// the service classes, and what identifies the device
	static const uint8_t ids[] = { 0x35, 8, 0x09, 0, ATTR_CLASSES, 0x0A, 0x02, 0x00, 0x02, 0x05 };
	memcpy(q + 7, ids, sizeof ids);
	q[17] = j->cont_len;
	memcpy(q + 18, j->cont, j->cont_len);
	put_be16(p + 3, 18u + j->cont_len);
	int ch = j->ch;
	int rc = bh_l2cap_send(j->sdp->l2cap, ch, p, 5u + 18 + j->cont_len);
	if (j->ch == ch)
		j->unsent = rc == -BH_E_AGAIN; // writable() follows
}

static void ask(struct bh_sdp_job *j)
{
	j->tid = ++j->sdp->tid;
	send_request(j);
}

static void ask_by(struct bh_sdp_job *j, uint8_t query)
{
	j->query = query;
	j->got = 0;
	j->parts = j->cont_len = 0;
	ask(j);
}

// The whole of one answer is here.
static void complete(struct bh_sdp_job *j)
{
	const uint8_t *p = j->data;
	struct element top, list;
	if (!well_formed(p, j->got) || !shape_ok(p, j->got) || !element(p, j->got, &top)) {
		finish(j, -BH_E_PROTO);
		return;
	}
	const uint8_t *lists = top.data;
	size_t n = top.len;
	bool any = false, pnp = false;
	while (next(&lists, &n, &list)) {
		any = true;
		pnp |= record(j, list.data, list.len);
	}
	if (j->query == Q_BROWSE && !any)
		ask_by(j, Q_L2CAP); // no public browse group: everything has L2CAP
	else if (j->query != Q_PNP && !pnp)
		ask_by(j, Q_PNP); // the identification need not be browsable
	else
		finish(j, 0);
}

static void client_open(void *arg, int ch, uint16_t mtu)
{
	struct bh_sdp_job *j = arg;
	(void)mtu; // a request is shorter than the least MTU
	if (j->state != J_OPENING || j->ch != ch)
		return;
	j->state = J_ASKING;
	ask(j);
}

static void client_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	struct bh_sdp_job *j = arg;
	if (j->state != J_ASKING || j->ch != ch || j->unsent)
		return;
	// another transaction's is not ours to judge
	if (BH_BOUND(BH_B_SDP_RSP_SHORT, n < 3) || BH_BOUND(BH_B_SDP_RSP_TID, be16(d + 1) != j->tid))
		return;
	if (BH_BOUND(BH_B_SDP_RSP_PLEN, n < 5 || be16(d + 3) != n - 5)) {
		finish(j, -BH_E_PROTO);
		return;
	}
	if (d[0] == ERROR_RSP) {
		// the last question is only for the identification
		finish(j, j->query == Q_PNP ? 0 : -BH_E_IO);
		return;
	}
	const uint8_t *p = d + 5;
	size_t len = n - 5;
	if (BH_BOUND(BH_B_SDP_RSP_ID, d[0] != SEARCH_ATTR_RSP) ||
	    BH_BOUND(BH_B_SDP_RSP_COUNT, len < 3 || be16(p) > len - 3)) {
		finish(j, -BH_E_PROTO);
		return;
	}
	size_t count = be16(p);
	uint8_t nc = p[2 + count];
	if (BH_BOUND(BH_B_SDP_CONT_LONG, nc > CONT_MAX) || BH_BOUND(BH_B_SDP_RSP_TAIL, 3 + count + nc != len)) {
		finish(j, -BH_E_PROTO);
		return;
	}
	if (nc > CONT_MAX)
		nc = CONT_MAX; // a mutated build may get here
	j->parts++;
	if (nc && BH_BOUND(BH_B_SDP_PARTS, j->parts >= BH_SDP_PARTS)) {
		finish(j, -BH_E_PROTO);
		return;
	}
	if (BH_BOUND(BH_B_SDP_BYTES, count > BH_SDP_BYTES_MAX - j->got)) {
		finish(j, -BH_E_NOBUFS);
		return;
	}
	if (count > BH_SDP_BYTES_MAX - j->got)
		return; // a mutated build may get here
	if (count)
		memcpy(j->data + j->got, p + 2, count);
	j->got += (uint32_t)count;
	if (!nc) {
		complete(j);
		return;
	}
	// the same state again with nothing new would go on for ever
	if (BH_BOUND(BH_B_SDP_CONT_SAME, !count && nc == j->cont_len && !memcmp(j->cont, p + 3 + count, nc))) {
		finish(j, -BH_E_PROTO);
		return;
	}
	j->cont_len = nc;
	memcpy(j->cont, p + 3 + count, nc);
	ask(j);
}

static void client_closed(void *arg, int ch, int reason)
{
	struct bh_sdp_job *j = arg;
	if (!j->starting && j->ch != ch)
		return;
	j->ch = 0;
	finish(j, reason == BH_L2CAP_REFUSED_PSM ? -BH_E_NOENT
		  : reason == BH_L2CAP_TIMEOUT   ? -BH_E_TIMEDOUT
						 : -BH_E_PIPE);
}

static void client_writable(void *arg, int ch)
{
	struct bh_sdp_job *j = arg;
	if (j->state == J_ASKING && j->ch == ch && j->unsent)
		send_request(j);
}

static const struct bh_chan_ops client_ops = { client_open, client_rx, client_closed, client_writable };

// ---- the server: our records ----
// Each is its attributes, in ascending order, as pairs of elements.
static const uint8_t sdp_record[] = {
	// 5.2: handle 0, ServiceDiscoveryServer, in the public browse group, version 1.0,
	// and a database that never changes
	0x09, 0, 0, 0x0A, 0, 0, 0, 0,    //
	0x09, 0, 1, 0x35, 3, 0x19, 0x10, 0x00, //
	0x09, 0, 5, 0x35, 3, 0x19, 0x10, 0x02, //
	0x09, 2, 0, 0x35, 3, 0x09, 0x01, 0x00, //
	0x09, 2, 1, 0x0A, 0, 0, 0, 0,
};
#define DI_HANDLE 0x00010000u // 1 to 0xFFFF are reserved (5.1.1)
#define RECORDS 2u
// The longest answer: both records whole, each in a sequence, and one around them.
static_assert(2 + (2 + sizeof sdp_record) + (2 + sizeof ((struct bh_sdp *)0)->di) <= 128, "our records must stay short");
// header, byte count, the records and a continuation state
static_assert(5 + 2 + 128 + 1 + CONT_OURS <= BH_SDP_ANSWER_MAX, "an answer must fit where it waits");

static void di_build(struct bh_sdp *s, const struct bh_device_id *id)
{
	// Device ID 1.3, section 5: handle, PnPInformation, public browse group,
	// specification 1.3, vendor, product, version, primary record, vendor ID source
	uint8_t r[] = {
		0x09, 0, 0, 0x0A, 0, 1, 0, 0,          //
		0x09, 0, 1, 0x35, 3, 0x19, 0x12, 0x00, //
		0x09, 0, 5, 0x35, 3, 0x19, 0x10, 0x02, //
		0x09, 2, 0, 0x09, 0x01, 0x03,          //
		0x09, 2, 1, 0x09, 0, 0,                //
		0x09, 2, 2, 0x09, 0, 0,                //
		0x09, 2, 3, 0x09, 0, 0,                //
		0x09, 2, 4, 0x28, 1,                   //
		0x09, 2, 5, 0x09, 0, 0,
	};
	static_assert(sizeof r <= sizeof ((struct bh_sdp *)0)->di, "room for our identification");
	put_be16(r + 34, id->vendor);
	put_be16(r + 40, id->product);
	put_be16(r + 46, id->version);
	put_be16(r + 57, id->source);
	memcpy(s->di, r, sizeof r);
	s->di_len = sizeof r;
}

static const uint8_t *record_of(const struct bh_sdp *s, unsigned i, size_t *n)
{
	*n = i ? s->di_len : sizeof sdp_record;
	return i ? s->di : sdp_record;
}
static uint32_t handle_of(unsigned i) { return i ? DI_HANDLE : 0; }

// Whether every UUID of the pattern is somewhere in the record (2.5.2).
static bool matches(const uint8_t *rec, size_t n, const struct element *pattern)
{
	const uint8_t *p = pattern->data;
	size_t np = pattern->len;
	struct element want, have;
	while (next(&p, &np, &want)) {
		uint8_t u[16], v[16];
		uuid_of(u, &want);
		bool found = false;
		for (size_t at = 0; at < n && !found && element(rec + at, n - at, &have);
		     at += have.head + (have.type == T_SEQ ? 0 : have.len))
			if (have.type == T_UUID) {
				uuid_of(v, &have);
				found = !memcmp(u, v, 16);
			}
		if (!found)
			return false;
	}
	return true;
}

// Whether the list of attribute IDs and ranges asks for this one.
static bool wanted(const struct element *ids, uint16_t attr)
{
	const uint8_t *p = ids->data;
	size_t n = ids->len;
	struct element e;
	while (next(&p, &n, &e)) {
		uint32_t lo = e.len == 2 ? be16(e.data) : be32(e.data) >> 16;
		uint32_t hi = e.len == 2 ? lo : be32(e.data) & 0xFFFF;
		if (attr >= lo && attr <= hi)
			return true;
	}
	return false;
}

// The attributes of record i that are asked for, as a sequence: the bytes written.
static size_t attributes(const struct bh_sdp *s, unsigned i, const struct element *ids, uint8_t *out)
{
	size_t n, len = 2;
	const uint8_t *rec = record_of(s, i, &n);
	struct element id, value;
	while (n) {
		const uint8_t *pair = rec;
		if (!next(&rec, &n, &id) || !next(&rec, &n, &value))
			break;
		if (!wanted(ids, be16(id.data)))
			continue;
		memcpy(out + len, pair, (size_t)(rec - pair));
		len += (size_t)(rec - pair);
	}
	out[0] = 0x35;
	out[1] = (uint8_t)(len - 2);
	return len;
}

// ---- the server: requests ----
// A search pattern: 1 to 12 UUIDs (4.5.1).
static bool pattern_ok(const struct element *e)
{
	if (BH_BOUND(BH_B_SDP_PAT_TYPE, e->type != T_SEQ))
		return false;
	const uint8_t *p = e->data;
	size_t n = e->len;
	unsigned count = 0;
	struct element u;
	while (next(&p, &n, &u)) {
		if (BH_BOUND(BH_B_SDP_PAT_UUID, u.type != T_UUID))
			return false;
		count++;
	}
	return !BH_BOUND(BH_B_SDP_PAT_WHOLE, n != 0) && !BH_BOUND(BH_B_SDP_PAT_NONE, count == 0) &&
	       !BH_BOUND(BH_B_SDP_PAT_MANY, count > PATTERN_MAX);
}

// An attribute ID list: 16 bit IDs and 32 bit ranges, ascending, none twice (4.6.1).
static bool ids_ok(const struct element *e)
{
	if (BH_BOUND(BH_B_SDP_IDS_TYPE, e->type != T_SEQ))
		return false;
	const uint8_t *p = e->data;
	size_t n = e->len;
	int32_t last = -1;
	struct element id;
	while (next(&p, &n, &id)) {
		if (BH_BOUND(BH_B_SDP_IDS_KIND, id.type != T_UINT) ||
		    BH_BOUND(BH_B_SDP_IDS_SIZE, id.len != 2 && id.len != 4))
			return false;
		int32_t lo = be16(id.data);
		int32_t hi = id.len == 2 ? lo : be16(id.data + 2);
		if (BH_BOUND(BH_B_SDP_IDS_ORDER, lo <= last) || BH_BOUND(BH_B_SDP_IDS_RANGE, hi < lo))
			return false;
		last = hi;
	}
	return !BH_BOUND(BH_B_SDP_IDS_WHOLE, n != 0) && !BH_BOUND(BH_B_SDP_IDS_NONE, last < 0);
}

static uint32_t hashed(uint32_t h, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		h = (h ^ p[i]) * 16777619u; // FNV-1a
	return h;
}

struct request {
	uint8_t id;
	struct element pattern, ids;
	uint32_t handle, hash;
	uint16_t max;
	const uint8_t *cont;
	uint8_t n_cont;
};

// Reads a request's parameters: 0, or the error code for it (4.4.1).
static uint16_t parse(struct request *r, const uint8_t *p, size_t len)
{
	size_t at = 0;
	r->hash = hashed(2166136261u, &r->id, 1);
	if (r->id == ATTR_REQ) {
		at = 4; // the handle, read below once it is known to be there
	} else {
		if (BH_BOUND(BH_B_SDP_REQ_EMPTY, len == 0))
			return BAD_SIZE;
		if (!element(p, len, &r->pattern) || !pattern_ok(&r->pattern))
			return BAD_SYNTAX;
		at = (size_t)r->pattern.head + r->pattern.len;
		r->hash = hashed(r->hash, p, at);
	}
	if (BH_BOUND(BH_B_SDP_REQ_MAX, len < at + 2))
		return BAD_SIZE;
	if (r->id == ATTR_REQ) {
		r->handle = be32(p);
		r->hash = hashed(r->hash, p, 4);
	}
	r->max = be16(p + at);
	at += 2;
	if (BH_BOUND(BH_B_SDP_REQ_MAXMIN, r->max < (r->id == SEARCH_REQ ? 1u : 7u)))
		return BAD_SYNTAX;
	if (r->id != SEARCH_REQ) {
		if (BH_BOUND(BH_B_SDP_REQ_IDS, at >= len))
			return BAD_SIZE;
		if (!element(p + at, len > at ? len - at : 0, &r->ids) || !ids_ok(&r->ids))
			return BAD_SYNTAX;
		size_t all = (size_t)r->ids.head + r->ids.len;
		r->hash = hashed(r->hash, p + at, all);
		at += all;
	}
	if (BH_BOUND(BH_B_SDP_REQ_CONT_LONG, at < len && p[at] > CONT_MAX))
		return BAD_CONTINUATION;
	if (BH_BOUND(BH_B_SDP_REQ_TAIL, at >= len || len != at + 1u + p[at]))
		return BAD_SIZE;
	r->n_cont = p[at];
	r->cont = p + at + 1;
	return 0;
}

// Writes the parameters of the answer after its header: their length, or minus an error
// code.
static int answer(struct bh_sdp *s, struct bh_sdp_peer *q, const struct request *r, uint8_t *out, uint16_t mtu)
{
	unsigned records = s->di_len ? RECORDS : 1;
	if (r->id == SEARCH_REQ) { // 4.5: two handles always fit, so no state is ever ours
		if (BH_BOUND(BH_B_SDP_SEARCH_CONT, r->n_cont != 0))
			return -BAD_CONTINUATION;
		unsigned count = 0;
		for (unsigned i = 0; i < records; i++) {
			size_t n;
			const uint8_t *rec = record_of(s, i, &n);
			if (!matches(rec, n, &r->pattern) || BH_BOUND(BH_B_SDP_SEARCH_MAX, count >= r->max))
				continue;
			uint32_t h = handle_of(i);
			put_be16(out + 4 + 4 * count, h >> 16);
			put_be16(out + 6 + 4 * count, h & 0xFFFF);
			count++;
		}
		put_be16(out, count);
		put_be16(out + 2, count);
		out[4 + 4 * count] = 0;
		return (int)(5 + 4 * count);
	}
	uint8_t full[128]; // see the assertion above
	size_t total;
	if (r->id == ATTR_REQ) { // 4.6
		unsigned i = 0;
		while (i < records && handle_of(i) != r->handle)
			i++;
		if (BH_BOUND(BH_B_SDP_HANDLE, i == records))
			return -BAD_HANDLE;
		if (i == records)
			i = 0; // a mutated build may get here
		total = attributes(s, i, &r->ids, full);
	} else { // 4.7
		total = 2;
		for (unsigned i = 0; i < records; i++) {
			size_t n;
			const uint8_t *rec = record_of(s, i, &n);
			if (matches(rec, n, &r->pattern))
				total += attributes(s, i, &r->ids, full + total);
		}
		full[0] = 0x35;
		full[1] = (uint8_t)(total - 2);
	}
	size_t at = 0;
	if (r->n_cont) { // 4.3: only the state last given here, for this request
		const uint8_t *c = r->cont;
		// a channel that was given none holds a hash that no request has
		if (BH_BOUND(BH_B_SDP_CONT_SIZE, r->n_cont != CONT_OURS) || BH_BOUND(BH_B_SDP_CONT_OFFSET, be16(c) != q->offset) ||
		    BH_BOUND(BH_B_SDP_CONT_HASH, be32(c + 2) != q->hash) ||
		    BH_BOUND(BH_B_SDP_CONT_OTHER, r->hash != q->hash))
			return -BAD_CONTINUATION;
		at = q->offset < total ? q->offset : total;
	}
	// our response: header, count, these bytes and a state, within the peer's MTU
	size_t room = (size_t)mtu - 5 - 2 - 1 - CONT_OURS, count = total - at;
	if (BH_BOUND(BH_B_SDP_MAX_BYTES, count > r->max))
		count = r->max;
	if (BH_BOUND(BH_B_SDP_MTU, count > room))
		count = room;
	put_be16(out, (unsigned)count);
	memcpy(out + 2, full + at, count);
	uint8_t *c = out + 2 + count;
	if (at + count == total) {
		c[0] = 0;
		return (int)(3 + count);
	}
	q->offset = (uint16_t)(at + count);
	q->hash = r->hash;
	c[0] = CONT_OURS;
	put_be16(c + 1, q->offset);
	put_be16(c + 3, q->hash >> 16);
	put_be16(c + 5, q->hash & 0xFFFF);
	return (int)(3 + count + CONT_OURS);
}

static struct bh_sdp_peer *peer_of(struct bh_sdp *s, int ch)
{
	for (unsigned i = 0; i < BH_SDP_CHANNELS; i++)
		if (s->peer[i].ch == ch)
			return &s->peer[i];
	return NULL;
}

static void send_answer(struct bh_sdp *s, struct bh_sdp_peer *q)
{
	int ch = q->ch;
	int rc = bh_l2cap_send(s->l2cap, ch, q->answer, q->len);
	if (q->ch == ch && rc != -BH_E_AGAIN)
		q->len = 0;
}

static void server_open(void *arg, int ch, uint16_t mtu)
{
	struct bh_sdp *s = arg;
	(void)mtu;
	struct bh_sdp_peer *q = peer_of(s, 0);
	if (!q) {
		if (BH_BOUND(BH_B_SDP_PEER_FULL, true))
			bh_l2cap_close(s->l2cap, ch);
		return;
	}
	*q = (struct bh_sdp_peer){ .ch = ch };
}

static void server_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	struct bh_sdp *s = arg;
	struct bh_sdp_peer *q = peer_of(s, ch);
	if (!q || BH_BOUND(BH_B_SDP_REQ_PENDING, q->len != 0)) // one request at a time (4)
		return;
	if (BH_BOUND(BH_B_SDP_REQ_SHORT, n < 3)) // no transaction to answer
		return;
	if (BH_BOUND(BH_B_SDP_REQ_ERROR, d[0] == ERROR_RSP))
		return;
	struct request r = { .id = d[0] };
	uint16_t error = 0;
	if (BH_BOUND(BH_B_SDP_REQ_PLEN, n < 5 || be16(d + 3) != n - 5))
		error = BAD_SIZE;
	else if (BH_BOUND(BH_B_SDP_REQ_ID, r.id != SEARCH_REQ && r.id != ATTR_REQ && r.id != SEARCH_ATTR_REQ))
		error = BAD_SYNTAX;
	else
		error = parse(&r, d + 5, n > 5 ? n - 5 : 0);
	uint8_t *out = q->answer;
	int len = 0;
	if (!error) {
		len = answer(s, q, &r, out + 5, bh_l2cap_mtu(s->l2cap, ch));
		if (len < 0)
			error = (uint16_t)-len;
	}
	out[0] = error ? ERROR_RSP : (uint8_t)(r.id + 1);
	out[1] = d[1];
	out[2] = d[2];
	if (error) {
		put_be16(out + 5, error);
		len = 2;
	}
	put_be16(out + 3, (unsigned)len);
	q->len = (uint16_t)(5 + len);
	send_answer(s, q);
}

static void server_closed(void *arg, int ch, int reason)
{
	(void)reason;
	struct bh_sdp_peer *q = peer_of(arg, ch);
	if (q)
		memset(q, 0, sizeof *q);
}

static void server_writable(void *arg, int ch)
{
	struct bh_sdp_peer *q = peer_of(arg, ch);
	if (q && q->len)
		send_answer(arg, q);
}

static const struct bh_chan_ops server_ops = { server_open, server_rx, server_closed, server_writable };

// ---- the user ----
void bh_sdp_init(struct bh_sdp *s, struct bh_l2cap *l2cap, const struct bh_device_id *id)
{
	memset(s, 0, sizeof *s);
	s->l2cap = l2cap;
	if (id)
		di_build(s, id);
	bh_l2cap_listen(l2cap, BH_PSM_SDP, false, &server_ops, s);
}

int bh_sdp_browse(struct bh_sdp *s, uint16_t handle, bh_services_fn done, void *arg, uint64_t now)
{
	struct bh_sdp_job *j = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX + 1; i++) {
		struct bh_sdp_job *k = &s->job[i];
		if (BH_BOUND(BH_B_SDP_ONE, (k->state == J_OPENING || k->state == J_ASKING || k->state == J_OWED) &&
						   k->handle == handle))
			return -BH_E_AGAIN;
		if (!j && k->state == J_FREE)
			j = k;
	}
	if (!j)
		return -BH_E_NOBUFS;
	memset(j, 0, sizeof *j);
	j->sdp = s;
	j->state = J_OPENING;
	j->handle = handle;
	j->done = done;
	j->arg = arg;
	j->deadline = now + BH_SDP_TIMEOUT_NS;
	j->starting = true;
	int ch = bh_l2cap_connect(s->l2cap, handle, BH_PSM_SDP, &client_ops, j);
	j->starting = false;
	if (ch < 0) {
		j->state = J_FREE;
		return ch;
	}
	if (j->state == J_OPENING)
		j->ch = ch;
	return 0;
}

void bh_sdp_tick(struct bh_sdp *s, uint64_t now)
{
	for (unsigned i = 0; i < BH_CONN_MAX + 1; i++) {
		struct bh_sdp_job *j = &s->job[i];
		if (j->state == J_OWED)
			report(j);
		else if ((j->state == J_OPENING || j->state == J_ASKING) &&
			 !BH_BOUND(BH_B_SDP_DEADLINE, now < j->deadline))
			finish(j, -BH_E_TIMEDOUT);
	}
}

uint64_t bh_sdp_next(const struct bh_sdp *s)
{
	uint64_t next_at = NEVER;
	for (unsigned i = 0; i < BH_CONN_MAX + 1; i++) {
		const struct bh_sdp_job *j = &s->job[i];
		uint64_t at = j->state == J_OWED ? 0
			      : j->state == J_OPENING || j->state == J_ASKING ? j->deadline
									     : NEVER;
		if (at < next_at)
			next_at = at;
	}
	return next_at;
}
