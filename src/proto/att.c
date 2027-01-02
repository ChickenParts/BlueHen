// ATT and GATT: see att.h. Section numbers are Core 6.0 Vol 3 Part F unless they say
// Part G. Attribute PDUs are little-endian.
//
// One transaction is ours and one is the other side's, at the same time, on each link. A
// browse is a series of our requests; the bearer holds the one that is out, and a job
// what has been learned. The server's few attributes are made up as they are read.
#include "proto/att.h"
#include "core/adv.h"
#include "core/bound.h"
#include <string.h>

// 3.4
enum {
	ERROR_RSP = 0x01, MTU_REQ, MTU_RSP, FIND_INFO_REQ, FIND_INFO_RSP, FIND_VALUE_REQ, FIND_VALUE_RSP,
	TYPE_REQ, TYPE_RSP, READ_REQ, READ_RSP, BLOB_REQ, BLOB_RSP, MULTIPLE_REQ, MULTIPLE_RSP, GROUP_REQ,
	GROUP_RSP, WRITE_REQ, WRITE_RSP, PREPARE_REQ = 0x16, PREPARE_RSP, EXECUTE_REQ, EXECUTE_RSP,
	NOTIFY = 0x1B, INDICATE = 0x1D, CONFIRM, MULTIPLE_VAR_RSP = 0x21, MULTIPLE_NOTIFY = 0x23,
};
#define COMMAND_FLAG 0x40u // 3.3.1
enum { // 3.4.1.1
	E_HANDLE = 0x01, E_READ, E_WRITE, E_PDU, E_AUTHEN, E_UNSUPPORTED, E_OFFSET, E_AUTHOR,
	E_NOT_FOUND = 0x0A, E_KEY_SIZE = 0x0C, E_ENCRYPT = 0x0F, E_GROUP = 0x10,
};
// Assigned Numbers
enum {
	S_GAP = 0x1800, S_GATT = 0x1801, S_DEVICE_INFO = 0x180A, T_PRIMARY = 0x2800, T_SECONDARY = 0x2801,
	T_CHARACTERISTIC = 0x2803, C_NAME = 0x2A00, C_APPEARANCE = 0x2A01, C_PNP_ID = 0x2A50,
};

enum { J_FREE, J_RUNNING, J_OWED, J_REPORTING };
enum { STEP_MTU, STEP_SERVICES, STEP_NAME, STEP_NAME_MORE, STEP_APPEARANCE, STEP_PNP };

#define NEVER UINT64_MAX
#define MTU_MIN BH_ATT_MTU_DEFAULT
static_assert(BH_ATT_MTU >= MTU_MIN && BH_ATT_MTU <= BH_L2CAP_MTU, "an MTU the channel can carry");

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void put_le16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

// A UUID of 2 or 16 bytes as we keep them, most significant first (Part G 3.1).
static void uuid_of(uint8_t out[16], const uint8_t *p, size_t n)
{
	if (n == 2) {
		bh_uuid16(out, le16(p));
		return;
	}
	for (unsigned i = 0; i < 16; i++)
		out[i] = p[15 - i];
}

// ---- sending ----
static struct bh_att_bearer *bearer_of(struct bh_att *a, int ch)
{
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (a->bearer[i].ch == ch)
			return &a->bearer[i];
	return NULL;
}

// Whatever waits for room: our server's answer, a confirmation, then our request.
static void flush(struct bh_att *a, struct bh_att_bearer *b)
{
	int ch = b->ch;
	if (!ch)
		return;
	if (b->rsp_len) {
		if (bh_l2cap_send(a->l2cap, ch, b->rsp, b->rsp_len) == -BH_E_AGAIN || b->ch != ch)
			return;
		b->rsp_len = 0;
	}
	if (b->confirm_owed) {
		static const uint8_t confirm = CONFIRM;
		if (bh_l2cap_send(a->l2cap, ch, &confirm, 1) == -BH_E_AGAIN || b->ch != ch)
			return;
		b->confirm_owed = false;
	}
	if (b->req_unsent) {
		if (bh_l2cap_send(a->l2cap, ch, b->req, b->req_len) == -BH_E_AGAIN || b->ch != ch)
			return;
		b->req_unsent = false;
	}
}

static void request(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	memcpy(b->req, p, n);
	b->req_len = (uint8_t)n;
	b->req_unsent = true;
	b->req_deadline = a->now + BH_ATT_TIMEOUT_NS;
	flush(a, b);
}

// ---- the client ----
static struct bh_att_job *job_of(struct bh_att *a, const struct bh_att_bearer *b)
{
	return b->job ? &a->job[b->job - 1] : NULL;
}

static void report(struct bh_att_job *j)
{
	j->state = J_REPORTING; // not yet free: done() may start another
	if (j->done)
		j->done(j->arg, j->err, &j->result);
	j->state = J_FREE;
}

static void finish(struct bh_att *a, struct bh_att_bearer *b, int err)
{
	struct bh_att_job *j = job_of(a, b);
	if (!j)
		return;
	b->job = 0;
	j->err = err;
	j->state = J_OWED;
	bh_utf8_clean(j->result.name, sizeof j->result.name, j->name, j->name_len);
	if (BH_BOUND(BH_B_ATT_STARTING, j->starting)) {
		j->deadline = 0; // from the next tick: not from inside bh_gatt_browse()
		return;
	}
	report(j);
}

static void add_service(struct bh_att_job *j, const uint8_t u[16])
{
	struct bh_services *r = &j->result;
	unsigned i = 0;
	while (i < r->n_uuids && memcmp(r->uuids[i], u, 16))
		i++;
	if (i < r->n_uuids)
		return;
	if (BH_BOUND(BH_B_ATT_UUIDS_FULL, r->n_uuids >= BH_DEV_UUIDS)) {
		r->cut = true;
		return;
	}
	memcpy(r->uuids[r->n_uuids++], u, 16);
}

static void read_by_type(struct bh_att *a, struct bh_att_bearer *b, uint16_t type, uint16_t start, uint16_t end)
{
	uint8_t p[7] = { TYPE_REQ };
	put_le16(p + 1, start);
	put_le16(p + 3, end);
	put_le16(p + 5, type);
	request(a, b, p, sizeof p);
}

// Sends the request of the step the job is at, or ends it.
static void step(struct bh_att *a, struct bh_att_bearer *b, uint8_t next)
{
	struct bh_att_job *j = job_of(a, b);
	if (!j)
		return;
	j->step = next;
	if (next == STEP_MTU) {
		uint8_t p[3] = { MTU_REQ };
		put_le16(p + 1, BH_ATT_MTU);
		request(a, b, p, sizeof p);
	} else if (next == STEP_SERVICES) { // Part G 4.4.1
		uint8_t p[7] = { GROUP_REQ };
		put_le16(p + 1, j->next);
		put_le16(p + 3, 0xFFFF);
		put_le16(p + 5, T_PRIMARY);
		request(a, b, p, sizeof p);
	} else if (next == STEP_NAME) {
		read_by_type(a, b, C_NAME, 1, 0xFFFF);
	} else if (next == STEP_NAME_MORE) {
		uint8_t p[5] = { BLOB_REQ };
		put_le16(p + 1, j->name_handle);
		put_le16(p + 3, j->name_len);
		request(a, b, p, sizeof p);
	} else if (next == STEP_APPEARANCE) {
		read_by_type(a, b, C_APPEARANCE, 1, 0xFFFF);
	} else if (next == STEP_PNP && j->info_start) {
		read_by_type(a, b, C_PNP_ID, j->info_start, j->info_end);
	} else {
		finish(a, b, 0);
	}
}

// The other side answered with something that cannot be an answer.
static void broken(struct bh_att *a, struct bh_att_bearer *b)
{
	b->broken = true;
	b->req_len = 0;
	b->req_unsent = false;
	finish(a, b, -BH_E_PROTO);
}

static void append_name(struct bh_att_job *j, const uint8_t *p, size_t n)
{
	size_t room = sizeof j->name - j->name_len;
	if (BH_BOUND(BH_B_ATT_NAME_ROOM, n > room))
		n = room;
	if (n)
		memcpy(j->name + j->name_len, p, n);
	j->name_len = (uint16_t)(j->name_len + n);
}

// A Read By Group Type Response about primary services (3.4.4.10).
static void services(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	struct bh_att_job *j = job_of(a, b);
	size_t item = n >= 2 ? p[1] : 0;
	if (BH_BOUND(BH_B_ATT_GROUP_ITEM, item != 6 && item != 20) || item < 6 ||
	    BH_BOUND(BH_B_ATT_GROUP_NONE, n - 2 < item) || BH_BOUND(BH_B_ATT_GROUP_WHOLE, (n - 2) % item != 0)) {
		broken(a, b);
		return;
	}
	uint8_t info[16];
	bh_uuid16(info, S_DEVICE_INFO);
	uint32_t from = j->next; // the lowest handle the next service may start at
	for (size_t at = 2; at + item <= n; at += item) {
		uint16_t start = le16(p + at), end = le16(p + at + 2);
		if (BH_BOUND(BH_B_ATT_GROUP_START, start < from) || BH_BOUND(BH_B_ATT_GROUP_END, end < start)) {
			broken(a, b);
			return;
		}
		uint8_t u[16] = { 0 };
		if (item == 6 || item == 20)
			uuid_of(u, p + at + 4, item == 6 ? 2 : 16);
		add_service(j, u);
		if (!j->info_start && !memcmp(u, info, 16)) {
			j->info_start = start;
			j->info_end = end;
		}
		from = (uint32_t)end + 1;
	}
	if (from > 0xFFFF) {
		step(a, b, STEP_NAME);
		return;
	}
	j->next = (uint16_t)from;
	step(a, b, STEP_SERVICES);
}

// The first value of a Read By Type Response (3.4.4.2), within the handles asked for.
static void typed_value(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	struct bh_att_job *j = job_of(a, b);
	uint16_t lo = le16(b->req + 1), hi = le16(b->req + 3);
	size_t item = n >= 2 ? p[1] : 0;
	if (BH_BOUND(BH_B_ATT_TYPE_ITEM, item < 2) ||
	    BH_BOUND(BH_B_ATT_TYPE_WHOLE, item && (n < 2 + item || (n - 2) % item != 0))) {
		broken(a, b);
		return;
	}
	uint16_t h = le16(p + 2);
	if (BH_BOUND(BH_B_ATT_TYPE_LOW, h < lo) || BH_BOUND(BH_B_ATT_TYPE_HIGH, h > hi)) {
		broken(a, b);
		return;
	}
	const uint8_t *v = p + 4;
	size_t len = item - 2;
	if (j->step == STEP_NAME) {
		j->name_handle = h;
		append_name(j, v, len);
		// as much as a response carries: there may be more (3.4.4.2)
		size_t most = b->mtu - 4u < 253 ? b->mtu - 4u : 253;
		step(a, b, len >= most && j->name_len < BH_NAME_MAX ? STEP_NAME_MORE : STEP_APPEARANCE);
	} else if (j->step == STEP_APPEARANCE) {
		if (!BH_BOUND(BH_B_ATT_APPEARANCE_LEN, len != 2) && len >= 2) {
			j->result.has_appearance = true;
			j->result.appearance = le16(v);
		}
		step(a, b, STEP_PNP);
	} else {
		// Device Information Service 1.1, 3.9: source, vendor, product, version
		if (!BH_BOUND(BH_B_ATT_PNP_LEN, len != 7) && len >= 7 &&
		    !BH_BOUND(BH_B_ATT_PNP_SOURCE, v[0] != 1 && v[0] != 2)) {
			j->result.has_id = true;
			j->result.id = (struct bh_device_id){ v[0], le16(v + 1), le16(v + 3), le16(v + 5) };
		}
		finish(a, b, 0);
	}
}

static uint16_t smaller_mtu(uint16_t theirs)
{
	if (BH_BOUND(BH_B_ATT_MTU_FLOOR, theirs < MTU_MIN))
		return MTU_MIN;
	return BH_BOUND(BH_B_ATT_MTU_CEIL, theirs > BH_ATT_MTU) ? BH_ATT_MTU : theirs;
}

// What came for the request that is out.
static void response(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	struct bh_att_job *j = job_of(a, b);
	if (!j || BH_BOUND(BH_B_ATT_RSP_STRAY, !b->req_len || b->req_unsent))
		return;
	uint8_t code = 0;
	if (p[0] == ERROR_RSP) {
		if (BH_BOUND(BH_B_ATT_ERROR_LEN, n != 5) || n < 5 || BH_BOUND(BH_B_ATT_ERROR_REQ, p[1] != b->req[0])) {
			broken(a, b);
			return;
		}
		code = p[4];
	} else if (BH_BOUND(BH_B_ATT_RSP_OPCODE, p[0] != b->req[0] + 1) ||
		   BH_BOUND(BH_B_ATT_RSP_LONG, n > b->mtu)) {
		broken(a, b);
		return;
	}
	b->req_len = 0;

	if (j->step == STEP_MTU) { // 3.4.2, Part G 4.3.1
		if (p[0] != ERROR_RSP && (BH_BOUND(BH_B_ATT_MTU_RSP_LEN, n != 3) || n < 3)) {
			broken(a, b);
			return;
		}
		if (p[0] != ERROR_RSP)
			b->mtu = smaller_mtu(le16(p + 1));
		else if (b->peer_mtu)
			b->mtu = smaller_mtu(b->peer_mtu);
		b->mtu_done = true;
		step(a, b, STEP_SERVICES);
	} else if (p[0] == ERROR_RSP) {
		if (j->step == STEP_SERVICES) {
			// no more of them, or not for us: what was found stays
			if (code == E_NOT_FOUND || code == E_READ || code == E_AUTHEN || code == E_AUTHOR ||
			    code == E_KEY_SIZE || code == E_ENCRYPT)
				step(a, b, STEP_NAME);
			else
				finish(a, b, -BH_E_IO);
		} else { // a value that cannot be read is left out
			step(a, b,
			     j->step == STEP_NAME || j->step == STEP_NAME_MORE ? STEP_APPEARANCE
			     : j->step == STEP_APPEARANCE                      ? STEP_PNP
									       : STEP_PNP + 1);
		}
	} else if (j->step == STEP_SERVICES) {
		services(a, b, p, n);
	} else if (j->step == STEP_NAME_MORE) {
		append_name(j, p + 1, n - 1);
		step(a, b, n >= b->mtu && j->name_len < BH_NAME_MAX ? STEP_NAME_MORE : STEP_APPEARANCE);
	} else {
		typed_value(a, b, p, n);
	}
}

// ---- the server ----
// GAP: service, Device Name, Appearance; GATT: service (Vol 3 Part C 12, Part G 7).
#define N_ATTR 6u

static uint16_t type_of(unsigned h)
{
	static const uint16_t t[N_ATTR] = { T_PRIMARY, T_CHARACTERISTIC, C_NAME,
					    T_CHARACTERISTIC, C_APPEARANCE, T_PRIMARY };
	return t[h - 1];
}
// The last handle of the group that starts at h.
static uint16_t group_end(unsigned h) { return h == 1 ? 5 : h == 2 ? 3 : h == 4 ? 5 : (uint16_t)h; }

// The value of attribute h: tmp holds it if it is not the name.
static const uint8_t *value_of(const struct bh_att *a, unsigned h, uint8_t tmp[5], size_t *n)
{
	switch (h) {
	case 1:
		put_le16(tmp, S_GAP), *n = 2;
		break;
	case 2:
	case 4: // Part G 3.3.1: properties (read), value handle, UUID
		tmp[0] = 0x02;
		put_le16(tmp + 1, h + 1);
		put_le16(tmp + 3, h == 2 ? C_NAME : C_APPEARANCE);
		*n = 5;
		break;
	case 3:
		*n = a->name_len;
		return (const uint8_t *)a->name;
	case 5:
		put_le16(tmp, a->appearance), *n = 2;
		break;
	default:
		put_le16(tmp, S_GATT), *n = 2;
		break;
	}
	return tmp;
}

// A request's type field, of 2 or 16 bytes, as a 16 bit one: 0 if it is none of those.
static uint16_t type_in(const uint8_t *p, size_t n)
{
	static const uint8_t base[12] = { 0xFB, 0x34, 0x9B, 0x5F, 0x80, 0, 0, 0x80, 0, 0x10, 0, 0 };
	if (n == 2)
		return le16(p);
	if (memcmp(p, base, sizeof base) || p[14] || p[15])
		return 0;
	return le16(p + 12);
}

static void refuse(struct bh_att_bearer *b, uint8_t opcode, uint16_t h, uint8_t code)
{
	b->rsp[0] = ERROR_RSP;
	b->rsp[1] = opcode;
	put_le16(b->rsp + 2, h);
	b->rsp[4] = code;
	b->rsp_len = 5;
}

// Copies as much of a value as the response has room for.
static void put_value(struct bh_att_bearer *b, const uint8_t *v, size_t n)
{
	size_t room = (size_t)b->mtu - b->rsp_len;
	if (BH_BOUND(BH_B_ATT_PUT_ROOM, n > room))
		n = room;
	if (n)
		memcpy(b->rsp + b->rsp_len, v, n);
	b->rsp_len = (uint16_t)(b->rsp_len + n);
}

static bool length_ok(uint8_t op, size_t n)
{
	switch (op) {
	case MTU_REQ:
	case READ_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_3, n != 3);
	case FIND_INFO_REQ:
	case BLOB_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_5, n != 5);
	case FIND_VALUE_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_VALUE, n < 7);
	case TYPE_REQ:
	case GROUP_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_TYPE, n != 7 && n != 21);
	case MULTIPLE_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_MULTIPLE, n < 5 || !(n & 1));
	case WRITE_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_WRITE, n < 3);
	case PREPARE_REQ:
		return !BH_BOUND(BH_B_ATT_LEN_PREPARE, n < 5);
	default:
		return true; // not ours: refused as unsupported
	}
}

// Whether the other side of this bearer may see the value of attribute h.
static bool may_read(const struct bh_att *a, const struct bh_att_bearer *b, unsigned h)
{
	return !BH_BOUND(BH_B_ATT_NAME_HIDDEN, h == 3 && a->name_readable && !a->name_readable(a->name_ctx, b->handle));
}

// The requests that name a range of handles.
static void in_range(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	uint8_t op = p[0], tmp[5];
	uint16_t start = le16(p + 1), end = le16(p + 3);
	if (BH_BOUND(BH_B_ATT_RANGE_ZERO, start == 0) || BH_BOUND(BH_B_ATT_RANGE_ORDER, start > end)) {
		refuse(b, op, start, E_HANDLE);
		return;
	}
	unsigned last = end < N_ATTR ? end : N_ATTR;
	uint16_t type = op == TYPE_REQ || op == GROUP_REQ ? type_in(p + 5, n - 5) : 0;
	if (op == FIND_VALUE_REQ)
		type = le16(p + 5);
	if (op == GROUP_REQ && type != T_PRIMARY && type != T_SECONDARY) { // Part G 2.5.3
		refuse(b, op, start, E_GROUP);
		return;
	}
	b->rsp[0] = (uint8_t)(op + 1);
	b->rsp_len = op == FIND_VALUE_REQ ? 1 : 2;
	size_t head = b->rsp_len, item = 0;
	for (unsigned h = start ? start : 1; h <= last; h++) {
		size_t len;
		const uint8_t *v = value_of(a, h, tmp, &len);
		if (op != FIND_INFO_REQ && type_of(h) != type)
			continue;
		// The name read by its type or looked for by its value: not for everyone.
		if ((op == TYPE_REQ || op == FIND_VALUE_REQ) && !may_read(a, b, h)) {
			if (b->rsp_len == head) {
				refuse(b, op, (uint16_t)h, E_AUTHEN);
				return;
			}
			break;
		}
		if (op == FIND_VALUE_REQ && (len != n - 7 || (len && memcmp(v, p + 7, len))))
			continue;
		uint8_t at[4];
		put_le16(at, h);
		put_le16(at + 2, op == FIND_INFO_REQ ? type_of(h) : group_end(h));
		size_t size;
		if (op == TYPE_REQ) { // values of one length only, each cut to fit (3.4.4.2)
			size_t most = b->mtu - 4u < 253 ? b->mtu - 4u : 253;
			if (BH_BOUND(BH_B_ATT_TYPE_CUT, len > most))
				len = most;
			size = 2 + len;
		} else {
			size = op == GROUP_REQ ? 4 + len : 4;
		}
		if (item && (size != item || BH_BOUND(BH_B_ATT_ITEMS_ROOM, b->rsp_len + size > b->mtu)))
			break;
		item = size;
		put_value(b, at, op == TYPE_REQ ? 2 : 4);
		if (op == TYPE_REQ || op == GROUP_REQ)
			put_value(b, v, len);
	}
	if (b->rsp_len == head) {
		refuse(b, op, start, E_NOT_FOUND);
		return;
	}
	if (op == FIND_INFO_REQ)
		b->rsp[1] = 1; // 16 bit UUIDs
	else if (op != FIND_VALUE_REQ)
		b->rsp[1] = (uint8_t)item;
}

static bool handle_ok(uint16_t h) { return !BH_BOUND(BH_B_ATT_HANDLE, h < 1 || h > N_ATTR); }

// A request of the other side, of n bytes: the answer is left in b->rsp.
static void serve(struct bh_att *a, struct bh_att_bearer *b, const uint8_t *p, size_t n)
{
	uint8_t op = p[0], tmp[5];
	size_t len;
	if (BH_BOUND(BH_B_ATT_REQ_LONG, n > b->mtu) || !length_ok(op, n)) {
		refuse(b, op, 0, E_PDU);
		return;
	}
	switch (op) {
	case MTU_REQ: // 3.4.2: once; while ours is out, ours decides when it applies
		b->rsp[0] = MTU_RSP;
		put_le16(b->rsp + 1, BH_ATT_MTU);
		b->rsp_len = 3;
		if (BH_BOUND(BH_B_ATT_MTU_AGAIN, b->peer_mtu || b->mtu_done))
			return;
		b->peer_mtu = le16(p + 1) < MTU_MIN ? MTU_MIN : le16(p + 1);
		if (!BH_BOUND(BH_B_ATT_MTU_PENDING, b->req_len && b->req[0] == MTU_REQ)) {
			b->mtu = smaller_mtu(le16(p + 1));
			b->mtu_done = true;
		}
		return;
	case FIND_INFO_REQ:
	case FIND_VALUE_REQ:
	case TYPE_REQ:
	case GROUP_REQ:
		in_range(a, b, p, n);
		return;
	case READ_REQ:
	case BLOB_REQ: {
		uint16_t h = le16(p + 1), offset = op == BLOB_REQ ? le16(p + 3) : 0;
		if (!handle_ok(h)) {
			refuse(b, op, h, E_HANDLE);
			return;
		}
		if (!may_read(a, b, h)) {
			refuse(b, op, h, E_AUTHEN);
			return;
		}
		const uint8_t *v = value_of(a, h, tmp, &len);
		if (BH_BOUND(BH_B_ATT_OFFSET, offset > len)) {
			refuse(b, op, h, E_OFFSET);
			return;
		}
		if (offset > len)
			offset = (uint16_t)len; // a mutated build may get here
		b->rsp[0] = (uint8_t)(op + 1);
		b->rsp_len = 1;
		put_value(b, v + offset, len - offset);
		return;
	}
	case MULTIPLE_REQ:
		b->rsp[0] = MULTIPLE_RSP;
		b->rsp_len = 1;
		for (size_t at = 1; at + 2 <= n; at += 2) {
			uint16_t h = le16(p + at);
			if (!handle_ok(h)) {
				refuse(b, op, h, E_HANDLE);
				return;
			}
			if (!may_read(a, b, h)) {
				refuse(b, op, h, E_AUTHEN);
				return;
			}
			const uint8_t *v = value_of(a, h, tmp, &len);
			put_value(b, v, len);
		}
		return;
	case WRITE_REQ:
	case PREPARE_REQ: { // nothing may be written
		uint16_t h = le16(p + 1);
		refuse(b, op, h, handle_ok(h) ? E_WRITE : E_HANDLE);
		return;
	}
	default:
		refuse(b, op, 0, E_UNSUPPORTED);
	}
}

// ---- the channel ----
static void att_open(void *arg, int ch, uint16_t mtu)
{
	struct bh_att *a = arg;
	(void)mtu; // the ATT_MTU is what the two sides say (3.4.2)
	struct bh_att_bearer *b = bearer_of(a, 0);
	int handle = bh_l2cap_handle(a->l2cap, ch);
	if (!b || handle < 0) // a bearer for every link: cannot happen
		return;
	memset(b, 0, sizeof *b);
	b->ch = ch;
	b->handle = (uint16_t)handle;
	b->mtu = MTU_MIN;
}

static void att_rx(void *arg, int ch, const uint8_t *p, size_t n)
{
	struct bh_att *a = arg;
	struct bh_att_bearer *b = bearer_of(a, ch);
	if (!b || BH_BOUND(BH_B_ATT_DEAD_RX, b->dead) || BH_BOUND(BH_B_ATT_EMPTY, n == 0))
		return;
	a->now = a->l2cap->now;
	switch (p[0]) {
	case ERROR_RSP:
	case MTU_RSP:
	case FIND_INFO_RSP:
	case FIND_VALUE_RSP:
	case TYPE_RSP:
	case READ_RSP:
	case BLOB_RSP:
	case MULTIPLE_RSP:
	case GROUP_RSP:
	case WRITE_RSP:
	case PREPARE_RSP:
	case EXECUTE_RSP:
	case MULTIPLE_VAR_RSP:
		response(a, b, p, n);
		return;
	case INDICATE: // 3.4.7.2: confirmed, whatever it says
		b->confirm_owed = true;
		flush(a, b);
		return;
	case NOTIFY:
	case MULTIPLE_NOTIFY:
	case CONFIRM:
		return;
	}
	if (BH_BOUND(BH_B_ATT_COMMAND, p[0] & COMMAND_FLAG))
		return;
	// one request at a time (3.3.2): another before our answer has gone is not taken
	if (BH_BOUND(BH_B_ATT_REQ_PENDING, b->rsp_len != 0))
		return;
	serve(a, b, p, n);
	flush(a, b);
}

static void att_closed(void *arg, int ch, int reason)
{
	struct bh_att *a = arg;
	(void)reason;
	struct bh_att_bearer *b = bearer_of(a, ch);
	if (!b)
		return;
	b->ch = 0;
	b->req_len = 0;
	b->req_unsent = false;
	finish(a, b, -BH_E_PIPE);
}

static void att_writable(void *arg, int ch)
{
	struct bh_att_bearer *b = bearer_of(arg, ch);
	if (b)
		flush(arg, b);
}

static const struct bh_chan_ops att_ops = { att_open, att_rx, att_closed, att_writable };

// ---- the user ----
void bh_att_guard_name(struct bh_att *a, bool (*readable)(void *ctx, uint16_t handle), void *ctx)
{
	a->name_readable = readable;
	a->name_ctx = ctx;
}

void bh_att_set_name(struct bh_att *a, const char *name)
{
	size_t n = 0;
	while (name && n < 4 * BH_NAME_MAX && name[n])
		n++;
	a->name_len = (uint16_t)bh_utf8_clean(a->name, sizeof a->name, (const uint8_t *)name, n);
}

void bh_att_init(struct bh_att *a, struct bh_l2cap *l2cap, struct bh_links *links, const char *name,
		 uint16_t appearance)
{
	memset(a, 0, sizeof *a);
	a->l2cap = l2cap;
	a->links = links;
	a->appearance = appearance;
	bh_att_set_name(a, name);
	bh_l2cap_fixed(l2cap, BH_CID_ATT, &att_ops, a);
}

int bh_gatt_browse(struct bh_att *a, uint16_t handle, bh_services_fn done, void *arg, uint64_t now)
{
	struct bh_att_bearer *b = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (a->bearer[i].ch && a->bearer[i].handle == handle)
			b = &a->bearer[i];
	if (!b)
		return -BH_E_NOENT;
	if (BH_BOUND(BH_B_ATT_UNUSABLE, b->dead || b->broken))
		return -BH_E_PIPE;
	if (BH_BOUND(BH_B_ATT_ONE, b->job != 0))
		return -BH_E_AGAIN;
	unsigned i = 0;
	while (i < BH_CONN_MAX + 1 && a->job[i].state != J_FREE)
		i++;
	if (i == BH_CONN_MAX + 1)
		return -BH_E_NOBUFS;
	struct bh_att_job *j = &a->job[i];
	memset(j, 0, sizeof *j);
	j->state = J_RUNNING;
	j->next = 1;
	j->done = done;
	j->arg = arg;
	j->deadline = now + BH_GATT_BROWSE_NS;
	b->job = (uint8_t)(i + 1);
	a->now = now;
	j->starting = true;
	step(a, b, BH_BOUND(BH_B_ATT_MTU_ONCE, b->mtu_done) ? STEP_SERVICES : STEP_MTU);
	j->starting = false;
	return 0;
}

void bh_att_tick(struct bh_att *a, uint64_t now)
{
	a->now = now;
	for (unsigned i = 0; i < BH_CONN_MAX + 1; i++)
		if (a->job[i].state == J_OWED)
			report(&a->job[i]);
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct bh_att_bearer *b = &a->bearer[i];
		const struct bh_att_job *j = b->ch ? job_of(a, b) : NULL;
		if (!j || (BH_BOUND(BH_B_ATT_TIMEOUT, !b->req_len || now < b->req_deadline) &&
			   BH_BOUND(BH_B_ATT_BROWSE_TIME, now < j->deadline)))
			continue;
		// 3.3.3: no more on this bearer, so none of the link is any use
		uint16_t handle = b->handle;
		b->dead = true;
		b->req_len = 0;
		b->req_unsent = false;
		b->confirm_owed = false;
		b->rsp_len = 0;
		finish(a, b, -BH_E_TIMEDOUT);
		bh_link_disconnect(a->links, handle, 0x13, now);
	}
}

uint64_t bh_att_next(const struct bh_att *a)
{
	uint64_t next_at = NEVER;
	for (unsigned i = 0; i < BH_CONN_MAX + 1; i++) {
		const struct bh_att_job *j = &a->job[i];
		uint64_t at = j->state == J_OWED ? 0 : j->state == J_RUNNING ? j->deadline : NEVER;
		if (at < next_at)
			next_at = at;
	}
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_att_bearer *b = &a->bearer[i];
		if (b->ch && b->job && b->req_len && b->req_deadline < next_at)
			next_at = b->req_deadline;
	}
	return next_at;
}
