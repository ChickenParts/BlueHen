// Inquiry, remote names, LE scanning and advertising: of scripted peers and of the
// other controllers on the air. Section numbers are Core 6.0 Vol 4 Part E.
#include "int.h"

#define AIR_RSSI (-40)

// Vol 6 Part B 4.3.3: directed advertising (7.8.5 types 1 and 4) is reported only to a
// scanner whose own address is the target.
static bool addressed(const struct btsim *s, const struct btsim *o)
{
	if (o->adv.type != 1 && o->adv.type != 4)
		return true;
	uint8_t own = s->scan.own_type & 1u;
	return !BH_BOUND(BH_B_SIM_SCAN_DIRECTED,
			 o->adv.peer_type != own || memcmp(o->adv.peer, own ? s->random_addr : s->cfg.addr, 6) != 0);
}

// The i-th thing that could be heard: the scripted peers, then the controllers on the
// air, described as a peer is. False if it is not there or not doing that.
static bool candidate(const struct btsim *s, unsigned i, bool le, struct btsim_peer *out)
{
	if (i < s->cfg.n_peers) {
		*out = s->cfg.peers[i];
		return le ? out->le : out->classic;
	}
	const struct btsim *o = btsim_other(s, i - s->cfg.n_peers);
	if (!o)
		return false;
	memset(out, 0, sizeof *out);
	out->rssi = AIR_RSSI;
	if (le) { // what it advertises, under the address it advertises with
		if (!o->adv.enabled || !addressed(s, o))
			return false;
		out->random = o->adv.own_type & 1u;
		memcpy(out->addr, out->random ? o->random_addr : o->cfg.addr, 6);
		memcpy(out->adv, o->adv.data, o->adv.data_len);
		out->adv_len = o->adv.data_len;
		memcpy(out->rsp, o->adv.rsp, o->adv.rsp_len);
		out->rsp_len = o->adv.rsp_len;
	} else {
		if (!(o->scan_enable & 1u)) // 7.3.18: inquiry scan
			return false;
		memcpy(out->addr, o->cfg.addr, 6);
		out->cod = o->class_of_dev[0] | (uint32_t)o->class_of_dev[1] << 8 | (uint32_t)o->class_of_dev[2] << 16;
		memcpy(out->eir, o->eir, sizeof out->eir);
	}
	return true;
}

static unsigned candidates(const struct btsim *s) { return s->cfg.n_peers + (s->air ? s->air->n : 0); }

// ---- inquiry ----
static void do_inquiry(struct btsim *s, const uint8_t *a) // 7.1.1: LAP (3), length, number of responses
{
	uint32_t lap = (uint32_t)a[0] | (uint32_t)a[1] << 8 | (uint32_t)a[2] << 16;
	if (BH_BOUND(BH_B_SIM_INQ_PARAM, lap < 0x9E8B00 || lap > 0x9E8B3F || a[3] < 1 || a[3] > 0x30)) {
		btsim_cs(s, BH_OP_INQUIRY, ST_INVALID);
		return;
	}
	if (BH_BOUND(BH_B_SIM_INQ_BUSY, s->inquiry.running) ||
	    BH_BOUND(BH_B_SIM_REFUSE_INQ, s->cfg.refuse_scan_during_inquiry && s->scan.enabled)) {
		btsim_cs(s, BH_OP_INQUIRY, ST_DISALLOWED);
		return;
	}
	btsim_cs(s, BH_OP_INQUIRY, ST_OK);
	s->st.inquiries++;
	s->inquiry.running = true;
	s->inquiry.end = s->now + a[3] * INQUIRY_UNIT;
	s->inquiry.next_at = s->now + REPORT_GAP;
	s->inquiry.next_peer = 0;
	s->inquiry.max = a[4];
	s->inquiry.found = 0;
}

static bool has_eir(const struct btsim_peer *p) { return p->eir[0] != 0; }

// One response per event, in the format the inquiry mode asks for (7.3.50): 7.7.2,
// 7.7.33 and 7.7.38 give address (6), page scan repetition mode, reserved octets,
// class (3), clock offset (2), then RSSI and the 240 byte response where present.
static void inquiry_result(struct btsim *s, const struct btsim_peer *p)
{
	uint8_t m[255];
	memset(m, 0, sizeof m);
	m[0] = 1;
	memcpy(m + 1, p->addr, 6);
	m[7] = 1; // page scan repetition mode R1
	size_t cod = s->inquiry_mode == 0 ? 10 : 9;
	m[cod] = (uint8_t)p->cod;
	m[cod + 1] = (uint8_t)(p->cod >> 8);
	m[cod + 2] = (uint8_t)(p->cod >> 16);
	if (s->inquiry_mode == 0) {
		btsim_evt(s, BH_EV_INQUIRY_RESULT, m, 15);
		return;
	}
	m[14] = (uint8_t)p->rssi;
	if (s->inquiry_mode == 2 && has_eir(p)) {
		memcpy(m + 15, p->eir, BTSIM_EIR_LEN);
		btsim_evt(s, BH_EV_EXTENDED_INQUIRY_RESULT, m, 255);
	} else {
		btsim_evt(s, BH_EV_INQUIRY_RESULT_RSSI, m, 15);
	}
}

// The next one from i on that answers an inquiry, or candidates() if none is left.
static unsigned next_classic(const struct btsim *s, unsigned i, struct btsim_peer *p)
{
	while (i < candidates(s) && !candidate(s, i, false, p))
		i++;
	return i;
}

static bool results_left(const struct btsim *s)
{
	struct btsim_peer p;
	if (s->inquiry.max && s->inquiry.found >= s->inquiry.max)
		return false;
	return next_classic(s, s->inquiry.next_peer, &p) < candidates(s);
}

static void inquiry_tick(struct btsim *s)
{
	if (!s->inquiry.running)
		return;
	while (results_left(s) && s->now >= s->inquiry.next_at && s->inquiry.next_at < s->inquiry.end) {
		struct btsim_peer p;
		unsigned i = next_classic(s, s->inquiry.next_peer, &p);
		s->inquiry.next_peer = i + 1;
		s->inquiry.found++;
		s->inquiry.next_at += REPORT_GAP;
		inquiry_result(s, &p);
	}
	if (s->now >= s->inquiry.end) {
		s->inquiry.running = false;
		uint8_t ok = ST_OK;
		btsim_evt(s, BH_EV_INQUIRY_COMPLETE, &ok, 1);
	}
}

// ---- remote names ----
static const struct btsim_peer *classic_peer(const struct btsim *s, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (s->cfg.peers[i].classic && memcmp(s->cfg.peers[i].addr, addr, 6) == 0)
			return &s->cfg.peers[i];
	return NULL;
}

// Another controller that answers a page with this address.
static const struct btsim *paged(const struct btsim *s, const uint8_t addr[6])
{
	for (unsigned i = 0; s->air && i < s->air->n; i++) {
		const struct btsim *o = btsim_other(s, i);
		if (o && (o->scan_enable & 2u) && memcmp(o->cfg.addr, addr, 6) == 0)
			return o;
	}
	return NULL;
}

static void name_complete(struct btsim *s, uint8_t status, const void *name, size_t len) // 7.7.7
{
	uint8_t m[255];
	memset(m, 0, sizeof m);
	m[0] = status;
	memcpy(m + 1, s->name_req.addr, 6);
	if (len)
		memcpy(m + 7, name, len);
	s->name_req.pending = false;
	btsim_evt(s, BH_EV_REMOTE_NAME_COMPLETE, m, sizeof m);
}

static void name_tick(struct btsim *s)
{
	if (!s->name_req.pending || s->now < s->name_req.at)
		return;
	const struct btsim_peer *p = classic_peer(s, s->name_req.addr);
	const struct btsim *o = paged(s, s->name_req.addr);
	if (s->name_req.cancelled) {
		name_complete(s, ST_UNKNOWN_CONN, NULL, 0);
	} else if (p) {
		name_complete(s, ST_OK, p->name, strnlen(p->name, BTSIM_NAME_LEN));
	} else if (o) { // 7.7.50: the host features come with a name request's connection
		uint8_t m[14];
		memcpy(m, s->name_req.addr, 6);
		btsim_features(o, 1, m + 6);
		btsim_evt(s, 0x3D, m, sizeof m);
		name_complete(s, ST_OK, o->local_name, strnlen((const char *)o->local_name, BTSIM_NAME_LEN));
	} else if (s->air && s->now < s->name_req.timeout) {
		s->name_req.at = s->now + AIR_POLL;
	} else {
		name_complete(s, ST_PAGE_TIMEOUT, NULL, 0);
	}
}

// ---- advertising reports ----
static bool in_accept(const struct btsim *s, uint8_t type, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->n_accept; i++)
		if (s->accept[i][0] == type && memcmp(s->accept[i] + 1, addr, 6) == 0)
			return true;
	return false;
}

// 7.7.65.2 with one report: number, event type, address type, address, length, data, RSSI.
static void adv_report(struct btsim *s, const struct btsim_peer *p, uint8_t type, const uint8_t *data, uint8_t len)
{
	uint8_t m[11 + BTSIM_ADV_MAX];
	m[0] = 1;
	m[1] = type;
	m[2] = p->random ? 1 : 0;
	memcpy(m + 3, p->addr, 6);
	m[9] = len;
	memcpy(m + 10, data, len);
	m[10 + len] = (uint8_t)p->rssi;
	btsim_le_evt(s, BH_LE_EV_ADVERTISING_REPORT, m, 11u + len);
	s->st.adv_reports++;
}

static bool peer_due(const struct btsim *s, unsigned i, struct btsim_peer *p)
{
	if (!s->scan.enabled || !candidate(s, i, true, p))
		return false;
	if (BH_BOUND(BH_B_SIM_DUP_FILTER, s->scan.filter_dup && s->reported[i]))
		return false;
	return !BH_BOUND(BH_B_SIM_POLICY, (s->scan.policy & 1u) && !in_accept(s, p->random ? 1 : 0, p->addr));
}

// The report types of another controller, by its advertising type (7.8.5): 0 ADV_IND,
// 1 and 4 ADV_DIRECT_IND, 2 ADV_SCAN_IND, 3 ADV_NONCONN_IND.
static uint8_t report_type(uint8_t adv_type)
{
	static const uint8_t t[5] = { 0, 1, 2, 3, 1 };
	return t[adv_type < 5 ? adv_type : 0];
}

static void adv_tick(struct btsim *s)
{
	struct btsim_peer p;
	for (unsigned i = 0; i < candidates(s); i++) {
		if (!peer_due(s, i, &p) || s->now < s->next_adv[i])
			continue;
		uint8_t type = i < s->cfg.n_peers ? 0 : s->air->dev[i - s->cfg.n_peers]->adv.type;
		s->next_adv[i] = s->now + (p.interval_ms ? p.interval_ms : BTSIM_ADV_MS) * MS;
		s->reported[i] = true;
		adv_report(s, &p, report_type(type), p.adv, p.adv_len);
		// Scannable: ADV_IND and ADV_SCAN_IND.
		if (s->scan.type == 1 && p.rsp_len && (type == 0 || type == 2))
			adv_report(s, &p, 4, p.rsp, p.rsp_len); // SCAN_RSP
	}
}

// ---- commands ----
static void scan_commands(struct btsim *s, uint16_t op, const uint8_t *a)
{
	if (op == BH_OP_LE_SET_SCAN_PARAMETERS) { // 7.8.10: type, interval, window, own address type, policy
		uint16_t iv = get16(a + 1), wd = get16(a + 3);
		if (BH_BOUND(BH_B_SIM_SCAN_DISALLOW, s->scan.enabled)) {
			btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
		} else if (BH_BOUND(BH_B_SIM_SCAN_PARAM,
				    a[0] > 1 || iv > 0x4000 || wd < 0x0004 || wd > iv || a[5] > 3 || a[6] > 3)) {
			btsim_cc(s, op, ST_INVALID, NULL, 0);
		} else {
			s->scan.type = a[0];
			s->scan.own_type = a[5];
			s->scan.policy = a[6];
			btsim_cc(s, op, ST_OK, NULL, 0);
		}
		return;
	}
	// 7.8.11: enable, filter duplicates
	if (BH_BOUND(BH_B_SIM_SCAN_ENABLE, a[0] > 1 || a[1] > 1)) {
		btsim_cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	if (a[0] == 1 && BH_BOUND(BH_B_SIM_SCAN_ADDR, !btsim_has_own_address(s, s->scan.own_type))) {
		btsim_cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	if (a[0] == 1 && BH_BOUND(BH_B_SIM_REFUSE_SCAN, s->cfg.refuse_scan_during_inquiry && s->inquiry.running)) {
		btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
		return;
	}
	if (a[0] == 1 && !s->scan.enabled) { // a restarted scan reports every peer again, at once
		memset(s->next_adv, 0, sizeof s->next_adv);
		memset(s->reported, 0, sizeof s->reported);
	}
	s->scan.enabled = a[0] == 1;
	s->scan.filter_dup = a[1];
	btsim_cc(s, op, ST_OK, NULL, 0);
}

// 7.8.5: interval minimum and maximum, type, own address type, peer address type and
// address, channel map, filter policy.
static void adv_params(struct btsim *s, uint16_t op, const uint8_t *a)
{
	uint16_t min = get16(a), max = get16(a + 2);
	if (BH_BOUND(BH_B_SIM_ADV_BUSY, s->adv.enabled)) {
		btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
	} else if (BH_BOUND(BH_B_SIM_ADV_PARAM, a[4] > 4 || a[5] > 3 || a[6] > 1 || !(a[13] & 7u) || a[13] > 7 ||
							 a[14] > 3 || (a[4] != 1 && (min < 0x20 || max > 0x4000 || min > max)))) {
		btsim_cc(s, op, ST_INVALID, NULL, 0);
	} else {
		s->adv.type = a[4];
		s->adv.own_type = a[5];
		s->adv.peer_type = a[6];
		memcpy(s->adv.peer, a + 7, 6);
		btsim_cc(s, op, ST_OK, NULL, 0);
	}
}

bool btsim_scan_cmd(struct btsim *s, uint16_t op, const uint8_t *a)
{
	switch (op) {
	case BH_OP_INQUIRY:
		do_inquiry(s, a);
		break;
	case BH_OP_INQUIRY_CANCEL: // 7.1.2: no Inquiry Complete follows
		if (BH_BOUND(BH_B_SIM_INQ_CANCEL, !s->inquiry.running)) {
			btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			s->inquiry.running = false;
			btsim_cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case BH_OP_REMOTE_NAME_REQUEST: // 7.1.19: address, repetition mode, reserved, clock offset
		if (BH_BOUND(BH_B_SIM_NAME_BUSY, s->name_req.pending)) {
			btsim_cs(s, op, ST_DISALLOWED);
		} else {
			btsim_cs(s, op, ST_OK);
			s->st.name_requests++;
			s->name_req.pending = true;
			s->name_req.cancelled = false;
			memcpy(s->name_req.addr, a, 6);
			s->name_req.at = s->now + NAME_DELAY;
			s->name_req.timeout = s->now + PAGE_TIMEOUT;
		}
		break;
	case BH_OP_REMOTE_NAME_CANCEL: { // 7.1.20: then Remote Name Request Complete with 0x02
		bool ours = s->name_req.pending && !s->name_req.cancelled && memcmp(s->name_req.addr, a, 6) == 0;
		if (BH_BOUND(BH_B_SIM_NAME_CANCEL, !ours)) {
			btsim_cc(s, op, ST_INVALID, a, 6);
		} else {
			s->name_req.cancelled = true;
			s->name_req.at = s->now;
			btsim_cc(s, op, ST_OK, a, 6);
		}
		break;
	}
	case BH_OP_LE_SET_RANDOM_ADDRESS: // 7.8.4
		if (BH_BOUND(BH_B_SIM_RANDOM_DISALLOW, s->adv.enabled || s->scan.enabled) ||
		    BH_BOUND(BH_B_SIM_RANDOM_INITIATING, s->creating.pending)) {
			btsim_cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			memcpy(s->random_addr, a, 6);
			s->random_set = true;
			btsim_cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case OP(0x08, 0x0006):
		adv_params(s, op, a);
		break;
	case OP(0x08, 0x0008):
	case OP(0x08, 0x0009): {
		bool resp = op == OP(0x08, 0x0009);
		if (BH_BOUND(BH_B_SIM_ADV_DATA, a[0] > BTSIM_ADV_MAX)) {
			btsim_cc(s, op, ST_INVALID, NULL, 0);
		} else {
			uint8_t *to = resp ? s->adv.rsp : s->adv.data;
			uint8_t n = a[0] <= BTSIM_ADV_MAX ? a[0] : BTSIM_ADV_MAX;
			memset(to, 0, BTSIM_ADV_MAX);
			memcpy(to, a + 1, n);
			*(resp ? &s->adv.rsp_len : &s->adv.data_len) = n;
			btsim_cc(s, op, ST_OK, NULL, 0);
		}
		break;
	}
	case OP(0x08, 0x000A): // 7.8.9
		if (a[0] == 1 && BH_BOUND(BH_B_SIM_ADV_ADDR, !btsim_has_own_address(s, s->adv.own_type))) {
			btsim_cc(s, op, ST_INVALID, NULL, 0);
			break;
		}
		s->adv.enabled = a[0] == 1;
		btsim_cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_LE_SET_SCAN_PARAMETERS:
	case BH_OP_LE_SET_SCAN_ENABLE:
		scan_commands(s, op, a);
		break;
	case OP(0x08, 0x0010):
		memset(s->accept, 0, sizeof s->accept);
		s->n_accept = 0;
		btsim_cc(s, op, ST_OK, NULL, 0);
		break;
	case OP(0x08, 0x0011):
		if (in_accept(s, a[0], a + 1)) {
			btsim_cc(s, op, ST_OK, NULL, 0);
		} else if (BH_BOUND(BH_B_SIM_ACCEPT_FULL, s->n_accept >= BTSIM_ACCEPT_LIST)) {
			btsim_cc(s, op, ST_MEM_FULL, NULL, 0);
		} else {
			memcpy(s->accept[s->n_accept++], a, 7);
			btsim_cc(s, op, ST_OK, NULL, 0);
		}
		break;
	default:
		return false;
	}
	return true;
}

void btsim_scan_tick(struct btsim *s)
{
	name_tick(s);
	inquiry_tick(s);
	adv_tick(s);
}

uint64_t btsim_scan_next(const struct btsim *s)
{
	uint64_t best = UINT64_MAX;
	struct btsim_peer p;
	if (s->name_req.pending)
		best = s->name_req.at;
	if (s->inquiry.running)
		earlier(&best, results_left(s) && s->inquiry.next_at < s->inquiry.end ? s->inquiry.next_at : s->inquiry.end);
	for (unsigned i = 0; i < candidates(s); i++)
		if (peer_due(s, i, &p))
			earlier(&best, s->next_adv[i]);
	return best;
}
