// The virtual controller: see btsim.h. Section numbers are Core 6.0 Vol 4 Part E.
#include "btsim.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include <string.h>

// Status codes, Vol 1 Part F 1.3
#define ST_OK 0x00
#define ST_UNKNOWN_CMD 0x01
#define ST_UNKNOWN_CONN BH_ST_UNKNOWN_CONNECTION
#define ST_PAGE_TIMEOUT BH_ST_PAGE_TIMEOUT
#define ST_MEM_FULL 0x07
#define ST_LIMITED_RES 0x0D
#define ST_DISALLOWED BH_ST_COMMAND_DISALLOWED
#define ST_INVALID 0x12

#define MS UINT64_C(1000000)
#define REPORT_GAP (10 * MS) // between inquiry results
#define NAME_DELAY (20 * MS)
#define INQUIRY_UNIT (1280 * MS) // 7.1.1

#define OP(ogf, ocf) BH_OP(ogf, ocf)
#define NONE 0xFF

// plen: the exact parameter length. octet, bit: the position in Supported_Commands
// (6.27), or NONE where nothing here depends on it.
struct cmd_def {
	uint16_t op;
	uint8_t plen, octet, bit;
	bool status; // answered with Command Status, then events
};
static const struct cmd_def cmds[] = {
	{ BH_OP_INQUIRY, 5, 0, 0, true },
	{ BH_OP_INQUIRY_CANCEL, 0, 0, 1, false },
	{ BH_OP_DISCONNECT, 3, 0, 5, true },
	{ BH_OP_REMOTE_NAME_REQUEST, 10, 2, 3, true },
	{ BH_OP_REMOTE_NAME_CANCEL, 6, 2, 4, false },
	{ BH_OP_SET_EVENT_MASK, 8, 5, 6, false },
	{ BH_OP_RESET, 0, 5, 7, false },
	{ OP(0x03, 0x0013), 248, 7, 0, false }, // Write_Local_Name
	{ OP(0x03, 0x0014), 0, NONE, 0, false }, // Read_Local_Name
	{ OP(0x03, 0x0019), 0, NONE, 0, false }, // Read_Scan_Enable
	{ BH_OP_WRITE_SCAN_ENABLE, 1, 7, 7, false },
	{ BH_OP_READ_CLASS_OF_DEVICE, 0, 9, 0, false },
	{ OP(0x03, 0x0024), 3, 9, 1, false }, // Write_Class_Of_Device
	{ BH_OP_WRITE_INQUIRY_MODE, 1, 12, 7, false },
	{ BH_OP_WRITE_LE_HOST_SUPPORT, 2, 24, 6, false },
	{ BH_OP_READ_LOCAL_VERSION, 0, 14, 3, false },
	{ BH_OP_READ_LOCAL_COMMANDS, 0, NONE, 0, false },
	{ BH_OP_READ_LOCAL_FEATURES, 0, 14, 5, false },
	{ BH_OP_READ_BUFFER_SIZE, 0, 14, 7, false },
	{ BH_OP_READ_BD_ADDR, 0, 15, 1, false },
	{ BH_OP_LE_SET_EVENT_MASK, 8, 25, 0, false },
	{ BH_OP_LE_READ_BUFFER_SIZE, 0, 25, 1, false },
	{ BH_OP_LE_READ_LOCAL_FEATURES, 0, 25, 2, false },
	{ BH_OP_LE_SET_RANDOM_ADDRESS, 6, 25, 4, false },
	{ OP(0x08, 0x0008), 32, 25, 7, false }, // LE_Set_Advertising_Data
	{ OP(0x08, 0x0009), 32, 26, 0, false }, // LE_Set_Scan_Response_Data
	{ OP(0x08, 0x000A), 1, 26, 1, false },  // LE_Set_Advertising_Enable
	{ BH_OP_LE_SET_SCAN_PARAMETERS, 7, 26, 2, false },
	{ BH_OP_LE_SET_SCAN_ENABLE, 2, 26, 3, false },
	{ BH_OP_LE_CREATE_CONNECTION, 25, 26, 4, true },
	{ OP(0x08, 0x000E), 0, 26, 5, false }, // LE_Create_Connection_Cancel
	{ BH_OP_LE_READ_ACCEPT_LIST_SIZE, 0, 26, 6, false },
	{ OP(0x08, 0x0010), 0, 26, 7, false }, // LE_Clear_Filter_Accept_List
	{ OP(0x08, 0x0011), 7, 27, 0, false }, // LE_Add_Device_To_Filter_Accept_List
};
#define N_CMDS (sizeof cmds / sizeof cmds[0])

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static const struct cmd_def *find_cmd(uint16_t op)
{
	for (size_t i = 0; i < N_CMDS; i++)
		if (cmds[i].op == op)
			return &cmds[i];
	return NULL;
}

void btsim_supported_commands(uint8_t out[64])
{
	memset(out, 0, 64);
	for (size_t i = 0; i < N_CMDS; i++)
		if (cmds[i].octet != NONE)
			out[cmds[i].octet] |= (uint8_t)(1u << cmds[i].bit);
}

size_t btsim_ncmds(void) { return N_CMDS; }

void btsim_cmd_info(size_t i, uint16_t *op, uint8_t *plen, int *octet, int *bit, bool *status)
{
	*op = cmds[i].op;
	*plen = cmds[i].plen;
	*octet = cmds[i].octet == NONE ? -1 : cmds[i].octet;
	*bit = cmds[i].bit;
	*status = cmds[i].status;
}

// ---- events out ----
static bool mask_bit(const uint8_t mask[8], unsigned bit) { return (mask[bit / 8] >> (bit % 8)) & 1u; }

static void send_evt(struct btsim *s, uint8_t code, const uint8_t *params, size_t plen)
{
	// Command Complete, Command Status and Number_Of_Completed_Packets cannot be masked.
	bool always = code == BH_EV_COMMAND_COMPLETE || code == BH_EV_COMMAND_STATUS || code == BH_EV_NUM_COMPLETED_PACKETS;
	if (!always && BH_BOUND(BH_B_SIM_EVT_MASK, !mask_bit(s->event_mask, code - 1u))) // 7.3.1: bit = code - 1
		return;
	uint8_t p[3 + 255];
	p[0] = BH_H4_EVENT;
	p[1] = code;
	p[2] = (uint8_t)plen;
	if (plen)
		memcpy(p + 3, params, plen);
	s->send(s->ctx, p, 3 + plen);
}

static void send_le_meta(struct btsim *s, uint8_t sub, const uint8_t *params, size_t plen)
{
	uint8_t m[255];
	if (BH_BOUND(BH_B_SIM_LE_MASK, !mask_bit(s->le_event_mask, sub - 1u))) // 7.8.1: bit = subevent - 1
		return;
	m[0] = sub;
	memcpy(m + 1, params, plen);
	send_evt(s, BH_EV_LE_META, m, plen + 1);
}

static void cc(struct btsim *s, uint16_t op, uint8_t status, const void *ret, size_t retlen)
{
	uint8_t p[255] = { 1, (uint8_t)op, (uint8_t)(op >> 8), status };
	if (retlen)
		memcpy(p + 4, ret, retlen);
	send_evt(s, BH_EV_COMMAND_COMPLETE, p, 4 + retlen);
}

static void cstat(struct btsim *s, uint16_t op, uint8_t status)
{
	uint8_t p[4] = { status, 1, (uint8_t)op, (uint8_t)(op >> 8) };
	send_evt(s, BH_EV_COMMAND_STATUS, p, sizeof p);
}

// ---- state ----
static void ctl_reset(struct btsim *s) // HCI_Reset
{
	// 7.3.1 default: bits 0 to 44; 7.8.1 default: bits 0 to 4
	memset(s->event_mask, 0xFF, 5);
	s->event_mask[5] = 0x1F;
	s->event_mask[6] = s->event_mask[7] = 0;
	memset(s->le_event_mask, 0, sizeof s->le_event_mask);
	s->le_event_mask[0] = 0x1F;
	memset(s->class_of_dev, 0, sizeof s->class_of_dev);
	s->scan_enable = s->le_host = s->inquiry_mode = 0;
	memset(s->random_addr, 0, sizeof s->random_addr);
	s->random_set = false;
	memset(&s->adv, 0, sizeof s->adv);
	memset(&s->scan, 0, sizeof s->scan);
	memset(&s->inquiry, 0, sizeof s->inquiry);
	memset(&s->name_req, 0, sizeof s->name_req);
	memset(s->accept, 0, sizeof s->accept);
	s->n_accept = 0;
	memset(s->conn, 0, sizeof s->conn);
	s->next_handle = 0x0040;
	s->creating = false;
	memset(s->next_adv, 0, sizeof s->next_adv);
	memset(s->reported, 0, sizeof s->reported);
}

void btsim_init(struct btsim *s, const struct btsim_cfg *cfg, int (*send)(void *, const uint8_t *, size_t), void *ctx)
{
	memset(s, 0, sizeof *s);
	s->cfg = *cfg;
	if (BH_BOUND(BH_B_SIM_PEERS, s->cfg.n_peers > BTSIM_MAX_PEERS))
		s->cfg.n_peers = BTSIM_MAX_PEERS;
	for (unsigned i = 0; i < BTSIM_MAX_PEERS; i++) {
		struct btsim_peer *p = &s->cfg.peers[i];
		p->name[BTSIM_NAME_LEN] = 0;
		if (BH_BOUND(BH_B_SIM_ADV_LEN, p->adv_len > BTSIM_ADV_MAX))
			p->adv_len = BTSIM_ADV_MAX;
		if (BH_BOUND(BH_B_SIM_RSP_LEN, p->rsp_len > BTSIM_ADV_MAX))
			p->rsp_len = BTSIM_ADV_MAX;
	}
	s->send = send;
	s->ctx = ctx;
	ctl_reset(s);
}

// ---- inquiry and names ----
static void do_inquiry(struct btsim *s, const uint8_t *a) // 7.1.1: LAP (3), length, number of responses
{
	uint32_t lap = (uint32_t)a[0] | (uint32_t)a[1] << 8 | (uint32_t)a[2] << 16;
	if (BH_BOUND(BH_B_SIM_INQ_PARAM, lap < 0x9E8B00 || lap > 0x9E8B3F || a[3] < 1 || a[3] > 0x30)) {
		cstat(s, BH_OP_INQUIRY, ST_INVALID);
		return;
	}
	if (BH_BOUND(BH_B_SIM_INQ_BUSY, s->inquiry.running) ||
	    BH_BOUND(BH_B_SIM_REFUSE_INQ, s->cfg.refuse_scan_during_inquiry && s->scan.enabled)) {
		cstat(s, BH_OP_INQUIRY, ST_DISALLOWED);
		return;
	}
	cstat(s, BH_OP_INQUIRY, ST_OK);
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
		send_evt(s, BH_EV_INQUIRY_RESULT, m, 15);
		return;
	}
	m[14] = (uint8_t)p->rssi;
	if (s->inquiry_mode == 2 && has_eir(p)) {
		memcpy(m + 15, p->eir, BTSIM_EIR_LEN);
		send_evt(s, BH_EV_EXTENDED_INQUIRY_RESULT, m, 255);
	} else {
		send_evt(s, BH_EV_INQUIRY_RESULT_RSSI, m, 15);
	}
}

static unsigned next_classic(const struct btsim *s, unsigned i)
{
	while (i < s->cfg.n_peers && !s->cfg.peers[i].classic)
		i++;
	return i;
}

static bool results_left(const struct btsim *s)
{
	if (s->inquiry.max && s->inquiry.found >= s->inquiry.max)
		return false;
	return next_classic(s, s->inquiry.next_peer) < s->cfg.n_peers;
}

static void inquiry_tick(struct btsim *s)
{
	if (!s->inquiry.running)
		return;
	while (results_left(s) && s->now >= s->inquiry.next_at && s->inquiry.next_at < s->inquiry.end) {
		unsigned i = next_classic(s, s->inquiry.next_peer);
		s->inquiry.next_peer = i + 1;
		s->inquiry.found++;
		s->inquiry.next_at += REPORT_GAP;
		inquiry_result(s, &s->cfg.peers[i]);
	}
	if (s->now >= s->inquiry.end) {
		s->inquiry.running = false;
		uint8_t ok = ST_OK;
		send_evt(s, BH_EV_INQUIRY_COMPLETE, &ok, 1);
	}
}

static const struct btsim_peer *classic_peer(const struct btsim *s, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (s->cfg.peers[i].classic && memcmp(s->cfg.peers[i].addr, addr, 6) == 0)
			return &s->cfg.peers[i];
	return NULL;
}

static void name_complete(struct btsim *s, uint8_t status, const struct btsim_peer *p) // 7.7.7
{
	uint8_t m[255];
	memset(m, 0, sizeof m);
	m[0] = status;
	memcpy(m + 1, s->name_req.addr, 6);
	if (status == ST_OK && p)
		memcpy(m + 7, p->name, strnlen(p->name, BTSIM_NAME_LEN));
	send_evt(s, BH_EV_REMOTE_NAME_COMPLETE, m, sizeof m);
}

static void name_tick(struct btsim *s)
{
	if (!s->name_req.pending || s->now < s->name_req.at)
		return;
	s->name_req.pending = false;
	const struct btsim_peer *p = classic_peer(s, s->name_req.addr);
	name_complete(s, s->name_req.cancelled ? ST_UNKNOWN_CONN : p ? ST_OK : ST_PAGE_TIMEOUT, p);
}

// ---- advertising reports and connections ----
static int le_peer_find(const struct btsim *s, uint8_t type, const uint8_t addr[6])
{
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (s->cfg.peers[i].le && s->cfg.peers[i].random == (type == 1) && memcmp(s->cfg.peers[i].addr, addr, 6) == 0)
			return (int)i;
	return -1;
}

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
	send_le_meta(s, BH_LE_EV_ADVERTISING_REPORT, m, 11u + len);
	s->st.adv_reports++;
}

static bool peer_due(const struct btsim *s, unsigned i)
{
	const struct btsim_peer *p = &s->cfg.peers[i];
	if (!s->scan.enabled || !p->le)
		return false;
	if (BH_BOUND(BH_B_SIM_DUP_FILTER, s->scan.filter_dup && s->reported[i]))
		return false;
	return !BH_BOUND(BH_B_SIM_POLICY, (s->scan.policy & 1u) && !in_accept(s, p->random ? 1 : 0, p->addr));
}

static void adv_tick(struct btsim *s)
{
	for (unsigned i = 0; i < s->cfg.n_peers; i++) {
		if (!peer_due(s, i) || s->now < s->next_adv[i])
			continue;
		const struct btsim_peer *p = &s->cfg.peers[i];
		s->next_adv[i] = s->now + (p->interval_ms ? p->interval_ms : BTSIM_ADV_MS) * MS;
		s->reported[i] = true;
		adv_report(s, p, 0, p->adv, p->adv_len); // ADV_IND
		if (s->scan.type == 1 && p->rsp_len)
			adv_report(s, p, 4, p->rsp, p->rsp_len); // SCAN_RSP
	}
}

// 7.7.65.1: status, handle, role, peer address type and address, interval, latency,
// timeout, clock accuracy.
static void conn_complete(struct btsim *s, uint8_t status, uint16_t handle, const struct btsim_peer *p,
			  const uint8_t *req)
{
	uint8_t m[18];
	memset(m, 0, sizeof m);
	m[0] = status;
	m[1] = (uint8_t)handle;
	m[2] = (uint8_t)(handle >> 8);
	if (p) {
		m[4] = p->random ? 1 : 0;
		memcpy(m + 5, p->addr, 6);
	}
	if (req) { // the connection gets what was asked for
		memcpy(m + 11, req + 13, 2);
		memcpy(m + 13, req + 17, 2);
		memcpy(m + 15, req + 19, 2);
	}
	send_le_meta(s, BH_LE_EV_CONNECTION_COMPLETE, m, sizeof m);
}

static void create_connection(struct btsim *s, const uint8_t *a) // 7.8.12
{
	if (BH_BOUND(BH_B_SIM_CREATE_PENDING, s->creating)) {
		cstat(s, BH_OP_LE_CREATE_CONNECTION, ST_DISALLOWED);
		return;
	}
	cstat(s, BH_OP_LE_CREATE_CONNECTION, ST_OK);
	int pi = -1;
	if (a[4] == 1) { // initiator filter policy: the accept list names the peers
		for (unsigned i = 0; i < s->cfg.n_peers && pi < 0; i++)
			if (s->cfg.peers[i].le && in_accept(s, s->cfg.peers[i].random ? 1 : 0, s->cfg.peers[i].addr))
				pi = (int)i;
	} else {
		pi = le_peer_find(s, a[5], a + 6);
	}
	if (pi < 0) { // nobody answers: pending until cancelled
		s->creating = true;
		return;
	}
	unsigned c = 0;
	while (c < BTSIM_MAX_CONN && s->conn[c].used)
		c++;
	if (BH_BOUND(BH_B_SIM_CONN_SLOTS, c >= BTSIM_MAX_CONN)) {
		conn_complete(s, ST_LIMITED_RES, 0, &s->cfg.peers[pi], NULL);
		return;
	}
	s->conn[c] = (struct btsim_conn){ .used = true, .handle = s->next_handle, .peer = (uint8_t)pi };
	s->next_handle = (uint16_t)(s->next_handle >= 0x0EFF ? 0x0040 : s->next_handle + 1); // 5.4.2
	conn_complete(s, ST_OK, s->conn[c].handle, &s->cfg.peers[pi], a);
}

static struct btsim_conn *conn_find(struct btsim *s, uint16_t handle)
{
	for (unsigned c = 0; c < BTSIM_MAX_CONN; c++)
		if (s->conn[c].used && s->conn[c].handle == handle)
			return &s->conn[c];
	return NULL;
}

// ---- commands ----
static void scan_commands(struct btsim *s, uint16_t op, const uint8_t *a)
{
	if (op == BH_OP_LE_SET_SCAN_PARAMETERS) { // 7.8.10: type, interval, window, own address type, policy
		uint16_t iv = get16(a + 1), wd = get16(a + 3);
		if (BH_BOUND(BH_B_SIM_SCAN_DISALLOW, s->scan.enabled)) {
			cc(s, op, ST_DISALLOWED, NULL, 0);
		} else if (BH_BOUND(BH_B_SIM_SCAN_PARAM,
				    a[0] > 1 || iv > 0x4000 || wd < 0x0004 || wd > iv || a[5] > 3 || a[6] > 3)) {
			cc(s, op, ST_INVALID, NULL, 0);
		} else {
			s->scan.type = a[0];
			s->scan.own_type = a[5];
			s->scan.policy = a[6];
			cc(s, op, ST_OK, NULL, 0);
		}
		return;
	}
	// 7.8.11: enable, filter duplicates
	if (BH_BOUND(BH_B_SIM_SCAN_ENABLE, a[0] > 1 || a[1] > 1)) {
		cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	if (a[0] == 1 && BH_BOUND(BH_B_SIM_SCAN_ADDR, s->scan.own_type == 1 && !s->random_set)) {
		cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	if (a[0] == 1 && BH_BOUND(BH_B_SIM_REFUSE_SCAN, s->cfg.refuse_scan_during_inquiry && s->inquiry.running)) {
		cc(s, op, ST_DISALLOWED, NULL, 0);
		return;
	}
	if (a[0] == 1 && !s->scan.enabled) { // a restarted scan reports every peer again, at once
		memset(s->next_adv, 0, sizeof s->next_adv);
		memset(s->reported, 0, sizeof s->reported);
	}
	s->scan.enabled = a[0] == 1;
	s->scan.filter_dup = a[1];
	cc(s, op, ST_OK, NULL, 0);
}

static void info_commands(struct btsim *s, uint16_t op)
{
	uint8_t r[64] = { 0 };
	size_t n = 0;
	switch (op) {
	case BH_OP_READ_LOCAL_VERSION: // 7.4.1: HCI 5.0, LMP 5.0, no company
		r[0] = r[3] = 9;
		r[1] = r[6] = 1;
		r[4] = r[5] = 0xFF;
		n = 8;
		break;
	case BH_OP_READ_LOCAL_COMMANDS:
		btsim_supported_commands(r);
		n = 64;
		break;
	case BH_OP_READ_LOCAL_FEATURES: // Vol 2 Part C 3.3: RSSI with inquiry results, LE, extended inquiry, SSP
		r[3] = 0x40;
		r[4] = 0x40;
		r[6] = 0x09;
		n = 8;
		break;
	case BH_OP_READ_BUFFER_SIZE: // 7.4.5: ACL length (2), SCO length, ACL count (2), SCO count (2)
		r[0] = (uint8_t)BTSIM_ACL_LEN;
		r[3] = BTSIM_ACL_PKTS;
		n = 7;
		break;
	case BH_OP_READ_BD_ADDR:
		memcpy(r, s->cfg.addr, 6);
		n = 6;
		break;
	case BH_OP_READ_CLASS_OF_DEVICE:
		memcpy(r, s->class_of_dev, 3);
		n = 3;
		break;
	case BH_OP_LE_READ_BUFFER_SIZE: // 7.8.2
		r[0] = (uint8_t)BTSIM_ACL_LEN;
		r[2] = BTSIM_ACL_PKTS;
		n = 3;
		break;
	case BH_OP_LE_READ_LOCAL_FEATURES:
		n = 8;
		break;
	case BH_OP_LE_READ_ACCEPT_LIST_SIZE:
		r[0] = BTSIM_ACCEPT_LIST;
		n = 1;
		break;
	case OP(0x03, 0x0019): // Read_Scan_Enable
		r[0] = s->scan_enable;
		n = 1;
		break;
	}
	cc(s, op, ST_OK, r, n);
}

static void on_command(struct btsim *s, const uint8_t *p, size_t len) // opcode (2), length, parameters
{
	if (BH_BOUND(BH_B_SIM_CMD_SHORT, len < 3) || BH_BOUND(BH_B_SIM_CMD_LEN, len != 3u + p[2])) {
		s->st.bad_packets++;
		return;
	}
	uint16_t op = get16(p);
	uint8_t plen = p[2];
	const uint8_t *a = p + 3;
	s->st.cmds++;
	const struct cmd_def *d = find_cmd(op);
	if (!d) {
		s->st.cmds_unknown++;
		cc(s, op, ST_UNKNOWN_CMD, NULL, 0);
		return;
	}
	if (BH_BOUND(BH_B_SIM_CMD_PLEN, plen != d->plen)) {
		s->st.cmds_bad_params++;
		if (d->status)
			cstat(s, op, ST_INVALID);
		else
			cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	// A mutated build may get here with too few bytes: never read past them.
	if (plen < d->plen)
		return;

	switch (op) {
	case BH_OP_RESET:
		ctl_reset(s);
		cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_SET_EVENT_MASK:
		memcpy(s->event_mask, a, 8);
		cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_LE_SET_EVENT_MASK:
		memcpy(s->le_event_mask, a, 8);
		cc(s, op, ST_OK, NULL, 0);
		break;
	case OP(0x03, 0x0013):
		memcpy(s->local_name, a, BTSIM_NAME_LEN);
		cc(s, op, ST_OK, NULL, 0);
		break;
	case OP(0x03, 0x0014):
		cc(s, op, ST_OK, s->local_name, BTSIM_NAME_LEN);
		break;
	case BH_OP_WRITE_SCAN_ENABLE:
		s->scan_enable = a[0] & 3u;
		cc(s, op, ST_OK, NULL, 0);
		break;
	case OP(0x03, 0x0024):
		memcpy(s->class_of_dev, a, 3);
		cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_WRITE_INQUIRY_MODE:
		if (BH_BOUND(BH_B_SIM_MODE_RANGE, a[0] > 2)) {
			cc(s, op, ST_INVALID, NULL, 0);
		} else {
			s->inquiry_mode = a[0];
			cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case BH_OP_WRITE_LE_HOST_SUPPORT:
		s->le_host = a[0] & 1u;
		cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_INQUIRY:
		do_inquiry(s, a);
		break;
	case BH_OP_INQUIRY_CANCEL: // 7.1.2: no Inquiry Complete follows
		if (BH_BOUND(BH_B_SIM_INQ_CANCEL, !s->inquiry.running)) {
			cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			s->inquiry.running = false;
			cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case BH_OP_REMOTE_NAME_REQUEST: // 7.1.19: address, repetition mode, reserved, clock offset
		if (BH_BOUND(BH_B_SIM_NAME_BUSY, s->name_req.pending)) {
			cstat(s, op, ST_DISALLOWED);
		} else {
			cstat(s, op, ST_OK);
			s->st.name_requests++;
			s->name_req.pending = true;
			s->name_req.cancelled = false;
			memcpy(s->name_req.addr, a, 6);
			s->name_req.at = s->now + NAME_DELAY;
		}
		break;
	case BH_OP_REMOTE_NAME_CANCEL: { // 7.1.20: then Remote Name Request Complete with 0x02
		bool ours = s->name_req.pending && !s->name_req.cancelled && memcmp(s->name_req.addr, a, 6) == 0;
		if (BH_BOUND(BH_B_SIM_NAME_CANCEL, !ours)) {
			cc(s, op, ST_INVALID, a, 6);
		} else {
			s->name_req.cancelled = true;
			s->name_req.at = s->now;
			cc(s, op, ST_OK, a, 6);
		}
		break;
	}
	case BH_OP_LE_SET_RANDOM_ADDRESS: // 7.8.4
		if (BH_BOUND(BH_B_SIM_RANDOM_DISALLOW, s->adv.enabled || s->scan.enabled)) {
			cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			memcpy(s->random_addr, a, 6);
			s->random_set = true;
			cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case OP(0x08, 0x0008):
	case OP(0x08, 0x0009): {
		bool resp = op == OP(0x08, 0x0009);
		if (BH_BOUND(BH_B_SIM_ADV_DATA, a[0] > BTSIM_ADV_MAX)) {
			cc(s, op, ST_INVALID, NULL, 0);
		} else {
			uint8_t *to = resp ? s->adv.rsp : s->adv.data;
			memset(to, 0, BTSIM_ADV_MAX);
			memcpy(to, a + 1, a[0] <= BTSIM_ADV_MAX ? a[0] : BTSIM_ADV_MAX);
			*(resp ? &s->adv.rsp_len : &s->adv.data_len) = a[0];
			cc(s, op, ST_OK, NULL, 0);
		}
		break;
	}
	case OP(0x08, 0x000A):
		s->adv.enabled = a[0] == 1;
		cc(s, op, ST_OK, NULL, 0);
		break;
	case BH_OP_LE_SET_SCAN_PARAMETERS:
	case BH_OP_LE_SET_SCAN_ENABLE:
		scan_commands(s, op, a);
		break;
	case BH_OP_LE_CREATE_CONNECTION:
		create_connection(s, a);
		break;
	case OP(0x08, 0x000E):
		if (BH_BOUND(BH_B_SIM_CREATE_CANCEL, !s->creating)) {
			cc(s, op, ST_DISALLOWED, NULL, 0);
		} else {
			s->creating = false;
			cc(s, op, ST_OK, NULL, 0);
			conn_complete(s, ST_UNKNOWN_CONN, 0, NULL, NULL);
		}
		break;
	case OP(0x08, 0x0010):
		memset(s->accept, 0, sizeof s->accept);
		s->n_accept = 0;
		cc(s, op, ST_OK, NULL, 0);
		break;
	case OP(0x08, 0x0011):
		if (in_accept(s, a[0], a + 1)) {
			cc(s, op, ST_OK, NULL, 0);
		} else if (BH_BOUND(BH_B_SIM_ACCEPT_FULL, s->n_accept >= BTSIM_ACCEPT_LIST)) {
			cc(s, op, ST_MEM_FULL, NULL, 0);
		} else {
			memcpy(s->accept[s->n_accept++], a, 7);
			cc(s, op, ST_OK, NULL, 0);
		}
		break;
	case BH_OP_DISCONNECT: { // 7.1.6
		uint16_t h = get16(a) & BH_ACL_HANDLE_MASK;
		struct btsim_conn *c = conn_find(s, h);
		if (BH_BOUND(BH_B_SIM_DISC_HANDLE, !c)) {
			cstat(s, op, ST_UNKNOWN_CONN);
			break;
		}
		cstat(s, op, ST_OK);
		if (c)
			c->used = false;
		uint8_t m[4] = { ST_OK, (uint8_t)h, (uint8_t)(h >> 8), BH_ST_LOCAL_HOST_TERMINATED };
		send_evt(s, BH_EV_DISCONNECTION_COMPLETE, m, sizeof m);
		break;
	}
	default:
		info_commands(s, op);
		break;
	}
}

// ---- ACL loopback ----
static void on_acl(struct btsim *s, const uint8_t *p, size_t len) // handle and flags (2), length (2), data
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
	if (BH_BOUND(BH_B_SIM_ACL_HANDLE, !conn_find(s, h))) {
		s->st.acl_bad_handle++;
		return;
	}
	uint8_t done[5] = { 1, (uint8_t)h, (uint8_t)(h >> 8), 1, 0 };
	send_evt(s, BH_EV_NUM_COMPLETED_PACKETS, done, sizeof done);
	uint8_t echo[5 + BTSIM_ACL_LEN + 1];
	unsigned pb = (hf >> 12) & 3u;
	if (pb == 0)
		pb = 2; // 5.4.2: controller to host, first fragments are 0b10
	uint16_t ehf = (uint16_t)(h | pb << 12);
	echo[0] = BH_H4_ACL;
	echo[1] = (uint8_t)ehf;
	echo[2] = (uint8_t)(ehf >> 8);
	echo[3] = (uint8_t)dlen;
	echo[4] = (uint8_t)(dlen >> 8);
	if (dlen > BTSIM_ACL_LEN + 1) // a mutated build: stay inside the buffer
		return;
	memcpy(echo + 5, p + 4, dlen);
	s->send(s->ctx, echo, 5 + dlen);
	s->st.acl_echo++;
}

void btsim_rx(struct btsim *s, const uint8_t *h4, size_t len, uint64_t now)
{
	s->now = now;
	if (BH_BOUND(BH_B_SIM_H4_EMPTY, len < 1)) {
		s->st.bad_packets++;
		return;
	}
	if (h4[0] == BH_H4_COMMAND)
		on_command(s, h4 + 1, len - 1);
	else if (h4[0] == BH_H4_ACL)
		on_acl(s, h4 + 1, len - 1);
	else
		s->st.other_h4++;
}

void btsim_tick(struct btsim *s, uint64_t now)
{
	s->now = now;
	name_tick(s);
	inquiry_tick(s);
	adv_tick(s);
}

uint64_t btsim_next(const struct btsim *s)
{
	uint64_t best = UINT64_MAX;
	if (s->name_req.pending)
		best = s->name_req.at;
	if (s->inquiry.running) {
		uint64_t at = results_left(s) && s->inquiry.next_at < s->inquiry.end ? s->inquiry.next_at : s->inquiry.end;
		if (at < best)
			best = at;
	}
	for (unsigned i = 0; i < s->cfg.n_peers; i++)
		if (peer_due(s, i) && s->next_adv[i] < best)
			best = s->next_adv[i];
	return best;
}
