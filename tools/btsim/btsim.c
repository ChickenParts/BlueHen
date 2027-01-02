// The virtual controller: its command table, what it says about itself, what it keeps
// of the host's settings, and the way packets and time come in. See btsim.h; inquiry,
// names and advertising are in scan.c, connections and data in conn.c, pairing and
// encryption in sec.c, what passes between controllers in air.c.
#include "int.h"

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
	{ BH_OP_CREATE_CONNECTION, 13, 0, 4, true },
	{ BH_OP_DISCONNECT, 3, 0, 5, true },
	{ BH_OP_CREATE_CONNECTION_CANCEL, 6, 0, 7, false },
	{ BH_OP_ACCEPT_CONNECTION_REQUEST, 7, 1, 0, true },
	{ BH_OP_REJECT_CONNECTION_REQUEST, 7, 1, 1, true },
	{ BH_OP_LINK_KEY_REPLY, 22, 1, 2, false },
	{ OP(0x01, 0x000C), 6, 1, 3, false }, // Link_Key_Request_Negative_Reply
	{ BH_OP_PIN_CODE_REPLY, 23, 1, 4, false },
	{ OP(0x01, 0x000E), 6, 1, 5, false }, // PIN_Code_Request_Negative_Reply
	{ OP(0x01, 0x0011), 2, 1, 7, true },  // Authentication_Requested
	{ OP(0x01, 0x0013), 3, 2, 0, true },  // Set_Connection_Encryption
	{ BH_OP_REMOTE_NAME_REQUEST, 10, 2, 3, true },
	{ BH_OP_REMOTE_NAME_CANCEL, 6, 2, 4, false },
	{ OP(0x01, 0x001B), 2, 2, 5, true },  // Read_Remote_Supported_Features
	{ OP(0x01, 0x001C), 3, 2, 6, true },  // Read_Remote_Extended_Features
	{ OP(0x01, 0x002B), 9, 18, 7, false }, // IO_Capability_Request_Reply
	{ OP(0x01, 0x002C), 6, 19, 0, false }, // User_Confirmation_Request_Reply
	{ OP(0x01, 0x002D), 6, 19, 1, false }, // User_Confirmation_Request_Negative_Reply
	{ BH_OP_USER_PASSKEY_REPLY, 10, 19, 2, false },
	{ OP(0x01, 0x002F), 6, 19, 3, false }, // User_Passkey_Request_Negative_Reply
	{ OP(0x01, 0x0034), 7, 20, 3, false }, // IO_Capability_Request_Negative_Reply
	{ BH_OP_SET_EVENT_MASK, 8, 5, 6, false },
	{ BH_OP_RESET, 0, 5, 7, false },
	{ BH_OP_WRITE_LOCAL_NAME, 248, 7, 0, false },
	{ OP(0x03, 0x0014), 0, NONE, 0, false }, // Read_Local_Name
	{ OP(0x03, 0x0019), 0, NONE, 0, false }, // Read_Scan_Enable
	{ BH_OP_WRITE_SCAN_ENABLE, 1, 7, 7, false },
	{ BH_OP_READ_CLASS_OF_DEVICE, 0, 9, 0, false },
	{ OP(0x03, 0x0024), 3, 9, 1, false }, // Write_Class_Of_Device
	{ BH_OP_WRITE_INQUIRY_MODE, 1, 12, 7, false },
	{ BH_OP_WRITE_EXTENDED_INQUIRY, 1 + BTSIM_EIR_LEN, 17, 1, false },
	{ BH_OP_WRITE_SIMPLE_PAIRING_MODE, 1, 17, 6, false },
	{ BH_OP_WRITE_LE_HOST_SUPPORT, 2, 24, 6, false },
	{ BH_OP_WRITE_SC_HOST_SUPPORT, 1, 32, 3, false },
	{ BH_OP_READ_LOCAL_VERSION, 0, 14, 3, false },
	{ BH_OP_READ_LOCAL_COMMANDS, 0, NONE, 0, false },
	{ BH_OP_READ_LOCAL_FEATURES, 0, 14, 5, false },
	{ OP(0x04, 0x0004), 1, 14, 6, false }, // Read_Local_Extended_Features
	{ BH_OP_READ_BUFFER_SIZE, 0, 14, 7, false },
	{ BH_OP_READ_BD_ADDR, 0, 15, 1, false },
	{ BH_OP_READ_ENCRYPTION_KEY_SIZE, 2, 20, 4, false },
	{ OP(0x06, 0x0004), 1, 19, 5, false }, // Write_Simple_Pairing_Debug_Mode
	{ BH_OP_LE_SET_EVENT_MASK, 8, 25, 0, false },
	{ BH_OP_LE_READ_BUFFER_SIZE, 0, 25, 1, false },
	{ BH_OP_LE_READ_LOCAL_FEATURES, 0, 25, 2, false },
	{ BH_OP_LE_SET_RANDOM_ADDRESS, 6, 25, 4, false },
	{ OP(0x08, 0x0006), 15, 25, 5, false }, // LE_Set_Advertising_Parameters
	{ OP(0x08, 0x0008), 32, 25, 7, false }, // LE_Set_Advertising_Data
	{ OP(0x08, 0x0009), 32, 26, 0, false }, // LE_Set_Scan_Response_Data
	{ OP(0x08, 0x000A), 1, 26, 1, false },  // LE_Set_Advertising_Enable
	{ BH_OP_LE_SET_SCAN_PARAMETERS, 7, 26, 2, false },
	{ BH_OP_LE_SET_SCAN_ENABLE, 2, 26, 3, false },
	{ BH_OP_LE_CREATE_CONNECTION, 25, 26, 4, true },
	{ BH_OP_LE_CREATE_CONNECTION_CANCEL, 0, 26, 5, false },
	{ BH_OP_LE_READ_ACCEPT_LIST_SIZE, 0, 26, 6, false },
	{ OP(0x08, 0x0010), 0, 26, 7, false }, // LE_Clear_Filter_Accept_List
	{ OP(0x08, 0x0011), 7, 27, 0, false }, // LE_Add_Device_To_Filter_Accept_List
	{ OP(0x08, 0x0013), 14, 27, 2, true }, // LE_Connection_Update
	{ BH_OP_LE_ENABLE_ENCRYPTION, 28, 28, 0, true },
	{ BH_OP_LE_LTK_REPLY, 18, 28, 1, false },
	{ BH_OP_LE_LTK_NEGATIVE_REPLY, 2, 28, 2, false },
};
#define N_CMDS (sizeof cmds / sizeof cmds[0])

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

// LMP features, Vol 2 Part C 3.3. Page 0: encryption, RSSI with inquiry results, LE,
// extended inquiry response, Simple Pairing, extended features. Page 1 is what the host
// switched on; page 2 says that the controller has Secure Connections.
void btsim_features(const struct btsim *s, uint8_t page, uint8_t out[8])
{
	memset(out, 0, 8);
	if (page == 0) {
		out[0] = 0x04;
		out[3] = 0x40;
		out[4] = 0x40;
		if (s->cfg.no_public_addr)
			out[4] |= 0x20; // BR/EDR Not Supported: BR/EDR would need a BD_ADDR
		out[6] = 0x09;
		out[7] = 0x80;
	} else if (page == 1) {
		out[0] = (uint8_t)((s->ssp_mode ? 0x01 : 0) | (s->le_host ? 0x02 : 0) | (s->sc_host ? 0x08 : 0));
	} else if (page == 2) {
		out[1] = 0x01;
	}
}

// ---- events out ----
static bool mask_bit(const uint8_t mask[8], unsigned bit) { return (mask[bit / 8] >> (bit % 8)) & 1u; }

void btsim_evt(struct btsim *s, uint8_t code, const uint8_t *params, size_t plen)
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

void btsim_le_evt(struct btsim *s, uint8_t sub, const uint8_t *params, size_t plen)
{
	uint8_t m[255];
	if (BH_BOUND(BH_B_SIM_LE_MASK, !mask_bit(s->le_event_mask, sub - 1u))) // 7.8.1: bit = subevent - 1
		return;
	m[0] = sub;
	memcpy(m + 1, params, plen);
	btsim_evt(s, BH_EV_LE_META, m, plen + 1);
}

void btsim_cc(struct btsim *s, uint16_t op, uint8_t status, const void *ret, size_t retlen)
{
	uint8_t p[255] = { 1, (uint8_t)op, (uint8_t)(op >> 8), status };
	if (retlen)
		memcpy(p + 4, ret, retlen);
	btsim_evt(s, BH_EV_COMMAND_COMPLETE, p, 4 + retlen);
}

void btsim_cs(struct btsim *s, uint16_t op, uint8_t status)
{
	uint8_t p[4] = { status, 1, (uint8_t)op, (uint8_t)(op >> 8) };
	btsim_evt(s, BH_EV_COMMAND_STATUS, p, sizeof p);
}

// ---- state ----
static void ctl_reset(struct btsim *s) // HCI_Reset
{
	btsim_leave(s);
	// 7.3.1 default: bits 0 to 44; 7.8.1 default: bits 0 to 4
	memset(s->event_mask, 0xFF, 5);
	s->event_mask[5] = 0x1F;
	s->event_mask[6] = s->event_mask[7] = 0;
	memset(s->le_event_mask, 0, sizeof s->le_event_mask);
	s->le_event_mask[0] = 0x1F;
	memset(s->class_of_dev, 0, sizeof s->class_of_dev);
	s->scan_enable = s->le_host = s->inquiry_mode = s->ssp_mode = s->sc_host = s->debug_mode = 0;
	memset(s->local_name, 0, sizeof s->local_name);
	memset(s->eir, 0, sizeof s->eir);
	memset(s->random_addr, 0, sizeof s->random_addr);
	s->random_set = false;
	memset(&s->adv, 0, sizeof s->adv);
	memset(&s->scan, 0, sizeof s->scan);
	memset(&s->inquiry, 0, sizeof s->inquiry);
	memset(&s->name_req, 0, sizeof s->name_req);
	memset(&s->page, 0, sizeof s->page);
	memset(s->accept, 0, sizeof s->accept);
	s->n_accept = 0;
	memset(s->conn, 0, sizeof s->conn);
	s->next_handle = 0x0040;
	memset(&s->creating, 0, sizeof s->creating);
	memset(s->next_adv, 0, sizeof s->next_adv);
	memset(s->reported, 0, sizeof s->reported);
	s->in_n = 0;
}

void btsim_power_off(struct btsim *s) { ctl_reset(s); }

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

// ---- commands ----
static void info_commands(struct btsim *s, uint16_t op, const uint8_t *a)
{
	uint8_t r[BTSIM_NAME_LEN] = { 0 };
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
	case BH_OP_READ_LOCAL_FEATURES:
		btsim_features(s, 0, r);
		n = 8;
		break;
	case OP(0x04, 0x0004): // 7.4.4: page, highest page, features
		if (BH_BOUND(BH_B_SIM_FEATURE_PAGE, a[0] > 2)) {
			btsim_cc(s, op, ST_INVALID, NULL, 0);
			return;
		}
		r[0] = a[0];
		r[1] = 2;
		btsim_features(s, a[0], r + 2);
		n = 10;
		break;
	case BH_OP_READ_BUFFER_SIZE: // 7.4.5: ACL length (2), SCO length, ACL count (2), SCO count (2)
		r[0] = (uint8_t)BTSIM_ACL_LEN;
		r[3] = BTSIM_ACL_PKTS;
		n = 7;
		break;
	case BH_OP_READ_BD_ADDR: // 7.4.6: all zeroes without a public address
		if (!s->cfg.no_public_addr)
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
	case BH_OP_LE_READ_LOCAL_FEATURES: // Vol 6 Part B 4.6: LE Encryption
		r[0] = 0x01;
		n = 8;
		break;
	case BH_OP_LE_READ_ACCEPT_LIST_SIZE:
		r[0] = BTSIM_ACCEPT_LIST;
		n = 1;
		break;
	case OP(0x03, 0x0014):
		memcpy(r, s->local_name, BTSIM_NAME_LEN);
		n = BTSIM_NAME_LEN;
		break;
	case OP(0x03, 0x0019): // Read_Scan_Enable
		r[0] = s->scan_enable;
		n = 1;
		break;
	}
	btsim_cc(s, op, ST_OK, r, n);
}

// The settings the host writes.
static bool host_commands(struct btsim *s, uint16_t op, const uint8_t *a)
{
	uint8_t status = ST_OK;
	switch (op) {
	case BH_OP_SET_EVENT_MASK:
		memcpy(s->event_mask, a, 8);
		break;
	case BH_OP_LE_SET_EVENT_MASK:
		memcpy(s->le_event_mask, a, 8);
		break;
	case BH_OP_WRITE_LOCAL_NAME:
		memcpy(s->local_name, a, BTSIM_NAME_LEN);
		break;
	case BH_OP_WRITE_SCAN_ENABLE:
		s->scan_enable = a[0] & 3u;
		break;
	case OP(0x03, 0x0024):
		memcpy(s->class_of_dev, a, 3);
		break;
	case BH_OP_WRITE_INQUIRY_MODE:
		if (BH_BOUND(BH_B_SIM_MODE_RANGE, a[0] > 2))
			status = ST_INVALID;
		else
			s->inquiry_mode = a[0];
		break;
	case BH_OP_WRITE_EXTENDED_INQUIRY: // 7.3.56: FEC required, then the response
		memcpy(s->eir, a + 1, BTSIM_EIR_LEN);
		break;
	case BH_OP_WRITE_SIMPLE_PAIRING_MODE: // 7.3.59
		if (s->cfg.no_ssp)
			status = ST_UNKNOWN_CMD;
		else if (BH_BOUND(BH_B_SIM_SSP_VALUE, a[0] > 1))
			status = ST_INVALID;
		else
			s->ssp_mode = a[0];
		break;
	case BH_OP_WRITE_SC_HOST_SUPPORT: // 7.3.92
		if (s->cfg.no_sc)
			status = ST_UNKNOWN_CMD;
		else if (BH_BOUND(BH_B_SIM_SC_VALUE, a[0] > 1))
			status = ST_INVALID;
		else
			s->sc_host = a[0];
		break;
	case OP(0x06, 0x0004): // 7.6.4
		if (BH_BOUND(BH_B_SIM_DEBUG_VALUE, a[0] > 1))
			status = ST_INVALID;
		else
			s->debug_mode = a[0];
		break;
	case BH_OP_WRITE_LE_HOST_SUPPORT:
		s->le_host = a[0] & 1u;
		break;
	default:
		return false;
	}
	btsim_cc(s, op, status, NULL, 0);
	return true;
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
		btsim_cc(s, op, ST_UNKNOWN_CMD, NULL, 0);
		return;
	}
	if (BH_BOUND(BH_B_SIM_CMD_PLEN, plen != d->plen)) {
		s->st.cmds_bad_params++;
		if (d->status)
			btsim_cs(s, op, ST_INVALID);
		else
			btsim_cc(s, op, ST_INVALID, NULL, 0);
		return;
	}
	// A mutated build may get here with too few bytes: never read past them.
	if (plen < d->plen)
		return;

	if (op == BH_OP_RESET) {
		ctl_reset(s);
		btsim_cc(s, op, ST_OK, NULL, 0);
	} else if (!host_commands(s, op, a) && !btsim_scan_cmd(s, op, a) && !btsim_conn_cmd(s, op, a) &&
		   !btsim_sec_cmd(s, op, a)) {
		info_commands(s, op, a);
	}
}

void btsim_rx(struct btsim *s, const uint8_t *h4, size_t len, uint64_t now)
{
	s->now = now;
	btsim_air_saw(s->air, now);
	if (BH_BOUND(BH_B_SIM_H4_EMPTY, len < 1)) {
		s->st.bad_packets++;
		return;
	}
	if (h4[0] == BH_H4_COMMAND)
		on_command(s, h4 + 1, len - 1);
	else if (h4[0] == BH_H4_ACL)
		btsim_acl(s, h4 + 1, len - 1);
	else
		s->st.other_h4++;
}

// ---- time ----
// What has arrived over the air. Out of range it waits, as the link layer would keep
// sending it; a connection that ends meanwhile takes it along.
static void arrivals(struct btsim *s)
{
	for (unsigned i = 0; i < s->in_n;) {
		if (s->inbox[i].at > s->now || !btsim_reach(s, s->inbox[i].from)) {
			i++;
			continue;
		}
		struct btsim_msg m = s->inbox[i];
		s->in_n--;
		memmove(&s->inbox[i], &s->inbox[i + 1], (s->in_n - i) * sizeof m);
		if (m.link_id) {
			struct btsim_link *l = btsim_link_by_id(s->air, m.link_id);
			if (BH_BOUND(BH_B_SIM_STALE, !l || (l->state == LK_UP && !btsim_conn_of(s, l))))
				continue;
		}
		if (m.kind == M_EVENT)
			btsim_evt(s, m.code, m.data, m.len);
		else if (m.kind == M_LE)
			btsim_le_evt(s, m.code, m.data, m.len);
		else
			btsim_conn_msg(s, &m);
	}
}

void btsim_tick(struct btsim *s, uint64_t now)
{
	s->now = now;
	btsim_air_saw(s->air, now);
	arrivals(s);
	btsim_scan_tick(s);
	btsim_conn_tick(s);
}

uint64_t btsim_next(const struct btsim *s)
{
	uint64_t best = btsim_scan_next(s);
	earlier(&best, btsim_conn_next(s));
	for (unsigned i = 0; i < s->in_n; i++)
		if (btsim_reach(s, s->inbox[i].from))
			earlier(&best, s->inbox[i].at);
	return best;
}
