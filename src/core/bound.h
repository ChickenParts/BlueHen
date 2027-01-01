// Every length check, and every check guarding a count or a protocol rule, is a mutation
// point: BH_BOUND(id, cond), where cond makes the code reject or take the guarded branch.
// `ninja mutate` switches each off in turn and a test must then fail.
#pragma once
#include "bluehen/limits.h"

#define BH_BOUND(id, cond) (BH_BOUND_OFF(id) ? 0 : (cond))

enum {
	BH_B_NONE,

	// hci.c
	BH_B_EVT_SHORT, BH_B_EVT_LEN, BH_B_CC_SHORT, BH_B_CC_STATUS, BH_B_CS_LEN, BH_B_NOCP_LEN, BH_B_NOCP_UNKNOWN,
	BH_B_NOCP_EXCESS, BH_B_DISC_LEN, BH_B_LEMETA_SHORT, BH_B_LECONN_LEN, BH_B_CONN_FULL, BH_B_CONN_DUP,
	BH_B_ACL_SHORT, BH_B_ACL_LEN, BH_B_ACL_HANDLE, BH_B_PKT_EMPTY,
	BH_B_CMD_PLEN, BH_B_CMD_QFULL, BH_B_CMD_NOTREADY, BH_B_CREDIT, BH_B_CC_NOMATCH, BH_B_CMD_TIMEOUT, BH_B_NCMD_CLAMP,
	BH_B_INIT_STATUS, BH_B_INIT_RETLEN, BH_B_INIT_RETRIES, BH_B_CAP, BH_B_CAP_LE, BH_B_CAP_BREDR,
	BH_B_ACL_STATE, BH_B_ACL_ZERO, BH_B_ACL_NOCONN, BH_B_ACL_NOBUF, BH_B_ACL_QFULL, BH_B_ACL_CREDITS, BH_B_ACL_FRAG,
	BH_B_HAS_RANGE,
	BH_B_COUNT
};
