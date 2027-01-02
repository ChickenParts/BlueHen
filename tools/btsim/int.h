// Shared between the btsim source files. Section numbers are Core 6.0 Vol 4 Part E
// unless said otherwise.
#pragma once
#include "air.h"
#include "btsim.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include <string.h>

// Status codes, Vol 1 Part F 2
#define ST_OK 0x00
#define ST_UNKNOWN_CMD 0x01
#define ST_UNKNOWN_CONN BH_ST_UNKNOWN_CONNECTION
#define ST_PAGE_TIMEOUT BH_ST_PAGE_TIMEOUT
#define ST_AUTH_FAIL BH_ST_AUTHENTICATION_FAILURE
#define ST_KEY_MISSING 0x06
#define ST_MEM_FULL 0x07
#define ST_CONN_TIMEOUT 0x08
#define ST_CONN_LIMIT 0x09
#define ST_CONN_EXISTS 0x0B
#define ST_DISALLOWED BH_ST_COMMAND_DISALLOWED
#define ST_LIMITED_RES 0x0D
#define ST_ACCEPT_TIMEOUT 0x10
#define ST_UNSUPPORTED 0x11
#define ST_INVALID 0x12
#define ST_USER_TERMINATED BH_ST_REMOTE_USER_TERMINATED
#define ST_LOCAL_TERMINATED BH_ST_LOCAL_HOST_TERMINATED
#define ST_PAIRING_NOT_ALLOWED 0x18
#define ST_UNSUPPORTED_REMOTE BH_ST_UNSUPPORTED_REMOTE_FEATURE
#define ST_LMP_TIMEOUT 0x22 // LMP or LL response timeout
#define ST_COLLISION 0x23
#define ST_MODE_NOT_ACCEPTABLE 0x25
#define ST_INSUFFICIENT BH_ST_INSUFFICIENT_SECURITY
#define ST_MIC_FAILURE 0x3D

// Whether the controller has the own address of this Own_Address_Type (7.8.9, 7.8.11,
// 7.8.12): public needs a public address, random one that has been set.
static inline bool btsim_has_own_address(const struct btsim *s, uint8_t own_type)
{
	return own_type & 1u ? s->random_set : !s->cfg.no_public_addr;
}

#define MS UINT64_C(1000000)
#define SLOT UINT64_C(625000)
#define REPORT_GAP (10 * MS)          // between inquiry results
#define NAME_DELAY (20 * MS)          // before a name request or a scripted page ends
#define INQUIRY_UNIT (1280 * MS)      // 7.1.1
#define AIR_POLL (20 * MS)            // how often a pending page or connection looks again
#define PAGE_TIMEOUT (0x2000 * SLOT)  // 7.3.16 default
#define ACCEPT_TIMEOUT (0x1FA0 * SLOT) // 7.3.14 default
#define SUPERVISION (0x7D00 * SLOT)   // 7.3.42 default
#define LMP_TIMEOUT (30000 * MS)      // Vol 2 Part C 2.4.1
#define LL_TIMEOUT (40000 * MS)       // Vol 6 Part B 5.2

#define OP(ogf, ocf) BH_OP(ogf, ocf)

enum { LK_FREE, LK_PAGING, LK_UP };
enum { M_EVENT, M_LE, M_ACL, M_DONE, M_DROP };
// what a link's security is waiting for
enum {
	SEC_IDLE,
	SEC_KEY_INIT, // the link key of who asked
	SEC_KEY_RESP, // the other one's
	SEC_IO_INIT,
	SEC_IO_RESP,
	SEC_CONFIRM,
	SEC_PASSKEY,
	SEC_PIN_INIT,
	SEC_PIN_RESP,
	SEC_LTK,
};

static inline uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t get32(const uint8_t *p) { return get16(p) | (uint32_t)get16(p + 2) << 16; }
static inline void put16(uint8_t *p, unsigned v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}
static inline void put32(uint8_t *p, uint32_t v)
{
	put16(p, v);
	put16(p + 2, v >> 16);
}
static inline void earlier(uint64_t *best, uint64_t at)
{
	if (at < *best)
		*best = at;
}

// btsim.c: events to this controller's own host
void btsim_evt(struct btsim *, uint8_t code, const uint8_t *params, size_t plen);
void btsim_le_evt(struct btsim *, uint8_t sub, const uint8_t *params, size_t plen);
void btsim_cc(struct btsim *, uint16_t op, uint8_t status, const void *ret, size_t retlen);
void btsim_cs(struct btsim *, uint16_t op, uint8_t status);
void btsim_features(const struct btsim *, uint8_t page, uint8_t out[8]);

// air.c
bool btsim_reach(const struct btsim *, unsigned other); // on the air and not cut off
struct btsim *btsim_other(const struct btsim *, unsigned i); // the i-th on the air, if not this one
// Something for `to`, which needs `from` in range to arrive.
void btsim_post(struct btsim *to, const struct btsim *from, uint32_t link_id, uint8_t kind, uint8_t code,
		const void *data, size_t len, uint64_t at);
struct btsim_link *btsim_link_new(struct btsim_air *);
struct btsim_link *btsim_link_by_id(struct btsim_air *, uint32_t id);
void btsim_air_saw(struct btsim_air *, uint64_t now);

// conn.c
struct btsim_conn *btsim_conn_find(struct btsim *, uint16_t handle);
struct btsim_conn *btsim_conn_of(struct btsim *, const struct btsim_link *);
void btsim_conn_end(struct btsim *, struct btsim_conn *, uint8_t reason); // tells this host
void btsim_leave(struct btsim *);                                        // every connection, silently
bool btsim_conn_cmd(struct btsim *, uint16_t op, const uint8_t *a);
void btsim_acl(struct btsim *, const uint8_t *p, size_t len);
void btsim_conn_msg(struct btsim *, const struct btsim_msg *);
void btsim_conn_tick(struct btsim *);
uint64_t btsim_conn_next(const struct btsim *);

// scan.c
bool btsim_scan_cmd(struct btsim *, uint16_t op, const uint8_t *a);
void btsim_scan_tick(struct btsim *);
uint64_t btsim_scan_next(const struct btsim *);

// sec.c
bool btsim_sec_cmd(struct btsim *, uint16_t op, const uint8_t *a);
void btsim_sec_timeout(struct btsim_link *, uint64_t now);
