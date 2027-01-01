// btsim: a virtual Bluetooth controller. It is handed the H4 packets a host writes and
// hands back the packets a controller would send; it does no I/O of its own. Peers are
// scripted: they answer inquiry, advertise, have names, accept a connection and echo
// its data.
//
// It is a test double, not a conformance device. Layouts follow the Bluetooth Core
// Specification 6.0, Vol 4 Part E.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BTSIM_MAX_PEERS 160
#define BTSIM_MAX_CONN 4
#define BTSIM_ACCEPT_LIST 8
#define BTSIM_ADV_MAX 31
#define BTSIM_EIR_LEN 240
#define BTSIM_NAME_LEN 248
#define BTSIM_ACL_LEN 251 // a larger ACL packet from the host is dropped
#define BTSIM_ACL_PKTS 8
#define BTSIM_ADV_MS 100u  // between advertising reports when a peer gives no interval

// A scripted peer. Addresses are least significant byte first, as HCI carries them.
struct btsim_peer {
	uint8_t addr[6];
	bool classic, le;
	bool random; // its LE address is a random one
	int8_t rssi;
	uint32_t cod; // Class_of_Device, 24 bits
	uint8_t adv[BTSIM_ADV_MAX], adv_len;
	uint8_t rsp[BTSIM_ADV_MAX], rsp_len; // scan response, for active scanning
	uint8_t eir[BTSIM_EIR_LEN];          // all zero: the peer has no extended inquiry response
	char name[BTSIM_NAME_LEN + 1];       // what a remote name request gets; need not be UTF-8
	uint32_t interval_ms;
};

struct btsim_cfg {
	uint8_t addr[6]; // the controller's own
	struct btsim_peer peers[BTSIM_MAX_PEERS];
	unsigned n_peers;
	bool refuse_scan_during_inquiry; // like controllers that cannot do both
};

struct btsim_stats {
	unsigned cmds, cmds_unknown, cmds_bad_params, bad_packets, other_h4, acl_in, acl_echo, acl_bad_handle, acl_too_long,
		adv_reports, inquiries, name_requests;
};

struct btsim_conn {
	bool used;
	uint16_t handle;
	uint8_t peer;
};

struct btsim {
	struct btsim_cfg cfg;
	int (*send)(void *ctx, const uint8_t *h4, size_t len);
	void *ctx;
	uint64_t now;
	// what the host has configured, all lost by HCI_Reset
	uint8_t event_mask[8], le_event_mask[8];
	uint8_t class_of_dev[3], scan_enable, le_host, inquiry_mode;
	uint8_t local_name[BTSIM_NAME_LEN];
	uint8_t random_addr[6];
	bool random_set;
	struct {
		bool enabled;
		uint8_t data[BTSIM_ADV_MAX], data_len, rsp[BTSIM_ADV_MAX], rsp_len;
	} adv;
	struct {
		bool enabled, filter_dup;
		uint8_t type, own_type, policy;
	} scan;
	uint64_t next_adv[BTSIM_MAX_PEERS];
	bool reported[BTSIM_MAX_PEERS];
	struct {
		bool running;
		uint64_t end, next_at;
		unsigned next_peer, max, found;
	} inquiry;
	struct {
		bool pending, cancelled;
		uint8_t addr[6];
		uint64_t at;
	} name_req;
	uint8_t accept[BTSIM_ACCEPT_LIST][7]; // address type, address
	unsigned n_accept;
	struct btsim_conn conn[BTSIM_MAX_CONN];
	uint16_t next_handle;
	bool creating; // LE_Create_Connection that nobody answered
	struct btsim_stats st;
};

void btsim_init(struct btsim *, const struct btsim_cfg *, int (*send)(void *, const uint8_t *, size_t), void *ctx);
void btsim_rx(struct btsim *, const uint8_t *h4, size_t len, uint64_t now);
void btsim_tick(struct btsim *, uint64_t now);
uint64_t btsim_next(const struct btsim *); // absolute ns, UINT64_MAX = nothing
// Supported_Commands as reported, and the command table: entry i's opcode, exact
// parameter length, position in the mask (octet -1: none) and whether it is answered
// with Command Status.
void btsim_supported_commands(uint8_t out[64]);
size_t btsim_ncmds(void);
void btsim_cmd_info(size_t i, uint16_t *op, uint8_t *plen, int *octet, int *bit, bool *status);
