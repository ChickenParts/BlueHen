// btsim: a virtual Bluetooth controller. It is handed the H4 packets a host writes and
// hands back the packets a controller would send; it does no I/O of its own.
//
// Two kinds of device can be at the other end. Scripted peers answer inquiry,
// advertise, have names, accept a connection and echo its data. Other btsims on the
// same air (air.h) can also be paged, connected, paired and encrypted to.
//
// Nothing here is secret or secure. Link keys and passkeys are made up, equal at both
// ends and predictable; PINs and keys are compared as they are; no data is encrypted.
//
// It is a test double, not a conformance device. Layouts and event order follow the
// Bluetooth Core Specification 6.0, Vol 4 Part E, Vol 2 Part F and Vol 6 Part D.
//
// The `send` callback must not call back into any btsim: queue the packet.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BTSIM_MAX_PEERS 160
#define BTSIM_MAX_CONN 8
#define BTSIM_ACCEPT_LIST 8
#define BTSIM_ADV_MAX 31
#define BTSIM_EIR_LEN 240
#define BTSIM_NAME_LEN 248
#define BTSIM_ACL_LEN 251 // a larger ACL packet from the host is dropped
#define BTSIM_ACL_PKTS 8  // buffers for BR/EDR, and the same again for LE
#define BTSIM_ADV_MS 100u // between advertising reports when a peer gives no interval
#define BTSIM_AIR_MAX 8   // controllers on one air
#define BTSIM_AIR_LINKS 32
#define BTSIM_INBOX 160   // what is on its way to one controller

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
	// Misbehavior, for tests. Between two btsims either one's setting counts.
	uint8_t key_size; // classic encryption key size, 0 = 16
	uint8_t key_type; // not 0: the Key_Type of every new link key
	bool legacy_pin;  // pairs with a PIN even when both ends have Simple Pairing on
	bool no_ssp;      // lists Simple Pairing and refuses it, like an older controller
	bool no_sc;       // the same for Secure Connections
	// LE only, without a public address: Read_BD_ADDR answers zeroes and whatever would
	// use that address is refused. `addr` still tells the controllers apart.
	bool no_public_addr;
};

struct btsim_stats {
	unsigned cmds, cmds_unknown, cmds_bad_params, bad_packets, other_h4, acl_in, acl_echo, acl_bad_handle, acl_too_long,
		adv_reports, inquiries, name_requests;
	unsigned acl_no_buffer; // sent without a free buffer: dropped
	unsigned inbox_full;    // something from the air was lost for want of room
};

struct btsim_link;

struct btsim_conn {
	bool used, le, central;
	uint16_t handle;
	uint8_t peer;            // scripted peer, when link is NULL
	struct btsim_link *link; // to another btsim
	uint8_t side;            // which end of the link this is
	unsigned out;            // ACL packets the other end has not taken
};

// On its way over the air to one controller.
struct btsim_msg {
	uint64_t at;
	uint32_t link_id; // not 0: dropped unless the receiver still has this connection
	uint8_t kind, code, from;
	uint16_t len;
	uint8_t data[BTSIM_ACL_LEN + 4];
};

// What two btsims share about one connection (or one being made).
struct btsim_link {
	uint8_t state, sec;
	bool le;
	uint32_t id;
	struct btsim *end[2]; // 0: who asked for the connection; NULL: gone
	uint64_t deadline;    // of what is pending, 0 none
	uint64_t lost_at;     // out of range or gone: the connection times out then
	uint64_t supervision;
	bool switch_ok;       // classic: the caller allows a role switch
	uint8_t init;         // which end started the security procedure
	bool authed, encrypted, authenticated, sc;
	uint8_t io[2], authreq[2];
	bool answered[2];
	uint32_t passkey, entered[2];
	uint8_t pin[2][16], pin_len[2];
	uint8_t key[16]; // LE: the LTK the central gave; classic: the first host's link key
};

struct btsim_air;

struct btsim {
	struct btsim_cfg cfg;
	int (*send)(void *ctx, const uint8_t *h4, size_t len);
	void *ctx;
	uint64_t now;
	struct btsim_air *air;
	uint8_t air_index;
	// what the host has configured, all lost by HCI_Reset
	uint8_t event_mask[8], le_event_mask[8];
	uint8_t class_of_dev[3], scan_enable, le_host, inquiry_mode, ssp_mode, sc_host, debug_mode;
	uint8_t local_name[BTSIM_NAME_LEN], eir[BTSIM_EIR_LEN];
	uint8_t random_addr[6];
	bool random_set;
	struct {
		bool enabled;
		uint8_t type, own_type, peer_type, peer[6];
		uint8_t data[BTSIM_ADV_MAX], data_len, rsp[BTSIM_ADV_MAX], rsp_len;
	} adv;
	struct {
		bool enabled, filter_dup;
		uint8_t type, own_type, policy;
	} scan;
	uint64_t next_adv[BTSIM_MAX_PEERS + BTSIM_AIR_MAX];
	bool reported[BTSIM_MAX_PEERS + BTSIM_AIR_MAX];
	struct {
		bool running;
		uint64_t end, next_at;
		unsigned next_peer, max, found;
	} inquiry;
	struct {
		bool pending, cancelled;
		uint8_t addr[6];
		uint64_t at, timeout;
	} name_req;
	struct { // classic: a connection being paged
		bool pending, asked, switch_ok;
		uint8_t addr[6];
		uint32_t link; // what is being asked of another controller
		uint64_t at, timeout;
	} page;
	uint8_t accept[BTSIM_ACCEPT_LIST][7]; // address type, address
	unsigned n_accept;
	struct btsim_conn conn[BTSIM_MAX_CONN];
	uint16_t next_handle;
	struct { // LE_Create_Connection that nobody has answered yet
		bool pending;
		uint8_t params[25];
		uint64_t at;
	} creating;
	struct btsim_msg inbox[BTSIM_INBOX];
	unsigned in_n; // oldest first
	struct btsim_stats st;
};

// A powered controller that is on no air; join after this. Not for one that is already
// on an air: switch that one off and on instead.
void btsim_init(struct btsim *, const struct btsim_cfg *, int (*send)(void *, const uint8_t *, size_t), void *ctx);
// Switched off and on again: as HCI_Reset does, silently. Stays on its air.
void btsim_power_off(struct btsim *);
void btsim_rx(struct btsim *, const uint8_t *h4, size_t len, uint64_t now);
void btsim_tick(struct btsim *, uint64_t now);
uint64_t btsim_next(const struct btsim *); // absolute ns, UINT64_MAX = nothing
// Supported_Commands as reported, and the command table: entry i's opcode, exact
// parameter length, position in the mask (octet -1: none) and whether it is answered
// with Command Status.
void btsim_supported_commands(uint8_t out[64]);
size_t btsim_ncmds(void);
void btsim_cmd_info(size_t i, uint16_t *op, uint8_t *plen, int *octet, int *bit, bool *status);
