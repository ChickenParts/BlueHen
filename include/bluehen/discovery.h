// Discovery of classic and LE devices, on top of the controller core (hci.h). Feed it
// the core's events, command answers and states; it sends its commands through the core.
// No system calls; one caller at a time.
//
// The machine stays invisible: it never enables page or inquiry scan, and it scans LE
// actively under a random non-resolvable address that is new at every start.
#pragma once
#include "bluehen/hci.h"

struct bh_device {
	uint8_t addr[6]; // least significant byte first, as HCI carries it
	bool random, classic, le, bonded, connected, name_complete;
	int8_t rssi;
	bool has_rssi;
	uint32_t cod;
	bool has_cod;
	uint16_t appearance;
	bool has_appearance;
	int8_t tx_power;
	bool has_tx_power;
	char name[BH_NAME_MAX + 1];       // always valid UTF-8 without control characters; "" unknown
	uint8_t uuids[BH_DEV_UUIDS][16];  // most significant byte first
	unsigned n_uuids;
	struct {
		uint16_t company;
		uint8_t len, data[BH_MFG_MAX];
	} mfg;
	bool has_mfg;
	uint64_t seen; // when last heard
};

enum bh_dev_change { BH_DEV_ADDED, BH_DEV_CHANGED, BH_DEV_REMOVED };

// A callback must not call back into the same bh_disc, except random, which may answer
// with bh_disc_random() at once.
struct bh_disc_io {
	void *ctx;
	void (*device)(void *ctx, const struct bh_device *, enum bh_dev_change);
	void (*active)(void *ctx, bool on);
	void (*random)(void *ctx, size_t len); // answered by bh_disc_random(), now or later
	// An LE advertisement, from the watch's scan or from discovery's: `connectable` says
	// whether a connection can be asked for (directed advertising to us included). Not
	// called while paused, nor for scan responses. May call bh_disc_pause(). NULL: nobody
	// wants to know.
	void (*heard)(void *ctx, const uint8_t addr[6], bool random, bool connectable, int8_t rssi);
	// Under which address what was heard from an LE device goes into the table: the
	// owner may replace a private address by the identity it stands for. False: leave
	// this report out of the table (the owner does not know yet). heard() is told the
	// address on the air all the same. Must not call into this bh_disc. NULL: as heard.
	bool (*identity)(void *ctx, uint8_t addr[6], bool *random);
};

struct bh_disc_entry {
	bool used, name_tried, has_reported;
	int8_t reported_rssi;
	struct bh_device d;
};

// Provided by the caller; treat the members as private.
struct bh_disc {
	struct bh_hci *hci;
	struct bh_disc_io io;
	uint64_t now, session_start, retry_at, inquiry_deadline, name_deadline, turn_until, resumed_at, renew_at;
	bool want_classic, want_le, paused, watch;
	bool name_ending; // cancelled; Remote Name Request Complete is still to come
	bool name_again;  // cancelled for a pause: ask this name again
	uint8_t busy, generation; // the one command of ours that is unanswered
	bool pumping, alternate, inquiring, scanning, name_pending;
	bool random_asked, have_addr;
	uint8_t params, params_sent; // the kind of LE scan the controller has parameters for
	uint8_t addr[6], name_addr[6];
	struct bh_disc_entry entries[BH_DEVICES_MAX];
};

void bh_disc_init(struct bh_disc *, struct bh_hci *, const struct bh_disc_io *);
// Look for classic devices, LE devices or both until stopped. Calling it again changes
// which. 0, -BH_E_NODEV (controller not ready) or -BH_E_INVAL (nothing it can do).
int bh_disc_start(struct bh_disc *, bool classic, bool le, uint64_t now);
void bh_disc_stop(struct bh_disc *, uint64_t now);
bool bh_disc_active(const struct bh_disc *);
// Hold discovery back while something else needs the radio, such as a connection being
// made. Discovery stays active for those who asked for it (no active() call, devices and
// names are kept), but the inquiry, the scan and a name request are ended and none is
// started. Devices do not expire. Unpaused it goes on, and gives every device its full
// time again. Calling it twice is the same as once. It lasts across a controller reset,
// and ends with bh_disc_reset().
void bh_disc_pause(struct bh_disc *, bool paused, uint64_t now);
// Watch for devices that come back, such as bonded ones that reconnect by advertising:
// while on and no discovery is active, scan LE passively (nothing is sent) at a low duty
// cycle and report to heard(). This scan neither adds to the device table nor changes it.
// Discovery takes precedence, even one without LE; pause applies to both. Neither
// active() nor bh_disc_active() is about the watch. It lasts until switched off or
// bh_disc_reset().
void bh_disc_watch(struct bh_disc *, bool on, uint64_t now);
// Nothing of discovery's runs in the controller and no command of its is unanswered.
// After bh_disc_pause(true), this is when a connection can be made. There is no callback:
// it only changes inside a call into this bh_disc, so ask again after each one (the
// events, command answers, states and ticks passed on; bh_disc_next() covers the time
// limits).
bool bh_disc_quiet(const struct bh_disc *);
void bh_disc_random(struct bh_disc *, const void *buf, size_t len, uint64_t now);
// The core's callbacks, passed on.
void bh_disc_event(struct bh_disc *, uint8_t code, const uint8_t *p, size_t len, uint64_t now);
void bh_disc_cmd_done(struct bh_disc *, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		      uint64_t now);
void bh_disc_hci_state(struct bh_disc *, enum bh_hci_state, uint64_t now);
void bh_disc_reset(struct bh_disc *); // controller gone: every device REMOVED, discovery off
void bh_disc_tick(struct bh_disc *, uint64_t now);
uint64_t bh_disc_next(const struct bh_disc *); // absolute ns, UINT64_MAX = nothing

void bh_disc_each(struct bh_disc *, void (*fn)(void *, const struct bh_device *), void *ctx);
struct bh_device *bh_disc_find(struct bh_disc *, const uint8_t addr[6], bool random);
int bh_disc_remove(struct bh_disc *, const uint8_t addr[6], bool random); // 0 or -BH_E_NOENT
// The owner's knowledge of a device, such as a bonded one that has not been heard: the
// entry is made if there is none, edit() changes it (not its address), and it is
// reported, ADDED or CHANGED. One that is neither bonded nor connected after that ages
// from now. 0 or -BH_E_NOBUFS (the table is full of bonded and connected devices).
int bh_disc_put(struct bh_disc *, const uint8_t addr[6], bool random, void (*edit)(void *ctx, struct bh_device *),
		void *ctx, uint64_t now);
