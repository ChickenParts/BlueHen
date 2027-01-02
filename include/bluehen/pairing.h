// What pairing gives and asks, the same for classic pairing (src/core/ssp.h) and for Low
// Energy pairing: what a bond holds, what a person is asked, how it ends.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// What our side can show and take (Core 6.0 Vol 3 Part C 5.2.2.5). On classic links
// KEYBOARD_DISPLAY counts as DISPLAY_YESNO.
enum bh_io_cap {
	BH_IO_DISPLAY_ONLY,
	BH_IO_DISPLAY_YESNO,
	BH_IO_KEYBOARD_ONLY,
	BH_IO_NONE,
	BH_IO_KEYBOARD_DISPLAY,
};

enum bh_ask {
	BH_ASK_COMPARE,      // does the other side show `value`? yes or no
	BH_ASK_TYPE_PASSKEY, // type the number the other side shows
	BH_ASK_TYPE_PIN,     // type the device's PIN: bh_ssp_answer_pin()
	BH_SHOW_PIN,         // `value`, as six digits, is to be typed on the device
	BH_ASK_ALLOW,        // the device wants to pair: allow it?
	BH_SHOW_PASSKEY,     // `value`, as six digits, is to be typed on the device
	BH_SHOW_PROGRESS,    // `value` digits have been typed there; classic pairing never says
};

enum bh_pair_result {
	BH_PAIR_OK,
	BH_PAIR_REFUSED_HERE,  // by the user, or because we are not pairable
	BH_PAIR_REFUSED_THERE, // by the other side, also: "too many attempts, wait"
	BH_PAIR_TIMEOUT,       // the user or the device did not answer
	BH_PAIR_LOST,          // the link or the controller went
	BH_PAIR_NO_KEY_THERE,  // the device no longer has our key
	BH_PAIR_PIN_OFF,       // needs a PIN, which is switched off
	BH_PAIR_WEAK,          // less secure than it must be: nothing is kept
	BH_PAIR_FAILED,        // anything else
};

// One bonded device. The keys are secret: never printed, wiped with bh_wipe() when done.
struct bh_bond {
	uint8_t addr[6]; // identity address, least significant byte first
	bool random;
	bool has_link_key;
	uint8_t link_key[16], link_key_type; // as HCI carries them (Vol 4 Part E 7.7.24)
	// LE keys, least significant byte first, as HCI and SMP carry them. With Secure
	// Connections `ltk` is the one key of both. In legacy pairing each side gives the
	// other a key: `ltk` is the one the device gave, which encrypts when we are central,
	// and `local_ltk` the one we gave, which we answer with when we are peripheral.
	bool has_ltk;
	uint8_t ltk[16], rand[8];
	uint16_t ediv;
	bool has_local_ltk;
	uint8_t local_ltk[16], local_rand[8];
	uint16_t local_ediv;
	bool sc; // made with Secure Connections
	bool has_irk;
	uint8_t irk[16];
	bool authenticated; // protected against someone in the middle
};

// The owner's side. A callback may call back into the pairing it came from.
struct bh_pair_io {
	void *ctx;
	// A question for the person, or something to show them. Nothing waits forever:
	// without an answer the pairing ends.
	void (*ask)(void *ctx, uint16_t handle, enum bh_ask, uint32_t value);
	// Exactly once for every pairing that was started here, and for every one another
	// device started while we were pairable. One refused because we were not is not
	// reported. The
	// bond is given with BH_PAIR_OK only, and only until the callback returns; NULL with
	// BH_PAIR_OK: paired and encrypted, but the device wants nothing kept.
	void (*done)(void *ctx, uint16_t handle, enum bh_pair_result, const struct bh_bond *);
	// The bond kept for this device, or NULL. The pointer is not kept.
	const struct bh_bond *(*bond)(void *ctx, const uint8_t addr[6], bool random);
	// The class of device seen for this address, 0 if none: a keyboard that wants a PIN
	// is shown one to type. May be NULL.
	uint32_t (*cod)(void *ctx, const uint8_t addr[6]);
};
