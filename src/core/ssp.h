// Classic pairing (Core 6.0 Vol 3 Part C 5.2, Vol 4 Part E 7): Secure Simple Pairing,
// Secure Connections and the PIN pairing of devices older than Bluetooth 2.1, and
// authenticating with a stored key. The controller does the cryptography; what is
// decided here is what is accepted, what the person is asked, and what is kept. No
// system calls; one caller at a time.
//
// The owner passes on the controller core's events, command answers and states (to the
// links first, then here), and the links' encrypted() and down(), and calls bh_ssp_tick() at bh_ssp_next().
//
// A pairing is refused unless the owner asked for it or bh_ssp_pairable() is on, and
// an incoming one always needs a person. A failed or refused pairing changes no bond.
// done() reports BH_PAIR_OK only once the link is encrypted with the key.
//
// A link on which pairing failed is disconnected. After a refusal of our own that happens
// only if the controller does not end the pairing itself.
#pragma once
#include "bluehen/crypto.h"
#include "bluehen/link.h"
#include "bluehen/pairing.h"

// Private. One link's pairing.
struct bh_ssp_slot {
	uint8_t state, ask; // ask: the bh_ask that waits for an answer, plus one
	bool mine, auth_sent, approved;
	bool owes_done; // done() has not been called yet
	bool numbered;  // the number to compare, show or type has arrived
	bool peer_known, ssp_seen, model_passkey, model_compare, have_key;
	uint8_t features_asked; // how far a PIN request has come
	uint8_t io, peer_io, authreq, peer_authreq;
	uint16_t handle, serial;
	uint8_t addr[6];
	uint8_t key[16], key_type;
	uint64_t deadline, encrypt_at;
	// a command that found the queue full, or waits its turn
	uint16_t owe_op;
	uint8_t owe_len, owe_kind, owe[23];
	uint8_t random_tries;
	bool random_wanted;
	uint16_t random_serial;
	struct bh_crypto_req random;
	struct bh_ssp *ssp;
};

// Provided by the caller; treat the members as private.
struct bh_ssp {
	struct bh_links *links;
	struct bh_pair_io io;
	const struct bh_crypto *crypto;
	uint64_t now, retry_at;
	uint16_t serial;
	bool pumping, pairable, pin_allowed;
	uint8_t cap;
	struct bh_ssp_slot slot[BH_CONN_MAX];
};

void bh_ssp_init(struct bh_ssp *, struct bh_links *, const struct bh_pair_io *, const struct bh_crypto *);
// Make a new bond with the device on this link, which is not encrypted yet. done()
// follows. A pairing the other side has just begun becomes this one.
// 0, -BH_E_NODEV, -BH_E_NOENT, -BH_E_INVAL (an LE link, or no such capability),
// -BH_E_EXIST (encrypted already: disconnect first) or -BH_E_AGAIN (one is running).
int bh_ssp_pair(struct bh_ssp *, uint16_t handle, enum bh_io_cap, uint64_t now);
// Authenticate with the stored key, then encrypt; done() follows. Never starts a pairing.
// As bh_ssp_pair(), and -BH_E_NOENT also when no usable key is stored.
int bh_ssp_secure(struct bh_ssp *, uint16_t handle, uint64_t now);
// Whether devices may pair with us on their own initiative, and what we can do then. Off
// after init. A pairing already running goes on.
void bh_ssp_pairable(struct bh_ssp *, bool on, enum bh_io_cap);
// The answer to BH_ASK_COMPARE, _ALLOW and _TYPE_PASSKEY (`passkey`, 0 to 999999), or no
// to any question, also to a PIN or passkey being shown. 0, -BH_E_NOENT (not asked, or
// answered already) or -BH_E_INVAL (no such passkey, or yes is no answer to this).
int bh_ssp_answer(struct bh_ssp *, uint16_t handle, bool yes, uint32_t passkey, uint64_t now);
// The answer to BH_ASK_TYPE_PIN: 1 to 16 bytes. 0, -BH_E_NOENT or -BH_E_INVAL.
int bh_ssp_answer_pin(struct bh_ssp *, uint16_t handle, const char *pin, size_t len, uint64_t now);
// Give up the pairing on this link: done(BH_PAIR_REFUSED_HERE) and the link is ended.
// 0 or -BH_E_NOENT.
int bh_ssp_cancel(struct bh_ssp *, uint16_t handle, uint64_t now);
void bh_ssp_allow_pin(struct bh_ssp *, bool on); // on after init

void bh_ssp_event(struct bh_ssp *, uint8_t code, const uint8_t *p, size_t len, uint64_t now);
void bh_ssp_cmd_done(struct bh_ssp *, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		     uint64_t now);
void bh_ssp_hci_state(struct bh_ssp *, enum bh_hci_state, uint64_t now);
void bh_ssp_encrypted(struct bh_ssp *, const struct bh_link *, int status, uint64_t now);
void bh_ssp_link_down(struct bh_ssp *, uint16_t handle, uint64_t now);
void bh_ssp_tick(struct bh_ssp *, uint64_t now);
uint64_t bh_ssp_next(const struct bh_ssp *); // absolute ns, UINT64_MAX = nothing
