// LE pairing: the Security Manager Protocol on the L2CAP channel BH_CID_SMP (Core 6.0
// Vol 3 Part H), LE Secure Connections and LE legacy pairing, in both roles, and
// encrypting with a stored key. One pairing per link.
//
// The owner calls bh_smp_init() after bh_l2cap_init() and before a link is up, passes on
// the links' encrypted() and ltk_wanted(), and bh_smp_tick(). Links coming and going
// reach this through L2CAP, whose bh_l2cap_link_up() must have been called for a link
// before anything is started on it.
//
// Everything the other device sends is hostile. No secret is logged or traced here.
#pragma once
#include "bluehen/crypto.h"
#include "bluehen/hci.h"
#include "bluehen/link.h"
#include "bluehen/pairing.h"
#include "proto/l2cap.h"

#define BH_SMP_PDU_MAX 65u // a public key (3.5.6)
#define BH_SMP_TX_QUEUE 5u // the keys a legacy responder gives, and a Failed

// Private. Everything here is wiped when the pairing ends.
struct bh_smp_secrets {
	uint8_t tk[16], nonce[16], peer_nonce[16], confirm[16], peer_confirm[16];
	uint8_t dhkey[32], mackey[16], ltk[16], stk[16], check[16], peer_check[16];
	uint8_t peer_ltk[16], peer_rand[8], peer_irk[16];
	uint8_t local_ltk[16], local_rand[8];
	uint8_t c1_first[16], f5_key[16];
	uint8_t early[4][17]; // keys that came before the event that says the link is encrypted
	uint32_t passkey;
	uint16_t peer_ediv, local_ediv;
};

// Private.
struct bh_smp_slot {
	struct bh_smp *smp;
	int ch; // its L2CAP channel, 0: the slot is free
	uint16_t handle, serial;
	uint8_t state, cap, method, round, job, ask, early_n, keys_from_peer, keys_from_us;
	bool central, owes_done, asked_by_us, sc, bonding, driving;
	bool keyed;       // the controller has the key of this pairing
	bool ltk_pending; // the controller wants a key and has not taken our answer
	uint32_t expect;  // the codes the peer may send now
	uint32_t have;    // what has arrived or been worked out
	uint64_t deadline, ask_deadline, encrypt_at;
	uint8_t peer_addr[6], own_addr[6];
	bool peer_random, own_random; // our own: as the link was made (bh_link.own_addr)
	uint8_t preq[7], pres[7];
	uint8_t pkx[32], pky[32], peer_pkx[32], peer_pky[32]; // most significant byte first
	uint8_t ltk_rand[8]; // what the controller asked with
	uint16_t ltk_ediv;
	uint8_t identity[6];
	bool identity_random;
	struct bh_smp_secrets secrets;
	uint16_t job_serial;
	struct bh_crypto_req req;
	struct {
		uint8_t len, d[BH_SMP_PDU_MAX];
	} tx[BH_SMP_TX_QUEUE];
	uint8_t tx_n;
};

// A peer that has failed to pair, and until when it waits (2.3.6). Private.
struct bh_smp_attempt {
	uint8_t addr[6];
	bool random;
	uint8_t failures; // 0: free
	uint64_t until;
};

// Provided by the caller; treat the members as private.
struct bh_smp {
	struct bh_l2cap *l2cap;
	struct bh_links *links;
	struct bh_hci *hci;
	const struct bh_crypto *crypto;
	struct bh_pair_io io;
	uint64_t now;
	uint16_t serial;
	bool pairable, allow_legacy, offer_sc;
	uint8_t pairable_cap;
	struct bh_smp_slot slot[BH_CONN_MAX];
	struct bh_smp_attempt attempts[BH_SMP_ATTEMPTS];
};

// Takes the fixed channel BH_CID_SMP. `pio->cod` is not used. Legacy pairing is accepted,
// Secure Connections offered, and incoming pairing refused until bh_smp_pairable().
void bh_smp_init(struct bh_smp *, struct bh_l2cap *, struct bh_links *, const struct bh_crypto *,
		 const struct bh_pair_io *);
// Pair; done() follows. As LE peripheral this asks the central to (a Security Request),
// and done() follows when it has, or says it will not, or does neither for 30 s.
// 0, -BH_E_NOENT (no such LE link), -BH_E_INVAL (cap), -BH_E_EXIST (encrypted already),
// -BH_E_AGAIN (busy, or too soon after a failure) or -BH_E_NODEV (our address is unknown).
int bh_smp_pair(struct bh_smp *, uint16_t handle, enum bh_io_cap, uint64_t now);
// Encrypt with the stored key; done() follows. As peripheral this asks the central to.
// 0, -BH_E_NOENT (no such link, or nothing stored), -BH_E_EXIST, -BH_E_AGAIN or
// -BH_E_NODEV.
int bh_smp_secure(struct bh_smp *, uint16_t handle, uint64_t now);
void bh_smp_pairable(struct bh_smp *, bool on, enum bh_io_cap);
// Whether LE legacy pairing, which a listener can break, is accepted. Off: BH_PAIR_WEAK.
void bh_smp_policy(struct bh_smp *, bool allow_legacy);
// Whether LE Secure Connections is offered (it is, unless switched off here).
void bh_smp_secure_connections(struct bh_smp *, bool offer);
// The user's answer to ask(). `passkey` counts for BH_ASK_TYPE_PASSKEY only.
// 0, -BH_E_NOENT (nothing is asked) or -BH_E_INVAL (a passkey above 999999, or a yes to
// something only shown).
int bh_smp_answer(struct bh_smp *, uint16_t handle, bool yes, uint32_t passkey, uint64_t now);
// Give up the pairing on this link: done(BH_PAIR_REFUSED_HERE). 0 or -BH_E_NOENT.
int bh_smp_cancel(struct bh_smp *, uint16_t handle, uint64_t now);
// The links' callbacks, passed on. ltk_wanted() is answered from the running pairing or
// the stored bond, and with no key otherwise.
void bh_smp_encrypted(struct bh_smp *, const struct bh_link *, int status, uint64_t now);
void bh_smp_ltk_wanted(struct bh_smp *, const struct bh_link *, const uint8_t rand[8], uint16_t ediv,
		       uint64_t now);
void bh_smp_tick(struct bh_smp *, uint64_t now);
uint64_t bh_smp_next(const struct bh_smp *); // absolute ns, UINT64_MAX = nothing

// ---- resolvable private addresses (Vol 6 Part B 1.3.2.3) ----
// Sets up the request that tells whether `addr` (as HCI carries it) was made with `irk`
// (as in struct bh_bond: least significant byte first): the
// caller sets done and arg, submits it and asks bh_rpa_matched(). False, and nothing set
// up: not a resolvable private address.
bool bh_rpa_prepare(struct bh_crypto_req *, const uint8_t irk[16], const uint8_t addr[6]);
bool bh_rpa_matched(const struct bh_crypto_req *, const uint8_t addr[6]);

// ---- the functions of 2.2, each as the request that computes it ----
// Values are most significant byte first; PDUs and addresses as they are on the wire.
// c1 is two AES steps: e(k, r XOR p1), then e(k, that XOR p2).
void bh_smp_c1_blocks(uint8_t p1[16], uint8_t p2[16], const uint8_t preq[7], const uint8_t pres[7], uint8_t iat,
		      const uint8_t ia[6], uint8_t rat, const uint8_t ra[6]);
void bh_smp_c1_step(struct bh_crypto_req *, const uint8_t k[16], const uint8_t in[16], const uint8_t p[16]);
void bh_smp_s1(struct bh_crypto_req *, const uint8_t k[16], const uint8_t r1[16], const uint8_t r2[16]);
void bh_smp_f4(struct bh_crypto_req *, const uint8_t u[32], const uint8_t v[32], const uint8_t x[16], uint8_t z);
void bh_smp_f5_key(struct bh_crypto_req *, const uint8_t dhkey[32]);
void bh_smp_f5(struct bh_crypto_req *, const uint8_t t[16], uint8_t counter, const uint8_t n1[16],
	       const uint8_t n2[16], const uint8_t a1[7], const uint8_t a2[7]);
void bh_smp_f6(struct bh_crypto_req *, const uint8_t w[16], const uint8_t n1[16], const uint8_t n2[16],
	       const uint8_t r[16], const uint8_t iocap[3], const uint8_t a1[7], const uint8_t a2[7]);
void bh_smp_g2(struct bh_crypto_req *, const uint8_t u[32], const uint8_t v[32], const uint8_t x[16],
	       const uint8_t y[16]);
uint32_t bh_smp_g2_number(const uint8_t out[16]); // the six digits
void bh_smp_address_block(uint8_t out[7], const uint8_t addr[6], bool random);
void bh_smp_iocap(uint8_t out[3], const uint8_t pdu[7]); // of a Pairing Request or Response
