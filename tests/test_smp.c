// LE pairing between two whole stacks (controller core, links, the Security Manager,
// L2CAP) over btsim's air, with software cryptography that answers inside submit() or
// later. Time is made up: nothing here waits. The functions and the pairing methods are
// those of Core 6.0 Vol 3 Part H 2.2 and 2.3, the sample values those of Appendix D.
#include "air.h"
#include "bluehen/crypto.h"
#include "check.h"
#include "core/hci_wire.h"
#include "core/passkey.h"
#include "core/secret.h"
#include "proto/l2cap.h"
#include "proto/smp.h"

#define MS UINT64_C(1000000)
#define SEC (1000 * MS)
static uint64_t now = 1000 * SEC;

enum { A, B, STACKS }; // A is central unless a test says otherwise
#define QUEUE 256
#define ASKS 16
#define STORE 4
#define ALL_IO (BH_IO_KEYBOARD_DISPLAY + 1)

// SMP codes (3.3)
enum {
	PAIRING_REQUEST = 1,
	PAIRING_RESPONSE,
	PAIRING_CONFIRM,
	PAIRING_RANDOM,
	PAIRING_FAILED,
	ENCRYPTION_INFORMATION,
	CENTRAL_IDENTIFICATION,
	IDENTITY_INFORMATION,
	IDENTITY_ADDRESS,
	SIGNING_INFORMATION,
	SECURITY_REQUEST,
	PUBLIC_KEY,
	DHKEY_CHECK,
	KEYPRESS,
};

static struct stack {
	struct btsim sim;
	struct bh_hci hci;
	struct bh_links links;
	struct bh_smp smp;
	struct bh_l2cap l2cap;
	struct bh_hci_trace trace;
	uint8_t q[QUEUE][260]; // on the way from the controller to the host
	size_t qn[QUEUE];
	unsigned qhead, qtail;
	uint8_t frame[512]; // an SMP frame being put together on the way in
	size_t frame_n;
	uint16_t handle; // of the LE link, 0 none
	// what the person and the key store did
	struct {
		enum bh_ask ask;
		uint32_t value;
	} asked[ASKS];
	int n_ask, n_done;
	enum bh_pair_result result;
	struct bh_bond got, kept[STORE];
	bool had_bond, said_wrong_handle;
	uint8_t smp_in[64], smp_out[64]; // the codes received and sent
	unsigned n_in, n_out;
	uint8_t pk[65];      // the last public key PDU we sent
	uint8_t confirm[17], random[17]; // and Confirm and Random
	uint16_t ltk_reply; // the last answer to the controller's question
	int n_encrypt;
} S[STACKS];
static struct btsim_air air;

// Every packet between our hosts and their controllers, keys blanked as for a trace.
static uint8_t wire[1u << 19];
static size_t wire_n;
// What must never be found in it: each value sent in a secret PDU.
static uint8_t secrets[64][16];
static size_t secret_len[64];
static unsigned n_secrets;

// Looks at an SMP frame (L2CAP header and all) on its way into stack `to`. False: lose it.
static bool (*tamper)(int to, uint8_t *frame, size_t len);
// Looks at an event on its way into stack `to`, and may change it.
static void (*on_event)(int to, uint8_t *h4, size_t len);
// Encryption Change reaches this stack only so much later, as over a transport that
// carries events and data apart (USB).
static struct {
	bool on;
	int to;
	uint8_t ev[260];
	size_t n;
	uint64_t at; // 0: none is waiting
} late;
static unsigned fragment; // hand frames to the host in pieces of this size, 0 whole

// ---- cryptography, answering now or later ----
#define HELD 16
static struct {
	bool later, hold; // `hold`: no answers for now
	struct bh_crypto_req *held[HELD];
	unsigned n;
	bool fail_op[8];
} C;

static void crypto_answer(struct bh_crypto_req *r)
{
	const struct bh_crypto *o = bh_crypto_openssl();
	if (C.fail_op[r->op]) {
		r->busy = false;
		memset(r->out, 0, sizeof r->out);
		if (r->op == BH_C_DH)
			bh_wipe(r->priv, sizeof r->priv);
		r->done(r, false);
		return;
	}
	r->busy = false;
	o->submit(o->ctx, r);
}
static void crypto_submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	CHECK(!r->busy);
	if (C.later) {
		r->busy = true;
		CHECK(C.n < HELD);
		C.held[C.n++] = r;
		return;
	}
	crypto_answer(r);
}
static const struct bh_crypto CRYPTO = { NULL, crypto_submit };
static bool crypto_one(void)
{
	if (!C.n || C.hold)
		return false;
	struct bh_crypto_req *r = C.held[0];
	memmove(C.held, C.held + 1, --C.n * sizeof C.held[0]);
	crypto_answer(r);
	return true;
}

// ---- the key store and the person ----
static bool used(const struct bh_bond *b) { return b->has_ltk || b->has_local_ltk || b->has_irk; }
static struct bh_bond *kept(struct stack *s, const uint8_t addr[6], bool random)
{
	for (int i = 0; i < STORE; i++)
		if (used(&s->kept[i]) && s->kept[i].random == random && !memcmp(s->kept[i].addr, addr, 6))
			return &s->kept[i];
	return NULL;
}
static void (*on_done_hook)(struct stack *);
static void (*on_ask_hook)(struct stack *, uint16_t, enum bh_ask, uint32_t);

static void p_ask(void *ctx, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	struct stack *s = ctx;
	s->said_wrong_handle |= handle != s->handle;
	if (s->n_ask < ASKS) {
		s->asked[s->n_ask].ask = ask;
		s->asked[s->n_ask].value = value;
	}
	s->n_ask++;
	if (on_ask_hook)
		on_ask_hook(s, handle, ask, value);
}
static void p_done(void *ctx, uint16_t handle, enum bh_pair_result result, const struct bh_bond *b)
{
	struct stack *s = ctx;
	(void)handle;
	s->n_done++;
	s->result = result;
	s->had_bond = b != NULL;
	CHECK(!b || result == BH_PAIR_OK);
	if (result == BH_PAIR_OK) {
		const struct bh_link *l = bh_link_find(&s->links, handle);
		CHECK(l && l->encrypted);
	}
	memset(&s->got, 0, sizeof s->got);
	if (b) {
		s->got = *b;
		struct bh_bond *k = kept(s, b->addr, b->random);
		for (int i = 0; !k && i < STORE; i++)
			if (!used(&s->kept[i]))
				k = &s->kept[i];
		if (k && used(b))
			*k = *b;
	}
	if (on_done_hook)
		on_done_hook(s);
}
static const struct bh_bond *p_bond(void *ctx, const uint8_t addr[6], bool random) { return kept(ctx, addr, random); }

// ---- wiring ----
static void note_wire(struct stack *s, bool out, const uint8_t *p, size_t len)
{
	size_t from = 0, n = 0;
	bh_trace_secret(&s->trace, out, p, len, &from, &n);
	if (wire_n + len > sizeof wire)
		wire_n = 0;
	memcpy(wire + wire_n, p, len);
	memset(wire + wire_n + from, 0, n);
	wire_n += len;
}
static bool on_wire(const void *secret, size_t n)
{
	for (size_t i = 0; i + n <= wire_n; i++)
		if (!memcmp(wire + i, secret, n))
			return true;
	return false;
}
static void note_secret(const uint8_t *p, size_t n)
{
	uint8_t any = 0;
	for (size_t i = 0; i < n; i++)
		any |= p[i];
	if (any && n_secrets < 64) { // an all-zero IRK says there is none
		memcpy(secrets[n_secrets], p, n);
		secret_len[n_secrets++] = n;
	}
}
static bool no_secret_on_wire(void)
{
	for (unsigned i = 0; i < n_secrets; i++)
		if (on_wire(secrets[i], secret_len[i]))
			return false;
	return true;
}

static int to_host(void *ctx, const uint8_t *h4, size_t len)
{
	struct stack *s = ctx;
	CHECK(s->qtail - s->qhead < QUEUE && len <= sizeof s->q[0]);
	memcpy(s->q[s->qtail % QUEUE], h4, len);
	s->qn[s->qtail % QUEUE] = len;
	s->qtail++;
	return 0;
}
static int to_controller(void *ctx, const uint8_t *h4, size_t len)
{
	struct stack *s = ctx;
	if (h4[0] == BH_H4_ACL && len >= 10 && h4[7] == BH_CID_SMP && !h4[8]) {
		uint8_t code = h4[9];
		if (s->n_out < sizeof s->smp_out)
			s->smp_out[s->n_out++] = code;
		if (code == PUBLIC_KEY && len == 9 + 65)
			memcpy(s->pk, h4 + 9, 65);
		if (code == PAIRING_CONFIRM && len == 9 + 17)
			memcpy(s->confirm, h4 + 9, 17);
		if (code == PAIRING_RANDOM && len == 9 + 17)
			memcpy(s->random, h4 + 9, 17);
		if ((code == PAIRING_RANDOM || code == ENCRYPTION_INFORMATION || code == IDENTITY_INFORMATION) &&
		    len == 9 + 17)
			note_secret(h4 + 10, 16);
		if (code == CENTRAL_IDENTIFICATION && len == 9 + 11)
			note_secret(h4 + 12, 8);
	}
	if (h4[0] == BH_H4_COMMAND) {
		uint16_t op = (uint16_t)(h4[1] | h4[2] << 8);
		if (op == BH_OP_LE_LTK_REPLY || op == BH_OP_LE_LTK_NEGATIVE_REPLY)
			s->ltk_reply = op;
		s->n_encrypt += op == BH_OP_LE_ENABLE_ENCRYPTION;
	}
	note_wire(s, true, h4, len);
	btsim_rx(&s->sim, h4, len, now);
	return 0;
}

static void h_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	struct stack *s = ctx;
	bh_links_cmd_done(&s->links, cookie, op, status, ret, len, now);
}
static void h_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	struct stack *s = ctx;
	bh_links_event(&s->links, code, p, len, now);
}
static void h_state(void *ctx, enum bh_hci_state st)
{
	struct stack *s = ctx;
	bh_links_hci_state(&s->links, st, now);
}
static void h_acl(void *ctx, uint16_t handle, uint16_t flags, const uint8_t *d, size_t n)
{
	struct stack *s = ctx;
	bh_links_acl(&s->links, handle, flags, d, n, now);
}
static void l_up(void *ctx, const struct bh_link *l)
{
	struct stack *s = ctx;
	s->handle = l->handle;
	bh_l2cap_link_up(&s->l2cap, l, now);
}
static void l_down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	struct stack *s = ctx;
	(void)reason;
	s->handle = 0;
	bh_l2cap_link_down(&s->l2cap, l->handle, now);
}
static void l_encrypted(void *ctx, const struct bh_link *l, int status)
{
	struct stack *s = ctx;
	bh_smp_encrypted(&s->smp, l, status, now);
}
static void l_ltk(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	struct stack *s = ctx;
	bh_smp_ltk_wanted(&s->smp, l, rand, ediv, now);
}
static void l_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	struct stack *s = ctx;
	bh_l2cap_acl(&s->l2cap, l->handle, first, d, n, now);
}

// ---- delivering, with SMP frames whole so that a test can look at them ----
static void to_stack(struct stack *s, const uint8_t *p, size_t n)
{
	note_wire(s, false, p, n);
	bh_hci_rx(&s->hci, p, n, now);
}
// `frame`: L2CAP length, channel, SMP PDU.
static void deliver_frame(struct stack *s, uint16_t handle, const uint8_t *frame, size_t len)
{
	size_t piece = fragment ? fragment : len;
	for (size_t at = 0; at < len; at += piece) {
		size_t n = len - at < piece ? len - at : piece;
		uint8_t p[5 + 256] = { BH_H4_ACL, (uint8_t)handle, (uint8_t)(handle >> 8 | (at ? 0x10 : 0x20)),
				       (uint8_t)n, 0 };
		memcpy(p + 5, frame + at, n);
		to_stack(s, p, 5 + n);
	}
}
// An SMP PDU that stack `to` receives as from the other one.
static void inject(int to, const uint8_t *pdu, size_t n)
{
	uint8_t f[4 + 128] = { (uint8_t)n, 0, BH_CID_SMP, 0 };
	memcpy(f + 4, pdu, n);
	deliver_frame(&S[to], S[to].handle, f, 4 + n);
}
static void receive(int i, const uint8_t *p, size_t n)
{
	struct stack *s = &S[i];
	if (p[0] != BH_H4_ACL || n < 5) {
		uint8_t q[260];
		memcpy(q, p, n);
		if (on_event && p[0] == BH_H4_EVENT)
			on_event(i, q, n);
		if (late.on && i == late.to && p[0] == BH_H4_EVENT && p[1] == BH_EV_ENCRYPTION_CHANGE) {
			memcpy(late.ev, q, n);
			late.n = n;
			late.at = now + SEC;
			return;
		}
		to_stack(s, q, n);
		return;
	}
	bool first = (p[2] & 0x30) != 0x10;
	if (first && !(n >= 9 && p[7] == BH_CID_SMP && !p[8])) {
		s->frame_n = 0;
		to_stack(s, p, n);
		return;
	}
	if (!first && !s->frame_n) {
		to_stack(s, p, n);
		return;
	}
	if (first)
		s->frame_n = 0;
	CHECK(s->frame_n + n - 5 <= sizeof s->frame);
	memcpy(s->frame + s->frame_n, p + 5, n - 5);
	s->frame_n += n - 5;
	if (s->frame_n < 4u + s->frame[0])
		return;
	uint8_t f[512];
	size_t len = s->frame_n;
	memcpy(f, s->frame, len);
	s->frame_n = 0;
	uint16_t handle = (uint16_t)((p[1] | p[2] << 8) & 0x0FFF);
	if (len > 4) {
		if (tamper && !tamper(i, f, len))
			return;
		if (s->n_in < sizeof s->smp_in)
			s->smp_in[s->n_in++] = f[4];
	}
	deliver_frame(s, handle, f, len);
}

// ---- time ----
static void sooner(uint64_t *a, uint64_t b)
{
	if (b < *a)
		*a = b;
}
static void run_for(uint64_t ns)
{
	uint64_t end = now + ns;
	int turn = 0;
	for (; turn < 100000; turn++) {
		bool did = false;
		for (int i = 0; i < STACKS; i++) {
			struct stack *s = &S[i];
			while (s->qhead != s->qtail) {
				unsigned at = s->qhead % QUEUE;
				uint8_t p[260];
				size_t n = s->qn[at];
				memcpy(p, s->q[at], n);
				s->qhead++;
				did = true;
				receive(i, p, n);
			}
		}
		if (did || crypto_one())
			continue;
		if (late.at && now >= late.at) {
			late.at = 0;
			to_stack(&S[late.to], late.ev, late.n);
			continue;
		}
		uint64_t next = late.at ? late.at : UINT64_MAX;
		for (int i = 0; i < STACKS; i++) {
			struct stack *s = &S[i];
			sooner(&next, btsim_next(&s->sim));
			sooner(&next, bh_hci_next(&s->hci));
			sooner(&next, bh_links_next(&s->links));
			sooner(&next, bh_smp_next(&s->smp));
			sooner(&next, bh_l2cap_next(&s->l2cap));
		}
		if (next > end)
			break;
		if (next > now)
			now = next;
		for (int i = 0; i < STACKS; i++) {
			struct stack *s = &S[i];
			btsim_tick(&s->sim, now);
			bh_hci_tick(&s->hci, now);
			bh_links_tick(&s->links, now);
			bh_smp_tick(&s->smp, now);
			bh_l2cap_tick(&s->l2cap, now);
		}
	}
	CHECK(turn < 100000); // something asks to be woken again and again
	now = end;
	for (int i = 0; i < STACKS; i++)
		btsim_tick(&S[i].sim, now);
}
static void settle(void) { run_for(200 * MS); }
static void finish(void) { run_for(3 * SEC); }

// ---- setting up ----
static struct btsim_cfg CFG[STACKS];
static bool NO_SC[STACKS], NO_LEGACY[STACKS];
// A side whose controller has no public address has the owner's static random one.
static bool STATIC_ONLY[STACKS];
static const uint8_t STATIC_ADDR[STACKS][6] = { { 0x0A, 0x52, 0x53, 0x54, 0x55, 0xC7 },
						{ 0x0B, 0x62, 0x63, 0x64, 0x65, 0xE8 } };
static const uint8_t *addr(int i) { return STATIC_ONLY[i] ? STATIC_ADDR[i] : S[i].sim.cfg.addr; }

static void fresh(void)
{
	memset(CFG, 0, sizeof CFG);
	memset(NO_SC, 0, sizeof NO_SC);
	memset(STATIC_ONLY, 0, sizeof STATIC_ONLY);
	memset(NO_LEGACY, 0, sizeof NO_LEGACY);
	memset(&C, 0, sizeof C);
	on_done_hook = NULL;
	on_ask_hook = NULL;
	tamper = NULL;
	on_event = NULL;
	fragment = 0;
	memset(&late, 0, sizeof late);
}
static void boot(void)
{
	memset(S, 0, sizeof S);
	wire_n = 0;
	n_secrets = 0;
	btsim_air_init(&air);
	for (int i = 0; i < STACKS; i++) {
		struct stack *s = &S[i];
		memcpy(CFG[i].addr, (const uint8_t[]){ (uint8_t)(1 + i), 0x11, 0x22, 0x33, 0x44, 0x02 }, 6);
		CFG[i].no_public_addr = STATIC_ONLY[i];
		btsim_init(&s->sim, &CFG[i], to_host, s);
		btsim_air_join(&air, &s->sim);
		const struct bh_hci_io hio = { .ctx = s, .send = to_controller, .cmd_done = h_done, .event = h_event,
					       .state = h_state, .acl_rx = h_acl };
		const struct bh_link_io lio = { .ctx = s, .up = l_up, .down = l_down, .encrypted = l_encrypted,
						.ltk_wanted = l_ltk, .acl = l_acl };
		const struct bh_pair_io pio = { .ctx = s, .ask = p_ask, .done = p_done, .bond = p_bond };
		bh_hci_init(&s->hci, &hio);
		bh_links_init(&s->links, &s->hci, &lio);
		if (STATIC_ONLY[i])
			CHECK(bh_link_own_address(&s->links, STATIC_ADDR[i]) == 0);
		bh_l2cap_init(&s->l2cap, &s->hci, &s->links);
		bh_smp_init(&s->smp, &s->l2cap, &s->links, &CRYPTO, &pio);
		bh_smp_secure_connections(&s->smp, !NO_SC[i]);
		bh_smp_policy(&s->smp, !NO_LEGACY[i]);
		bh_hci_link(&s->hci, true, now);
	}
	settle();
	for (int i = 0; i < STACKS; i++) {
		CHECK(S[i].hci.state == BH_HCI_READY);
		CHECK(bh_link_connectable(&S[i].links, true, false) == 0);
	}
	settle();
}
// `central` connects to the other one, which advertises for it.
static void connect_as(int central)
{
	int p = !central;
	uint8_t adv[15] = { 0x20, 0, 0x30, 0, 0, 0, 0 };
	adv[13] = 7;
	uint8_t data[32] = { 3, 2, 0x01, 0x06 };
	const uint8_t on = 1;
	if (STATIC_ONLY[p]) { // it advertises with the only address it has
		adv[5] = 1;
		CHECK(bh_hci_cmd(&S[p].hci, BH_OP_LE_SET_RANDOM_ADDRESS, STATIC_ADDR[p], 6, 0x100) == 0);
	}
	CHECK(bh_hci_cmd(&S[p].hci, 0x2006, adv, sizeof adv, 0x100) == 0);
	CHECK(bh_hci_cmd(&S[p].hci, 0x2008, data, sizeof data, 0x100) == 0);
	CHECK(bh_hci_cmd(&S[p].hci, 0x200A, &on, 1, 0x100) == 0);
	settle();
	CHECK(bh_link_connect(&S[central].links, BH_LE, addr(p), STATIC_ONLY[p], now) == 0);
	settle();
	CHECK(S[A].handle && S[B].handle);
}
static void setup(void)
{
	boot();
	connect_as(A);
}
static void drop_link(void)
{
	if (S[A].handle)
		CHECK(bh_link_disconnect(&S[A].links, S[A].handle, BH_ST_REMOTE_USER_TERMINATED, now) == 0);
	settle();
	CHECK(!S[A].handle && !S[B].handle);
}
static void forget_said(void)
{
	for (int i = 0; i < STACKS; i++) {
		S[i].n_ask = S[i].n_done = 0;
		S[i].n_in = S[i].n_out = 0;
	}
}
static void reconnect_as(int central)
{
	drop_link();
	connect_as(central);
	forget_said();
}

static int pair(int i, enum bh_io_cap cap) { return bh_smp_pair(&S[i].smp, S[i].handle, cap, now); }
static int secure(int i) { return bh_smp_secure(&S[i].smp, S[i].handle, now); }
static void pairable(int i, enum bh_io_cap cap) { bh_smp_pairable(&S[i].smp, true, cap); }
static int say(int i, bool yes, uint32_t passkey)
{
	return bh_smp_answer(&S[i].smp, S[i].handle, yes, passkey, now);
}
static bool asked(int i, enum bh_ask ask) { return S[i].n_ask == 1 && S[i].asked[0].ask == ask; }
static bool done_with(int i, enum bh_pair_result r) { return S[i].n_done == 1 && S[i].result == r; }
static bool failed(int i) { return S[i].n_done == 1 && S[i].result != BH_PAIR_OK; }
static bool encrypted(int i)
{
	const struct bh_link *l = bh_link_find(&S[i].links, S[i].handle);
	return l && l->encrypted;
}
static bool unchanged(int i, const struct bh_bond *was) { return !memcmp(&S[i].kept[0], was, sizeof *was); }
static bool received(int i, uint8_t code)
{
	for (unsigned k = 0; k < S[i].n_in; k++)
		if (S[i].smp_in[k] == code)
			return true;
	return false;
}
static bool sent(int i, uint8_t code)
{
	for (unsigned k = 0; k < S[i].n_out; k++)
		if (S[i].smp_out[k] == code)
			return true;
	return false;
}

// Answers whatever has been asked, as people who agree would: A then B, until nothing
// new is asked.
static void answer_all(void)
{
	int seen[STACKS] = { 0 };
	for (int turn = 0; turn < 8; turn++) {
		settle();
		bool any = false;
		for (int i = 0; i < STACKS; i++)
			if (S[i].n_ask > seen[i]) {
				enum bh_ask ask = S[i].asked[seen[i]].ask;
				uint32_t v = 0;
				seen[i]++;
				any = true;
				if (ask == BH_SHOW_PASSKEY)
					continue;
				if (ask == BH_ASK_TYPE_PASSKEY) {
					v = 123456; // unless the other side shows one
					if (S[!i].n_ask && S[!i].asked[0].ask == BH_SHOW_PASSKEY)
						v = S[!i].asked[0].value;
				}
				// a pairing that has failed meanwhile asks nothing any more
				int rc = say(i, true, v);
				CHECK(rc == 0 || (rc == -BH_E_NOENT && (S[i].n_done || !S[i].handle)));
			}
		if (!any)
			break;
	}
}
// A pairing that works, A asking, both people saying yes where asked.
static void paired(enum bh_io_cap a, enum bh_io_cap b)
{
	pairable(B, b);
	CHECK(pair(A, a) == 0);
	answer_all();
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
}

// ---- the functions of 2.2, with the sample data of the specification ----
static size_t hex(uint8_t *out, const char *s)
{
	size_t n = 0;
	while (*s) {
		if (*s == ' ') {
			s++;
			continue;
		}
		unsigned v;
		if (sscanf(s, "%2x", &v) != 1)
			abort();
		out[n++] = (uint8_t)v;
		s += 2;
	}
	return n;
}
static bool is(const uint8_t *got, const char *want)
{
	uint8_t w[64];
	size_t n = hex(w, want);
	return !memcmp(got, w, n);
}
static void kept_ok(struct bh_crypto_req *r, bool ok)
{
	(void)r;
	CHECK(ok);
}
static void run(struct bh_crypto_req *r)
{
	r->done = kept_ok;
	bh_crypto_openssl()->submit(bh_crypto_openssl()->ctx, r);
}
// Reversed: as HCI and SMP carry values, least significant byte first.
static void wire_hex(uint8_t *out, const char *s)
{
	uint8_t v[64];
	size_t n = hex(v, s);
	for (size_t i = 0; i < n; i++)
		out[i] = v[n - 1 - i];
}

#define U_ "20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6"
#define V_ "55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd"
#define X_ "d5cb8454 d177733e ffffb2ec 712baeab"
#define Y_ "a6e8e7cc 25a75f6e 216583f7 ff3dc4cf"
#define DHKEY "ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698"
#define MACKEY "2965f176 a1084a02 fd3f6a20 ce636e20"

static void t_functions(void)
{
	struct bh_crypto_req r = { 0 };
	uint8_t u[32], v[32], x[16], y[16], w[32], k[16] = { 0 };
	hex(u, U_);
	hex(v, V_);
	hex(x, X_);
	hex(y, Y_);
	// 2.2.3: c1. The PDUs and addresses as they are on the wire.
	uint8_t rnd[16], preq[7], pres[7], ia[6], ra[6], p1[16], p2[16], first[16];
	hex(rnd, "5783D52156AD6F0E6388274EC6702EE0");
	wire_hex(preq, "07071000000101");
	wire_hex(pres, "05000800000302");
	wire_hex(ia, "A1A2A3A4A5A6");
	wire_hex(ra, "B1B2B3B4B5B6");
	bh_smp_c1_blocks(p1, p2, preq, pres, 1, ia, 0, ra);
	CHECK(is(p1, "05000800000302070710000001010001"));
	CHECK(is(p2, "00000000A1A2A3A4A5A6B1B2B3B4B5B6"));
	bh_smp_c1_step(&r, k, rnd, p1);
	run(&r);
	memcpy(first, r.out, 16);
	bh_smp_c1_step(&r, k, first, p2);
	run(&r);
	CHECK(is(r.out, "1E1E3FEF878988EAD2A74DC5BEF13B86"));
	// 2.2.4: s1
	uint8_t r1[16], r2[16];
	hex(r1, "000F0E0D0C0B0A091122334455667788");
	hex(r2, "010203040506070899AABBCCDDEEFF00");
	bh_smp_s1(&r, k, r1, r2);
	run(&r);
	CHECK(is(r.out, "9a1fe1f0e8b0f49b5b4216ae796da062"));
	// D.2: f4
	bh_smp_f4(&r, u, v, x, 0);
	run(&r);
	CHECK(is(r.out, "f2c916f1 07a9bd1c f1eda1be a974872d"));
	// D.3: f5, and the addresses with their types
	uint8_t a1[7], a2[7], a[6], t[16], mackey[16];
	wire_hex(a, "561237 37bfce");
	bh_smp_address_block(a1, a, false);
	wire_hex(a, "a71370 2dcfc1");
	bh_smp_address_block(a2, a, false);
	CHECK(is(a1, "00561237 37bfce") && is(a2, "00a71370 2dcfc1"));
	bh_smp_address_block(t, a, true);
	CHECK(t[0] == 1);
	hex(w, DHKEY);
	bh_smp_f5_key(&r, w);
	run(&r);
	CHECK(is(r.out, "3c128f20 de883288 97624bdb 8dac6989"));
	memcpy(t, r.out, 16);
	bh_smp_f5(&r, t, 0, x, y, a1, a2);
	run(&r);
	CHECK(is(r.out, MACKEY));
	bh_smp_f5(&r, t, 1, x, y, a1, a2);
	run(&r);
	CHECK(is(r.out, "69867911 69d7cd23 980522b5 94750a38"));
	// D.4: f6, the IOcap taken from the PDU (code, IO, OOB, AuthReq, ...)
	uint8_t n1[16], iocap[3], rr[16];
	hex(mackey, MACKEY);
	hex(n1, "d5cb8454 d177733e ffffb2ec 712baeab");
	hex(rr, "12a3343b b453bb54 08da42d2 0c2d0fc8");
	const uint8_t pdu[7] = { 1, 0x02, 0x01, 0x01, 16, 0, 0 }; // AuthReq 01, OOB 01, IO 02
	bh_smp_iocap(iocap, pdu);
	CHECK(is(iocap, "010102"));
	bh_smp_f6(&r, mackey, n1, y, rr, iocap, a1, a2);
	run(&r);
	CHECK(is(r.out, "e3c47398 9cd0e8c5 d26c0b09 da958f61"));
	// D.5: g2
	bh_smp_g2(&r, u, v, x, y);
	run(&r);
	CHECK(is(r.out + 12, "2f9ed5ba"));
	CHECK(bh_smp_g2_number(r.out) == 0x2f9ed5bau % 1000000u);
	// D.7: ah, as a resolvable private address is checked (Vol 6 Part B 1.3.2.3)
	uint8_t irk[16], rpa[6];
	wire_hex(irk, "ec0234a3 57c8ad05 341010a6 0a397d9b"); // as a bond keeps it
	wire_hex(rpa, "708194 0dfbaa"); // prand, then hash
	CHECK(bh_rpa_prepare(&r, irk, rpa));
	run(&r);
	CHECK(bh_rpa_matched(&r, rpa));
	for (int i = 0; i < 3; i++) { // any byte of the hash
		rpa[i] ^= 1;
		CHECK(!bh_rpa_matched(&r, rpa));
		rpa[i] ^= 1;
	}
	irk[0] ^= 1;
	CHECK(bh_rpa_prepare(&r, irk, rpa));
	run(&r);
	CHECK(!bh_rpa_matched(&r, rpa));
	// not a resolvable private address: the top bits are not 01
	for (int top = 0; top < 4; top++) {
		rpa[5] = (uint8_t)((rpa[5] & 0x3F) | top << 6);
		CHECK(bh_rpa_prepare(&r, irk, rpa) == (top == 1));
	}
}

static void t_passkey_numbers(void)
{
	uint8_t r[16] = { 0 };
	uint32_t v = 7;
	CHECK(bh_passkey_from(r, &v) && v == 0);
	// 4293999999 is the last number of a full run of millions
	memcpy(r, (const uint8_t[]){ 0xFF, 0xF1, 0x3D, 0x7F }, 4);
	CHECK(bh_passkey_from(r, &v) && v == 999999);
	// from there up, the next four bytes are taken
	memcpy(r, (const uint8_t[]){ 0xFF, 0xF1, 0x3D, 0x80, 0x00, 0x0F, 0x42, 0x41 }, 8);
	CHECK(bh_passkey_from(r, &v) && v == 1);
	memset(r, 0xFF, sizeof r);
	CHECK(!bh_passkey_from(r, &v));
}

// ---- every pair of abilities ----
enum method { JUST_WORKS, COMPARE, A_SHOWS, B_SHOWS, BOTH_TYPE };
// Table 2.8, with A the initiator.
static enum method method_of(int a, int b, bool sc)
{
	static const char table[5][5] = { // rows: responder; columns: initiator
		{ 'J', 'J', 'R', 'J', 'R' }, { 'J', 'n', 'R', 'J', 'm' }, { 'I', 'I', 'B', 'J', 'I' },
		{ 'J', 'J', 'J', 'J', 'J' }, { 'I', 'i', 'R', 'J', 'i' },
	};
	switch (table[b][a]) {
	case 'R':
		return B_SHOWS;
	case 'I':
		return A_SHOWS;
	case 'B':
		return BOTH_TYPE;
	case 'n':
		return sc ? COMPARE : JUST_WORKS;
	case 'm':
		return sc ? COMPARE : B_SHOWS;
	case 'i':
		return sc ? COMPARE : A_SHOWS;
	}
	return JUST_WORKS;
}

static bool same16(const uint8_t *a, const uint8_t *b) { return bh_equal_ct(a, b, 16); }
static bool same_keys(bool sc)
{
	const struct bh_bond *a = &S[A].got, *b = &S[B].got;
	if (a->sc != sc || b->sc != sc)
		return false;
	if (sc)
		return a->has_ltk && b->has_ltk && same16(a->ltk, b->ltk) && !a->ediv && !b->ediv &&
		       !a->has_local_ltk && !b->has_local_ltk;
	// legacy: what one gave is what the other got
	return a->has_ltk && b->has_ltk && a->has_local_ltk && b->has_local_ltk && same16(a->ltk, b->local_ltk) &&
	       same16(b->ltk, a->local_ltk) && !same16(a->ltk, b->ltk) && a->ediv == b->local_ediv &&
	       b->ediv == a->local_ediv && !memcmp(a->rand, b->local_rand, 8) &&
	       !memcmp(b->rand, a->local_rand, 8);
}

static void check_models(int a, int b, bool sc_a, bool sc_b)
{
	bool sc = sc_a && sc_b;
	enum method m = method_of(a, b, sc);
	NO_SC[A] = !sc_a;
	NO_SC[B] = !sc_b;
	setup();
	pairable(B, (enum bh_io_cap)b);
	CHECK(pair(A, (enum bh_io_cap)a) == 0);
	settle();
	switch (m) {
	case JUST_WORKS: // nothing here, a person there
		CHECK(S[A].n_ask == 0 && asked(B, BH_ASK_ALLOW));
		settle();
		CHECK(S[A].n_done == 0 && S[B].n_done == 0); // never accepted by itself
		CHECK(say(B, true, 0) == 0);
		break;
	case COMPARE:
		CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
		CHECK(S[A].asked[0].value == S[B].asked[0].value && S[A].asked[0].value < 1000000);
		CHECK(say(A, true, 0) == 0);
		settle();
		CHECK(S[A].n_done == 0 && S[B].n_done == 0); // not before the other has answered
		CHECK(say(B, true, 0) == 0);
		break;
	case A_SHOWS:
	case B_SHOWS: {
		int show = m == A_SHOWS ? A : B;
		CHECK(asked(show, BH_SHOW_PASSKEY) && asked(!show, BH_ASK_TYPE_PASSKEY));
		CHECK(S[show].asked[0].value < 1000000);
		CHECK(say(show, true, 0) == -BH_E_INVAL); // nothing to say to a number shown
		CHECK(say(!show, true, 1000000) == -BH_E_INVAL);
		CHECK(say(!show, true, S[show].asked[0].value) == 0);
		break;
	}
	case BOTH_TYPE:
		CHECK(asked(A, BH_ASK_TYPE_PASSKEY) && asked(B, BH_ASK_TYPE_PASSKEY));
		CHECK(say(B, true, 999999) == 0);
		settle();
		CHECK(S[A].n_done == 0 && S[B].n_done == 0);
		CHECK(say(A, true, 999999) == 0);
		break;
	}
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
	CHECK(S[A].n_ask <= 1 && S[B].n_ask <= 1);
	CHECK(!S[A].said_wrong_handle && !S[B].said_wrong_handle);
	CHECK(encrypted(A) && encrypted(B) && same_keys(sc));
	CHECK(S[A].got.authenticated == (m != JUST_WORKS) && S[B].got.authenticated == (m != JUST_WORKS));
	for (int i = 0; i < STACKS; i++) {
		CHECK(S[i].got.random == STATIC_ONLY[!i] && !memcmp(S[i].got.addr, addr(!i), 6));
		CHECK(!S[i].got.has_irk && !S[i].got.has_link_key); // neither has an IRK to give
		CHECK(bh_link_find(&S[i].links, S[i].handle)->key_size == 16);
	}
	CHECK(no_secret_on_wire());
	if (sc) {
		CHECK(!on_wire(S[A].got.ltk, 16));
		CHECK(sent(A, PUBLIC_KEY) && !sent(A, ENCRYPTION_INFORMATION) && !sent(B, ENCRYPTION_INFORMATION));
	} else {
		CHECK(!on_wire(S[A].got.ltk, 16) && !on_wire(S[A].got.local_ltk, 16));
		CHECK(!sent(A, PUBLIC_KEY) && sent(A, ENCRYPTION_INFORMATION) && sent(B, ENCRYPTION_INFORMATION));
	}
}

// The stored bond, in the roles it was made in and the other way round.
static void check_reconnection(void)
{
	struct bh_bond a = S[A].kept[0], b = S[B].kept[0];
	for (int central = A; central <= B; central++) {
		reconnect_as(central);
		CHECK(!encrypted(A) && !encrypted(B));
		bh_smp_pairable(&S[B].smp, false, BH_IO_NONE);
		CHECK(secure(central) == 0);
		CHECK(secure(central) == -BH_E_AGAIN && pair(central, BH_IO_NONE) == -BH_E_AGAIN);
		finish();
		CHECK(done_with(central, BH_PAIR_OK) && S[!central].n_done == 0 && S[A].n_ask + S[B].n_ask == 0);
		CHECK(encrypted(A) && encrypted(B) && S[central].had_bond);
		CHECK(!S[A].n_out && !S[B].n_out); // not a word of pairing
		CHECK(unchanged(A, &a) && unchanged(B, &b));
		CHECK(secure(central) == -BH_E_EXIST && pair(central, BH_IO_NONE) == -BH_E_EXIST);
		// the peripheral asks for it: encrypted without a question
		reconnect_as(central);
		CHECK(secure(!central) == 0);
		finish();
		CHECK(done_with(!central, BH_PAIR_OK) && S[central].n_done == 0 && S[A].n_ask + S[B].n_ask == 0);
		CHECK(encrypted(A) && encrypted(B) && sent(!central, SECURITY_REQUEST));
		CHECK(unchanged(A, &a) && unchanged(B, &b));
	}
}

static void t_models(bool sc_a, bool sc_b, bool later)
{
	for (int a = 0; a < ALL_IO; a++)
		for (int b = 0; b < ALL_IO; b++) {
			fresh();
			C.later = later;
			check_models(a, b, sc_a, sc_b);
			if (a == b)
				check_reconnection();
		}
}

// With a static random address on one side or both: it is what the pairing functions are
// computed over and what is given as the identity.
static void t_static_identities(void)
{
	for (int which = 1; which <= 3; which++)
		for (int sc = 0; sc < 2; sc++)
			for (int io = 0; io < ALL_IO; io++) {
				fresh();
				STATIC_ONLY[A] = which & 1;
				STATIC_ONLY[B] = which & 2;
				check_models(io, io, sc, sc);
				for (int i = 0; i < STACKS; i++) {
					const struct bh_link *l = bh_link_find(&S[i].links, S[i].handle);
					CHECK(l->own_random == STATIC_ONLY[i] && !memcmp(l->own_addr, addr(i), 6));
				}
				check_reconnection();
			}
}

// ---- who may start what ----
static void t_peripheral_starts(void)
{
	// it asks; the central does nothing until its person does
	fresh();
	setup();
	pairable(A, BH_IO_NONE);
	CHECK(pair(B, BH_IO_DISPLAY_YESNO) == 0);
	CHECK(pair(B, BH_IO_DISPLAY_YESNO) == -BH_E_AGAIN);
	finish();
	CHECK(sent(B, SECURITY_REQUEST) && !sent(A, PAIRING_REQUEST) && S[A].n_ask + S[A].n_done == 0);
	CHECK(S[B].n_done == 0);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
	CHECK(say(A, true, 0) == 0 && say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
	// its person asked for it, so just works asks nothing there
	fresh();
	setup();
	pairable(A, BH_IO_NONE);
	CHECK(pair(B, BH_IO_NONE) == 0);
	settle();
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && S[A].n_ask + S[B].n_ask == 0);
	// a central that takes no pairing says so, and the link stays
	fresh();
	setup();
	CHECK(pair(B, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(B, BH_PAIR_REFUSED_THERE) && S[A].n_ask + S[A].n_done == 0);
	CHECK(S[A].handle && S[B].handle && !sent(A, PAIRING_REQUEST));
	// nobody comes: the 30 s of 3.4, and the link is closed
	fresh();
	setup();
	pairable(A, BH_IO_NONE);
	CHECK(pair(B, BH_IO_NONE) == 0);
	run_for(29 * SEC);
	CHECK(S[B].n_done == 0 && S[B].handle);
	run_for(2 * SEC);
	CHECK(done_with(B, BH_PAIR_TIMEOUT) && !S[B].handle);
}

static void t_refusals(void)
{
	struct bh_bond was;
	// not pairable: refused without a question, and nothing is reported there
	fresh();
	setup();
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask + S[B].n_done == 0 && !encrypted(A));
	// pairable was switched off again
	fresh();
	setup();
	pairable(B, BH_IO_NONE);
	bh_smp_pairable(&S[B].smp, false, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask == 0);
	// a person says no: to just works, to a number to compare, to typing one
	for (int model = 0; model < 3; model++)
		for (int who = A; who <= B; who++) {
			if (model == 0 && who == A)
				continue;
			fresh();
			setup();
			paired(BH_IO_NONE, BH_IO_NONE);
			reconnect_as(A);
			was = S[B].kept[0];
			enum bh_io_cap io = model == 1 ? BH_IO_DISPLAY_YESNO : BH_IO_KEYBOARD_ONLY;
			if (model == 0)
				io = BH_IO_NONE;
			struct bh_bond was_a = S[A].kept[0];
			pairable(B, io);
			CHECK(pair(A, io) == 0);
			settle();
			CHECK(say(who, false, 0) == 0);
			CHECK(done_with(who, BH_PAIR_REFUSED_HERE)); // at once
			CHECK(say(who, true, 0) == -BH_E_NOENT);
			finish();
			CHECK(S[who].n_done == 1 && done_with(!who, BH_PAIR_REFUSED_THERE));
			CHECK(unchanged(B, &was) && unchanged(A, &was_a));
			run_for(6 * SEC);
			CHECK(!S[A].handle && !S[B].handle); // a failed pairing ends the link
		}
	// cancel, at every stage a person is waited for
	for (int who = A; who <= B; who++) {
		fresh();
		setup();
		CHECK(bh_smp_cancel(&S[who].smp, S[who].handle, now) == -BH_E_NOENT);
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(bh_smp_cancel(&S[who].smp, S[who].handle, now) == 0);
		CHECK(done_with(who, BH_PAIR_REFUSED_HERE));
		finish();
		CHECK(S[who].n_done == 1 && done_with(!who, BH_PAIR_REFUSED_THERE));
	}
	// nobody answers
	for (int who = A; who <= B; who++) {
		fresh();
		setup();
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(say(!who, true, 0) == 0);
		run_for(29 * SEC);
		CHECK(S[A].n_done + S[B].n_done == 0);
		run_for(8 * SEC);
		CHECK(done_with(who, BH_PAIR_TIMEOUT) && failed(!who));
		CHECK(!S[A].handle && !S[B].handle);
		CHECK(!S[A].kept[0].has_ltk && !S[B].kept[0].has_ltk);
	}
	// bad arguments
	fresh();
	setup();
	CHECK(bh_smp_pair(&S[A].smp, 0xEFF, BH_IO_NONE, now) == -BH_E_NOENT);
	CHECK(bh_smp_secure(&S[A].smp, 0xEFF, now) == -BH_E_NOENT);
	CHECK(bh_smp_answer(&S[A].smp, 0xEFF, true, 0, now) == -BH_E_NOENT);
	CHECK(bh_smp_cancel(&S[A].smp, 0xEFF, now) == -BH_E_NOENT);
	CHECK(pair(A, (enum bh_io_cap)ALL_IO) == -BH_E_INVAL);
	CHECK(say(A, true, 0) == -BH_E_NOENT);
}

// ---- authenticating with a stored key ----
static void t_secure(void)
{
	fresh();
	setup();
	CHECK(secure(A) == -BH_E_NOENT && secure(B) == -BH_E_NOENT); // nothing kept
	for (int sc = 0; sc < 2; sc++)
		for (int central = A; central <= B; central++) {
			// the peripheral has forgotten us: said, the bond stays, no pairing starts
			fresh();
			NO_SC[A] = !sc;
			setup();
			paired(BH_IO_NONE, BH_IO_NONE);
			reconnect_as(central);
			memset(S[!central].kept, 0, sizeof S[!central].kept);
			pairable(!central, BH_IO_NONE);
			struct bh_bond was = S[central].kept[0];
			CHECK(secure(central) == 0);
			finish();
			CHECK(done_with(central, BH_PAIR_NO_KEY_THERE) && !S[central].had_bond);
			CHECK(unchanged(central, &was) && !S[A].handle);
			CHECK(!S[A].n_out && !S[B].n_out && S[!central].n_ask + S[!central].n_done == 0);
		}
	// it has another key: the controllers find out, and the link ends
	fresh();
	setup();
	paired(BH_IO_NONE, BH_IO_NONE);
	reconnect_as(A);
	S[B].kept[0].ltk[0] ^= 1;
	struct bh_bond was = S[A].kept[0];
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_LOST) && unchanged(A, &was) && !S[A].handle);
	// legacy: another EDIV or Rand is another key
	for (int field = 0; field < 2; field++) {
		fresh();
		NO_SC[A] = true;
		setup();
		paired(BH_IO_NONE, BH_IO_NONE);
		reconnect_as(A);
		if (field)
			S[B].kept[0].local_rand[7] ^= 1;
		else
			S[B].kept[0].local_ediv ^= 1;
		CHECK(secure(A) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_NO_KEY_THERE));
	}
	// a Security Request from a device we keep nothing for starts nothing
	fresh();
	setup();
	pairable(A, BH_IO_NONE);
	const uint8_t req[2] = { SECURITY_REQUEST, 0x0D };
	inject(A, req, 2);
	finish();
	CHECK(S[A].n_ask + S[A].n_done == 0 && !sent(A, PAIRING_REQUEST) && !sent(A, PAIRING_FAILED));
	CHECK(S[A].handle && !encrypted(A));
	// the central has forgotten us, and we ask: it starts nothing; with its person, no
	fresh();
	setup();
	paired(BH_IO_NONE, BH_IO_NONE);
	reconnect_as(A);
	memset(S[A].kept, 0, sizeof S[A].kept);
	CHECK(secure(B) == 0);
	finish();
	CHECK(done_with(B, BH_PAIR_REFUSED_THERE) && S[A].n_ask + S[A].n_done == 0 && S[B].kept[0].has_ltk);
	// and when it pairs anew instead of encrypting: refused, or asked about
	for (int allowed = 0; allowed < 2; allowed++) {
		fresh();
		setup();
		paired(BH_IO_NONE, BH_IO_NONE);
		reconnect_as(A);
		memset(S[A].kept, 0, sizeof S[A].kept);
		was = S[B].kept[0];
		pairable(A, BH_IO_NONE);
		bh_smp_pairable(&S[B].smp, allowed, BH_IO_NONE);
		CHECK(secure(B) == 0);
		settle();
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		if (allowed) {
			CHECK(asked(B, BH_ASK_ALLOW) && say(B, true, 0) == 0);
			finish();
			CHECK(done_with(B, BH_PAIR_OK) && done_with(A, BH_PAIR_OK));
		} else {
			finish();
			CHECK(done_with(B, BH_PAIR_NO_KEY_THERE) && done_with(A, BH_PAIR_REFUSED_THERE));
			CHECK(unchanged(B, &was));
		}
	}
}

// ---- policy: nothing weaker than it was, nothing weaker than allowed ----
static void t_policy(void)
{
	for (int strict = A; strict <= B; strict++) {
		fresh();
		NO_SC[!strict] = true;
		NO_LEGACY[strict] = true;
		setup();
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		if (S[B].n_ask)
			say(B, true, 0);
		finish();
		CHECK(failed(A) && failed(B) && S[strict].result == BH_PAIR_WEAK);
		CHECK(S[!strict].result == BH_PAIR_REFUSED_THERE);
		CHECK(!encrypted(A) && !sent(A, PAIRING_CONFIRM) && !sent(B, PAIRING_CONFIRM));
	}
	// bonded with Secure Connections, or authenticated, and then offered less
	for (int weaker = A; weaker <= B; weaker++)
		for (int what = 0; what < 3; what++)
			for (int forgot = 0; forgot < 2; forgot++) {
				// `forgot`: the other side keeps nothing, so ours alone refuses
				fresh();
				setup();
				// what 2: nothing but Secure Connections to lose
				enum bh_io_cap had = what == 2 ? BH_IO_NONE : BH_IO_DISPLAY_YESNO;
				paired(had, had);
				CHECK(S[A].kept[0].sc && S[A].kept[0].authenticated == (what != 2));
				reconnect_as(A);
				if (forgot)
					memset(S[weaker].kept, 0, sizeof S[weaker].kept);
				struct bh_bond a = S[A].kept[0], b = S[B].kept[0];
				if (what != 1)
					bh_smp_secure_connections(&S[weaker].smp, false);
				enum bh_io_cap cap[STACKS] = { BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO };
				if (what == 1)
					cap[weaker] = BH_IO_NONE;
				pairable(B, cap[B]);
				CHECK(pair(A, cap[A]) == 0);
				answer_all();
				finish();
				int refuser = !forgot ? B : !weaker;
				CHECK(done_with(refuser, BH_PAIR_WEAK));
				CHECK(failed(!refuser));
				CHECK(unchanged(A, &a) && unchanged(B, &b));
			}
}

// ---- what a hostile device does ----
static struct {
	int to;         // whose incoming frames
	unsigned nth;   // which of those with `code`, or of all when code is 0
	uint8_t code;
	unsigned seen;
	size_t at;      // which byte of the PDU
	uint8_t with;   // xored in
	int inject_code;
	size_t inject_len;
	bool done;
} T;
static bool flip(int to, uint8_t *f, size_t len)
{
	if (to != T.to || (T.code && f[4] != T.code) || T.seen++ != T.nth)
		return true;
	T.done = true;
	CHECK(4 + T.at < len);
	f[4 + T.at] ^= T.with;
	return true;
}
static void arm(int to, uint8_t code, unsigned nth, size_t at, uint8_t with)
{
	memset(&T, 0, sizeof T);
	T.to = to;
	T.code = code;
	T.nth = nth;
	T.at = at;
	T.with = with;
	tamper = flip;
}
// The identity address a device claims must not be a way to replace a stronger bond.
static uint8_t claimed[6];
static bool claim(int to, uint8_t *f, size_t len)
{
	if (to == A && f[4] == IDENTITY_ADDRESS && len == 4 + 8) {
		f[5] = 0;
		memcpy(f + 6, claimed, 6);
	}
	return true;
}
static void t_claimed_identity(void)
{
	for (int sc = 0; sc < 2; sc++) {
		fresh();
		NO_SC[A] = !sc;
		setup();
		struct bh_bond *k = &S[A].kept[0];
		memset(claimed, 0x55, 6);
		memcpy(k->addr, claimed, 6);
		k->has_ltk = k->sc = k->authenticated = true;
		memset(k->ltk, 0x11, 16);
		struct bh_bond was = *k;
		tamper = claim;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		answer_all();
		finish();
		CHECK(done_with(A, BH_PAIR_WEAK) && unchanged(A, &was) && !encrypted(A));
	}
	// with nothing to lose, the bond is filed under the identity
	fresh();
	setup();
	memset(claimed, 0x55, 6);
	tamper = claim;
	paired(BH_IO_NONE, BH_IO_NONE);
	CHECK(!memcmp(S[A].got.addr, claimed, 6) && !S[A].got.random);
	// an IRK, and a static random identity
}

static bool identity(int to, uint8_t *f, size_t len)
{
	if (to != A)
		return true;
	if (f[4] == IDENTITY_INFORMATION && len == 4 + 17)
		memset(f + 5, T.with, 16);
	if (f[4] == IDENTITY_ADDRESS && len == 4 + 8) {
		f[5] = (uint8_t)T.at;
		memset(f + 6, (int)T.nth, 6);
	}
	return true;
}
static void t_identity(void)
{
	// type, every byte of the address, whether it is taken
	static const struct {
		uint8_t type, fill;
		bool ok;
	} t[] = { { 0, 0x66, true }, { 1, 0xC6, true }, { 1, 0x46, false }, { 1, 0x86, false }, { 2, 0x66, false } };
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		fresh();
		setup();
		memset(&T, 0, sizeof T);
		T.at = t[i].type;
		T.nth = t[i].fill;
		T.with = 0x77; // the IRK
		tamper = identity;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		answer_all();
		finish();
		if (!t[i].ok) {
			CHECK(done_with(A, BH_PAIR_FAILED) && !S[A].kept[0].has_ltk);
			continue;
		}
		uint8_t want[6], irk[16];
		memset(want, t[i].fill, 6);
		memset(irk, 0x77, 16);
		CHECK(done_with(A, BH_PAIR_OK) && S[A].got.random == (t[i].type == 1));
		CHECK(!memcmp(S[A].got.addr, want, 6) && S[A].got.has_irk && same16(S[A].got.irk, irk));
	}
	// no address: the one of the connection stands for it
	fresh();
	setup();
	memset(&T, 0, sizeof T);
	T.with = 0x77;
	tamper = identity;
	paired(BH_IO_NONE, BH_IO_NONE);
	CHECK(!memcmp(S[A].got.addr, addr(B), 6) && !S[A].got.random && S[A].got.has_irk);
}

// Pairs with what is armed and answers what is asked.
static void attacked(enum bh_io_cap a, enum bh_io_cap b)
{
	pairable(B, b);
	CHECK(pair(A, a) == 0);
	answer_all();
	finish();
}
static bool both_failed(int to, enum bh_pair_result r)
{
	if (!T.done || !done_with(to, r) || !failed(!to))
		return false;
	run_for(6 * SEC);
	return !S[A].kept[0].has_ltk && !S[B].kept[0].has_ltk && !encrypted(A) && !encrypted(B);
}

static void t_wrong_values(void)
{
	for (int to = A; to <= B; to++) {
		// every round of a passkey, Secure Connections
		for (int bad = 0; bad < 20; bad++) {
			fresh();
			setup();
			arm(to, PAIRING_CONFIRM, (unsigned)bad, 1, 0x80);
			attacked(BH_IO_KEYBOARD_ONLY, BH_IO_DISPLAY_ONLY);
			CHECK(both_failed(to, BH_PAIR_FAILED));
			fresh();
			setup();
			arm(to, PAIRING_RANDOM, (unsigned)bad, 16, 1);
			attacked(BH_IO_DISPLAY_ONLY, BH_IO_KEYBOARD_ONLY);
			CHECK(both_failed(to, BH_PAIR_FAILED));
		}
		// the wrong passkey, typed
		for (int sc = 0; sc < 2; sc++) {
			fresh();
			NO_SC[A] = !sc;
			setup();
			pairable(B, BH_IO_DISPLAY_ONLY);
			CHECK(pair(A, BH_IO_KEYBOARD_ONLY) == 0);
			settle();
			CHECK(say(A, true, (S[B].asked[0].value + 1) % 1000000) == 0);
			finish();
			CHECK(failed(A) && failed(B) && !S[A].kept[0].has_ltk && !S[B].kept[0].has_ltk);
		}
		// legacy confirm and random, just works
		fresh();
		NO_SC[A] = true;
		setup();
		arm(to, PAIRING_CONFIRM, 0, 3, 1);
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(failed(A) && failed(B) && !S[A].kept[0].has_ltk && !S[B].kept[0].has_ltk);
		fresh();
		NO_SC[A] = true;
		setup();
		arm(to, PAIRING_RANDOM, 0, 3, 1);
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(both_failed(to, BH_PAIR_FAILED));
		// the DHKey check (3.5.7)
		fresh();
		setup();
		arm(to, DHKEY_CHECK, 0, 16, 1);
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(both_failed(to, BH_PAIR_FAILED));
		// a public key that is not a point of the curve
		fresh();
		setup();
		arm(to, PUBLIC_KEY, 0, 64, 1);
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(both_failed(to, BH_PAIR_FAILED));
		CHECK(!sent(to, DHKEY_CHECK) && !sent(to, PAIRING_RANDOM));
	}
	// just works: the confirm the central checks
	fresh();
	setup();
	arm(A, PAIRING_CONFIRM, 0, 16, 1);
	attacked(BH_IO_NONE, BH_IO_NONE);
	CHECK(both_failed(A, BH_PAIR_FAILED));
}

// The private key of 2.3.5.6.1 and its public half, X then Y, most significant first.
#define DEBUG_X "20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6"
#define DEBUG_Y "dc809c49 652aeb6d 63329abf 5a52155c 766345c2 8fed3024 741c8ed0 1589d28b"
static bool debug_key(int to, uint8_t *f, size_t len)
{
	if (to == T.to && f[4] == PUBLIC_KEY && len == 4 + 65) {
		wire_hex(f + 5, DEBUG_X);
		wire_hex(f + 37, DEBUG_Y);
		T.done = true;
	}
	return true;
}
static bool reflect(int to, uint8_t *f, size_t len)
{
	if (to == T.to && f[4] == PUBLIC_KEY && len == 4 + 65) {
		memcpy(f + 4, S[to].pk, 65);
		if (T.with) // its negative: the same X
			f[4 + 64] ^= 1;
		T.done = true;
	}
	return true;
}
// Our own Confirm and Random sent back. In legacy pairing they check out: c1 is the same
// for both sides, and whoever has our Random can try all the passkeys before we encrypt.
static bool reflect_values(int to, uint8_t *f, size_t len)
{
	if (to == T.to && len == 4 + 17 && (f[4] == PAIRING_CONFIRM || f[4] == PAIRING_RANDOM)) {
		memcpy(f + 4, f[4] == PAIRING_CONFIRM ? S[to].confirm : S[to].random, 17);
		T.done = true;
	}
	return true;
}
static void t_values_reflected(void)
{
	static const enum bh_io_cap caps[][2] = { { BH_IO_NONE, BH_IO_NONE },
						  { BH_IO_KEYBOARD_ONLY, BH_IO_DISPLAY_ONLY },
						  { BH_IO_DISPLAY_ONLY, BH_IO_KEYBOARD_ONLY } };
	for (unsigned k = 0; k < sizeof caps / sizeof *caps; k++) {
		fresh();
		NO_SC[A] = true;
		setup();
		memset(&T, 0, sizeof T);
		T.to = A;
		tamper = reflect_values;
		attacked(caps[k][0], caps[k][1]);
		CHECK(both_failed(A, BH_PAIR_FAILED));
		CHECK(sent(A, PAIRING_CONFIRM) && !sent(A, PAIRING_RANDOM));
	}
}
static void t_keys_refused(void)
{
	for (int to = A; to <= B; to++) {
		fresh();
		setup();
		memset(&T, 0, sizeof T);
		T.to = to;
		tamper = debug_key;
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(both_failed(to, BH_PAIR_WEAK));
		CHECK(!sent(to, DHKEY_CHECK) && !sent(to, PAIRING_RANDOM));
		// an encryption key shorter than 16 bytes (2.3.4), either scheme
		for (int sc = 0; sc < 2; sc++) {
			fresh();
			NO_SC[A] = !sc;
			setup();
			arm(to, to == B ? PAIRING_REQUEST : PAIRING_RESPONSE, 0, 4, 16 ^ 15);
			attacked(BH_IO_NONE, BH_IO_NONE);
			CHECK(both_failed(to, BH_PAIR_WEAK) && S[!to].result == BH_PAIR_WEAK);
			CHECK(!sent(to, PAIRING_CONFIRM) && !sent(to, PUBLIC_KEY));
		}
		// fields with no meaning (3.5.1): IO capability, OOB flag, key size
		static const struct {
			uint8_t at, with;
		} bad[] = { { 1, 5 ^ 3 }, { 2, 2 }, { 4, 16 ^ 17 }, { 4, 16 ^ 6 } };
		for (unsigned k = 0; k < sizeof bad / sizeof *bad; k++) {
			fresh();
			setup();
			arm(to, to == B ? PAIRING_REQUEST : PAIRING_RESPONSE, 0, bad[k].at, bad[k].with);
			attacked(BH_IO_NONE, BH_IO_NONE);
			CHECK(T.done && failed(A) && !sent(to, PAIRING_CONFIRM) && !sent(to, PUBLIC_KEY));
		}
	}
	// our own public key sent back (2.3.5.6.1), and its negative
	for (int negative = 0; negative < 2; negative++) {
		fresh();
		setup();
		memset(&T, 0, sizeof T);
		T.to = A;
		T.with = (uint8_t)negative;
		tamper = reflect;
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(both_failed(A, BH_PAIR_FAILED));
		CHECK(!sent(A, DHKEY_CHECK) && !sent(A, PAIRING_RANDOM));
	}
	// a responder that says more than the initiator offered (3.6.1)
	for (int at = 5; at <= 6; at++) {
		fresh();
		setup();
		arm(A, PAIRING_RESPONSE, 0, (size_t)at, 0x04);
		attacked(BH_IO_NONE, BH_IO_NONE);
		CHECK(T.done && failed(A) && !sent(A, PUBLIC_KEY));
	}
}

// Every code, at every point where something is received, on either side.
static struct {
	int to;
	unsigned nth, seen;
	uint8_t code;
	bool done;
	unsigned expected_code;
} I;
static size_t length_of(uint8_t code)
{
	static const uint8_t n[] = { 1, 7, 7, 17, 17, 2, 17, 11, 17, 8, 17, 2, 65, 17, 2 };
	return code < sizeof n ? n[code] : 2;
}
static bool stray(int to, uint8_t *f, size_t len)
{
	(void)len;
	if (to != I.to || I.done || I.seen++ != I.nth)
		return true;
	I.done = true;
	I.expected_code = f[4];
	uint8_t p[65] = { I.code };
	// a Failed gets a real reason; a Security Request asks what we would
	if (I.code == PAIRING_FAILED)
		p[1] = 8;
	if (I.code == SECURITY_REQUEST)
		p[1] = 0x0D;
	inject(to, p, length_of(I.code));
	return true;
}
static void t_every_code(bool sc, enum bh_io_cap a, enum bh_io_cap b)
{
	bool passkey = a == BH_IO_KEYBOARD_ONLY || b == BH_IO_KEYBOARD_ONLY;
	for (int to = A; to <= B; to++)
		for (unsigned nth = 0; nth < 48; nth++) {
			bool any = false;
			for (unsigned code = 0; code <= 0x10; code++) {
				// rounds repeat: a few of them are enough
				if (passkey && sc && nth > 7 && nth < 38)
					break;
				fresh();
				NO_SC[A] = !sc;
				setup();
				memset(&I, 0, sizeof I);
				I.to = to;
				I.nth = nth;
				I.code = (uint8_t)code;
				tamper = stray;
				attacked(a, b);
				if (!I.done)
					break;
				any = true;
				// 3.3: codes with no meaning are ignored. 2.4.6: a central ignores a
				// Security Request. Before the first Pairing Request nothing runs.
				bool idle = to == B && nth == 0;
				bool ignored = code == 0 || code > KEYPRESS || (code == SECURITY_REQUEST && to == A) ||
					       (idle && code != PAIRING_REQUEST) ||
					       (code == KEYPRESS && passkey && !idle);
				// the same code in its place cannot always be told from the real one
				if (code == I.expected_code && done_with(to, BH_PAIR_OK))
					continue;
				if (ignored) {
					bool ok = done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK);
					// a keypress outside the entry itself is refused
					// (a central has done its part before the peripheral has its keys)
					CHECK(ok || (code == KEYPRESS && failed(to)));
				} else {
					CHECK(S[to].n_done == 1 && S[to].result != BH_PAIR_OK);
					CHECK(S[!to].n_done <= 1);
					CHECK(!S[to].kept[0].has_ltk);
				}
				CHECK(no_secret_on_wire());
			}
			if (!any && !(passkey && sc && nth > 7 && nth < 38))
				break;
		}
}

// The right code with the wrong length, at every point where something is received.
static int wrong_by; // -1, 1, or 0 for the code alone
static bool resize(int to, uint8_t *f, size_t len)
{
	(void)len;
	if (to != I.to || I.done || I.seen++ != I.nth)
		return true;
	I.done = true;
	I.expected_code = f[4];
	uint8_t p[67] = { f[4] };
	size_t n = length_of(f[4]);
	memcpy(p + 1, f + 5, n - 1);
	inject(to, p, wrong_by ? n + (size_t)wrong_by : 1);
	return false;
}
static void t_lengths(bool sc, enum bh_io_cap a, enum bh_io_cap b)
{
	for (wrong_by = -1; wrong_by <= 1; wrong_by++)
		for (int to = A; to <= B; to++)
			for (unsigned nth = 0; nth < 48; nth++) {
				fresh();
				NO_SC[A] = !sc;
				setup();
				memset(&I, 0, sizeof I);
				I.to = to;
				I.nth = nth;
				tamper = resize;
				attacked(a, b);
				if (!I.done)
					break;
				if (to == B && nth == 0) { // no pairing yet: answered, not reported
					CHECK(done_with(A, BH_PAIR_FAILED) && S[B].n_done + S[B].n_ask == 0);
					continue;
				}
				CHECK(done_with(to, BH_PAIR_FAILED) && !S[to].kept[0].has_ltk);
			}
}
// A Pairing Failed and a Security Request of the wrong length, and nothing at all.
static void t_other_lengths(void)
{
	static const struct {
		uint8_t pdu[3], len;
		int to;
		bool fails;
	} t[] = {
		{ { PAIRING_FAILED }, 1, A, true },          { { PAIRING_FAILED, 8, 0 }, 3, B, true },
		{ { SECURITY_REQUEST }, 1, A, false },       { { SECURITY_REQUEST, 0, 0 }, 3, A, false },
		{ { 0 }, 0, A, false },                      { { 0 }, 0, B, false },
		{ { PAIRING_REQUEST, 0, 0 }, 3, B, true },
	};
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		fresh();
		setup();
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		inject(t[i].to, t[i].pdu, t[i].len);
		answer_all();
		finish();
		if (t[i].fails)
			CHECK(done_with(t[i].to, BH_PAIR_FAILED));
		else
			CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
	}
	// with nothing running, a malformed Pairing Request is answered and that is all
	fresh();
	setup();
	pairable(B, BH_IO_NONE);
	const uint8_t req[2] = { PAIRING_REQUEST };
	inject(B, req, 2);
	settle();
	CHECK(S[B].n_ask + S[B].n_done == 0 && sent(B, PAIRING_FAILED));
	paired(BH_IO_NONE, BH_IO_NONE);
}

// Keys on a link that is not encrypted, or that nobody asked for.
static void t_keys_out_of_place(void)
{
	for (int sc = 0; sc < 2; sc++)
		for (unsigned code = ENCRYPTION_INFORMATION; code <= SIGNING_INFORMATION; code++) {
			for (int to = A; to <= B; to++) {
				fresh();
				NO_SC[A] = !sc;
				setup();
				pairable(B, BH_IO_DISPLAY_YESNO);
				CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
				settle();
				uint8_t p[17] = { (uint8_t)code, 1 };
				inject(to, p, length_of((uint8_t)code));
				CHECK(done_with(to, BH_PAIR_FAILED));
				finish();
				CHECK(failed(!to) && !S[to].kept[0].has_ltk && !S[to].kept[0].has_irk);
			}
		}
}

// The other side's keys overtake the event that says the link is encrypted.
static void t_keys_overtake(void)
{
	for (int sc = 0; sc < 2; sc++)
		for (int to = A; to <= B; to++) {
			fresh();
			NO_SC[A] = !sc;
			setup();
			late.on = true;
			late.to = to;
			paired(BH_IO_NONE, BH_IO_NONE);
			CHECK(same_keys(sc) && S[A].got.has_irk == S[B].got.has_irk);
			check_reconnection();
		}
}
static bool lose_keys(int to, uint8_t *f, size_t len)
{
	(void)len;
	return to != A || (f[4] != IDENTITY_INFORMATION && f[4] != IDENTITY_ADDRESS);
}
// Only the keys that are due, and each once, may do that.
static void t_overtaking_refused(void)
{
	static const struct {
		uint8_t code;
		size_t len;
		int to;
		bool lost; // the keys that were due have not come
	} bad[] = {
		{ IDENTITY_INFORMATION, 17, A, false }, // one more than there are
		{ ENCRYPTION_INFORMATION, 17, A, true }, // never with Secure Connections
		{ IDENTITY_ADDRESS, 8, A, true }, // the wrong one first
		{ SIGNING_INFORMATION, 17, A, true },
		{ PAIRING_RANDOM, 17, A, true },
		{ IDENTITY_INFORMATION, 17, B, false }, // the central's wait for the peripheral's
	};
	for (unsigned k = 0; k < sizeof bad / sizeof *bad; k++) {
		fresh();
		setup();
		late.on = true;
		late.to = bad[k].to;
		tamper = bad[k].lost ? lose_keys : NULL;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		CHECK(say(B, true, 0) == 0);
		settle();
		int to = bad[k].to;
		CHECK(late.at && !S[to].n_done && received(A, IDENTITY_ADDRESS) == (to == A && !bad[k].lost));
		uint8_t p[17] = { bad[k].code, 1 };
		inject(to, p, bad[k].len);
		CHECK(done_with(to, BH_PAIR_FAILED));
		finish();
		CHECK(S[to].n_done == 1 && !S[to].kept[0].has_ltk);
	}
}
// Before the key is handed over nothing can be encrypted: a key then is anyone's.
// The peripheral has no keys to give here, so it is the central's turn at once.
static bool nothing_from_us(int to, uint8_t *f, size_t len)
{
	(void)len;
	if (to == B && f[4] == PAIRING_REQUEST)
		f[4 + 6] = 0; // not among what the check values cover (3.5.1, 2.2.8)
	return true;
}
static bool key_too_soon(int to, uint8_t *f, size_t len)
{
	nothing_from_us(to, f, len);
	if (to == A && f[4] == DHKEY_CHECK && !T.done) {
		T.done = true;
		static const uint8_t p[17] = { IDENTITY_INFORMATION, 1 };
		CHECK(!S[B].n_done);
		inject(B, p, sizeof p);
		CHECK(done_with(B, BH_PAIR_FAILED));
	}
	return true;
}
static void t_key_too_soon(void)
{
	fresh();
	setup();
	memset(&T, 0, sizeof T);
	tamper = key_too_soon;
	attacked(BH_IO_NONE, BH_IO_NONE);
	CHECK(T.done && failed(A) && !S[B].kept[0].has_ltk);
	// the same key when the event is all that is missing
	fresh();
	setup();
	late.on = true;
	late.to = B;
	tamper = nothing_from_us;
	paired(BH_IO_NONE, BH_IO_NONE);
	CHECK(same_keys(true) && !sent(B, IDENTITY_INFORMATION) && received(B, IDENTITY_ADDRESS));
}

// ---- the peer says nothing, or goes away ----
static bool drop_from(int to, uint8_t *f, size_t len)
{
	(void)f, (void)len;
	if (to != T.to)
		return true;
	if (T.seen++ < T.nth)
		return true;
	T.done = true;
	return false;
}
static void t_silence(void)
{
	for (int sc = 0; sc < 2; sc++)
		for (int to = A; to <= B; to++)
			for (unsigned nth = to == B; nth < 10; nth++) {
				fresh();
				NO_SC[A] = !sc;
				setup();
				memset(&T, 0, sizeof T);
				T.to = to;
				T.nth = nth;
				tamper = drop_from;
				pairable(B, BH_IO_NONE);
				CHECK(pair(A, BH_IO_NONE) == 0);
				answer_all();
				if (!T.done)
					break;
				run_for(28 * SEC);
				// the side that waits for what never came
				CHECK(S[to].n_done == 0 || S[to].result == BH_PAIR_OK);
				run_for(40 * SEC);
				if (S[to].result != BH_PAIR_OK) {
					CHECK(failed(to) && !S[to].kept[0].has_ltk);
					CHECK(!S[A].handle && !S[B].handle);
				}
				CHECK(S[A].n_done == 1 && S[B].n_done == 1);
			}
}

// The link ends at every step, with cryptography that may still be working.
static unsigned cut_at, cut_seen;
static bool cut(int to, uint8_t *f, size_t len)
{
	(void)to, (void)f, (void)len;
	if (cut_seen++ != cut_at)
		return true;
	bh_link_disconnect(&S[A].links, S[A].handle, BH_ST_REMOTE_USER_TERMINATED, now);
	return true; // what was on the way still arrives
}
static void t_link_lost(void)
{
	for (int later = 0; later < 2; later++)
		for (int sc = 0; sc < 2; sc++)
			for (cut_at = 0; cut_at < 16; cut_at++) {
				fresh();
				C.later = later;
				NO_SC[A] = !sc;
				setup();
				cut_seen = 0;
				tamper = cut;
				pairable(B, BH_IO_NONE);
				CHECK(pair(A, BH_IO_NONE) == 0);
				answer_all();
				finish();
				if (cut_seen <= cut_at)
					break;
				CHECK(S[A].n_done == 1 && S[B].n_done <= 1);
				CHECK(S[A].result == BH_PAIR_LOST || S[A].result == BH_PAIR_OK);
			}
	// the answer of the cryptography arrives after its pairing is gone
	fresh();
	C.later = C.hold = true;
	setup();
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(say(B, true, 0) == 0);
	settle();
	CHECK(C.n > 0);
	CHECK(bh_smp_cancel(&S[A].smp, S[A].handle, now) == 0);
	settle();
	C.hold = false;
	run_for(10 * SEC);
	CHECK(C.n == 0 && done_with(A, BH_PAIR_REFUSED_HERE) && done_with(B, BH_PAIR_REFUSED_THERE));
	CHECK(!S[A].n_in || !sent(A, PUBLIC_KEY));
}

static void t_crypto_fails(void)
{
	static const enum bh_crypto_op ops[] = { BH_C_RANDOM, BH_C_AES, BH_C_CMAC, BH_C_KEYGEN, BH_C_DH };
	for (unsigned k = 0; k < sizeof ops / sizeof *ops; k++) {
		fresh();
		NO_SC[A] = ops[k] == BH_C_AES;
		setup();
		C.fail_op[ops[k]] = true;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		answer_all();
		finish();
		CHECK(failed(A) && failed(B) && !S[A].kept[0].has_ltk && !S[B].kept[0].has_ltk);
	}
}

// ---- waiting after failures (2.3.6) ----
static void forget_waits(int i) { memset(S[i].smp.attempts, 0, sizeof S[i].smp.attempts); }
static void fail_once(void)
{
	if (!S[A].handle || !S[B].handle) {
		run_for(6 * SEC);
		connect_as(A);
	}
	forget_said();
	pairable(B, BH_IO_DISPLAY_YESNO);
}
static void t_repeated(void)
{
	// the side that refuses: the next ones from the same address have to wait
	fresh();
	setup();
	uint64_t wait = 1;
	for (int n = 0; n < 9; n++) {
		fail_once();
		forget_waits(A); // A is the hostile one here
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(asked(B, BH_ASK_COMPARE) && say(B, false, 0) == 0);
		// too early: refused without a word to the person
		drop_link();
		connect_as(A);
		forget_said();
		forget_waits(A);
		run_for((wait * SEC) - 900 * MS);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		if (!done_with(A, BH_PAIR_REFUSED_THERE))
			printf("wait %d: A %d %d, B asks %d done %d\n", n, S[A].n_done, (int)S[A].result, S[B].n_ask, S[B].n_done);
		CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask + S[B].n_done == 0);
		CHECK(S[A].n_in == 0 || S[A].smp_in[0] == PAIRING_FAILED);
		run_for(2 * SEC); // an attempt refused for being early adds nothing to the wait
		if (wait < 64)
			wait *= 2;
	}
	// a quiet stretch as long as the longest wait halves the count (2.3.6)
	run_for(70 * SEC); // one stretch past the last wait: 9 failures count as 4
	fail_once();
	forget_waits(A);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(say(B, false, 0) == 0); // the fifth: 16 s
	drop_link();
	connect_as(A);
	forget_said();
	forget_waits(A);
	run_for(14 * SEC);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask == 0);
	run_for(2 * SEC);
	fail_once();
	forget_waits(A);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(asked(B, BH_ASK_COMPARE));
	// our own side waits too, and a success forgets
	fresh();
	setup();
	for (int n = 0; n < 3; n++) {
		fail_once();
		forget_waits(B);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(say(B, false, 0) == 0);
		run_for(6 * SEC);
	}
	connect_as(A);
	forget_said();
	fail_once();
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0); // 4 s have passed
	settle();
	CHECK(say(B, false, 0) == 0);
	drop_link();
	connect_as(A);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == -BH_E_AGAIN);
	run_for(9 * SEC);
	forget_said();
	forget_waits(B);
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	answer_all();
	finish();
	CHECK(done_with(A, BH_PAIR_OK));
}

// ---- from inside the callbacks ----
static void answer_at_once(struct stack *s, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	(void)value;
	if (ask != BH_SHOW_PASSKEY && ask != BH_ASK_TYPE_PASSKEY)
		CHECK(bh_smp_answer(&s->smp, handle, true, 0, now) == 0);
	// a number not yet shown cannot be typed
	struct stack *other = &S[s == &S[A]];
	if (ask == BH_ASK_TYPE_PASSKEY && other->n_ask)
		CHECK(bh_smp_answer(&s->smp, handle, true, other->asked[0].value, now) == 0);
}
static void cancel_at_once(struct stack *s, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	(void)ask, (void)value;
	bh_smp_cancel(&s->smp, handle, now);
}
static void pair_again(struct stack *s)
{
	on_done_hook = NULL;
	CHECK(s->result != BH_PAIR_OK);
	CHECK(bh_smp_pair(&s->smp, s->handle, BH_IO_NONE, now) == -BH_E_AGAIN);
}
static void t_reentry(void)
{
	for (int sc = 0; sc < 2; sc++)
		for (int b = 0; b < ALL_IO; b++) {
			fresh();
			NO_SC[A] = !sc;
			setup();
			on_ask_hook = answer_at_once;
			pairable(B, (enum bh_io_cap)b);
			enum bh_io_cap a = b == BH_IO_KEYBOARD_ONLY ? BH_IO_DISPLAY_ONLY : BH_IO_DISPLAY_YESNO;
			CHECK(pair(A, a) == 0);
			settle();
			if (S[B].n_ask && S[B].asked[0].ask == BH_ASK_TYPE_PASSKEY && !S[B].n_done)
				say(B, true, S[A].asked[0].value);
			finish();
			CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && same_keys(sc));
		}
	fresh();
	setup();
	on_ask_hook = cancel_at_once;
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(B, BH_PAIR_REFUSED_HERE) && done_with(A, BH_PAIR_REFUSED_THERE));
	fresh();
	setup();
	on_done_hook = pair_again;
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE));
}

// ---- secrets and fragments ----
static void t_fragments(void)
{
	for (unsigned piece = 1; piece <= 7; piece += 3)
		for (int sc = 0; sc < 2; sc++) {
			fresh();
			NO_SC[A] = !sc;
			setup();
			fragment = piece; // headers split too
			paired(BH_IO_NONE, BH_IO_NONE);
			CHECK(same_keys(sc) && n_secrets && no_secret_on_wire());
		}
}

// ---- corners ----
static unsigned count_out(int i, uint8_t code)
{
	unsigned n = 0;
	for (unsigned k = 0; k < S[i].n_out; k++)
		n += S[i].smp_out[k] == code;
	return n;
}
static int lost; // whose incoming Pairing Failed is lost
static bool lose_failed(int to, uint8_t *f, size_t len)
{
	(void)len;
	return !(to == lost && f[4] == PAIRING_FAILED);
}
// The controller asks for the key of the link.
static void ltk_asked(int i, uint16_t ediv)
{
	uint8_t e[16] = { BH_H4_EVENT, BH_EV_LE_META, 13, BH_LE_EV_LONG_TERM_KEY_REQUEST, (uint8_t)S[i].handle,
			  (uint8_t)(S[i].handle >> 8) };
	e[14] = (uint8_t)ediv;
	S[i].ltk_reply = 0;
	to_stack(&S[i], e, sizeof e);
}
static void t_ltk(void)
{
	// from the bond: only as it is named, and not while another pairing runs
	fresh();
	setup();
	paired(BH_IO_NONE, BH_IO_NONE);
	reconnect_as(A);
	ltk_asked(B, 1);
	CHECK(S[B].ltk_reply == BH_OP_LE_LTK_NEGATIVE_REPLY);
	settle();
	ltk_asked(B, 0);
	CHECK(S[B].ltk_reply == BH_OP_LE_LTK_REPLY);
	settle();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(asked(B, BH_ASK_COMPARE));
	ltk_asked(B, 0);
	CHECK(S[B].ltk_reply == BH_OP_LE_LTK_NEGATIVE_REPLY);
	// a stored Secure Connections key is named by zeroes, whatever else is kept
	fresh();
	setup();
	paired(BH_IO_NONE, BH_IO_NONE);
	reconnect_as(A);
	S[A].kept[0].rand[0] = 1;
	S[A].kept[0].ediv = 7;
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && encrypted(B));
}
static void other_name(int to, uint8_t *h4, size_t len)
{
	if (to == B && len == 16 && h4[1] == BH_EV_LE_META && h4[3] == BH_LE_EV_LONG_TERM_KEY_REQUEST)
		h4[14] = 1;
}
static void cancel_then(int to, uint8_t *h4, size_t len)
{
	(void)len;
	if (to == A && h4[1] == BH_EV_ENCRYPTION_CHANGE) {
		on_event = NULL;
		CHECK(bh_smp_cancel(&S[A].smp, S[A].handle, now) == 0);
	}
}
static void t_encryption_goes_wrong(void)
{
	// a key asked by another name than the new one's: none, and the central hears of it
	for (int sc = 0; sc < 2; sc++) {
		fresh();
		NO_SC[A] = !sc;
		setup();
		on_event = other_name;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		answer_all();
		finish();
		CHECK(done_with(A, BH_PAIR_FAILED) && !S[A].kept[0].has_ltk);
		run_for(40 * SEC);
		CHECK(failed(B) && !S[B].kept[0].has_ltk);
	}
	// given up while the link is being encrypted: ended as soon as it is
	fresh();
	setup();
	lost = B;
	tamper = lose_failed;
	on_event = cancel_then;
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	answer_all();
	settle();
	CHECK(done_with(A, BH_PAIR_REFUSED_HERE) && !S[A].handle);
}
// An identity of no known type, sent where the peer's identity is.
static bool wrong_key(int to, uint8_t *f, size_t len)
{
	if (to == I.to && f[4] == IDENTITY_ADDRESS && len == 4 + 8) {
		f[5] = 2;
		I.done = true;
	}
	return lose_failed(to, f, len);
}
// A failure whose reason never arrives: the link is ended all the same.
static void t_failed_unheard(void)
{
	for (int to = A; to <= B; to++) {
		// before encryption: after the other side has had its time
		fresh();
		setup();
		lost = !to;
		tamper = lose_failed;
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(say(to, false, 0) == 0);
		run_for(4 * SEC);
		CHECK(S[to].handle);
		run_for(2 * SEC);
		CHECK(!S[to].handle);
		// encrypted with what is now refused: at once
		fresh();
		setup();
		memset(&I, 0, sizeof I);
		I.to = to;
		lost = !to;
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		CHECK(!received(to, IDENTITY_INFORMATION));
		tamper = wrong_key;
		answer_all();
		settle();
		CHECK(I.done && failed(to) && !S[to].handle);
	}
}
static void t_after_the_end(void)
{
	// nothing is answered once we have given up
	fresh();
	setup();
	lost = B;
	tamper = lose_failed;
	pairable(A, BH_IO_NONE);
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(bh_smp_cancel(&S[A].smp, S[A].handle, now) == 0);
	const uint8_t req[7] = { PAIRING_REQUEST, 3, 0, 1, 16, 0, 0 };
	inject(A, req, 7);
	settle();
	CHECK(count_out(A, PAIRING_FAILED) == 1 && S[A].n_done == 1);
	// nor when the cryptography answers late, with a failure
	fresh();
	C.later = C.hold = true;
	setup();
	lost = B;
	tamper = lose_failed;
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(say(B, true, 0) == 0);
	settle();
	CHECK(C.n == 1); // our key pair, which the other side waits for
	CHECK(bh_smp_cancel(&S[A].smp, S[A].handle, now) == 0);
	C.fail_op[BH_C_KEYGEN] = true;
	C.hold = false;
	settle();
	CHECK(count_out(A, PAIRING_FAILED) == 1 && S[A].n_done == 1);
	// a central is not asked to pair
	fresh();
	setup();
	pairable(A, BH_IO_NONE);
	inject(A, req, 7);
	settle();
	CHECK(S[A].n_ask + S[A].n_done == 0 && count_out(A, PAIRING_FAILED) == 1 && !sent(A, PAIRING_RESPONSE));
	// a Security Request on a link that is encrypted already
	paired(BH_IO_NONE, BH_IO_NONE);
	const uint8_t sr[2] = { SECURITY_REQUEST, 1 };
	int before = S[A].n_encrypt;
	inject(A, sr, 2);
	settle();
	CHECK(S[A].n_encrypt == before);
}
static void t_no_address(void)
{
	fresh();
	setup();
	S[A].hci.have_bdaddr = false;
	CHECK(pair(A, BH_IO_NONE) == -BH_E_NODEV);
	S[A].hci.have_bdaddr = true;
	S[B].hci.have_bdaddr = false;
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	answer_all();
	finish();
	CHECK(failed(A) && S[B].n_ask == 0 && !sent(B, PAIRING_RESPONSE));
}
// A peer that does not bond: encrypted, and nothing to keep. The change is made on both
// sides' copy, as a device that meant it would have it.
static bool no_bonding(int to, uint8_t *f, size_t len)
{
	(void)len;
	if (to == B && f[4] == PAIRING_REQUEST) {
		f[4 + 3] &= (uint8_t)~1;
		for (unsigned i = 0; i < BH_CONN_MAX; i++)
			S[A].smp.slot[i].preq[3] &= (uint8_t)~1;
	}
	return true;
}
static void t_no_bonding(void)
{
	for (int sc = 0; sc < 2; sc++) {
		fresh();
		NO_SC[A] = !sc;
		setup();
		tamper = no_bonding;
		paired(BH_IO_NONE, BH_IO_NONE);
		CHECK(S[A].had_bond && !S[B].had_bond && encrypted(B));
	}
}
// A full table of failures: the one that has failed least, longest ago, gives way.
static void t_eviction(void)
{
	for (int by_age = 0; by_age < 2; by_age++) {
		fresh();
		setup();
		for (unsigned i = 0; i < BH_SMP_ATTEMPTS; i++) {
			struct bh_smp_attempt *a = &S[B].smp.attempts[i];
			memset(a->addr, (int)i + 40, 6);
			a->failures = by_age || i == 5 ? 2 : 5;
			a->until = now + SEC * (i == 9 && by_age ? 1 : 2);
		}
		unsigned out = by_age ? 9 : 5;
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		CHECK(say(B, false, 0) == 0);
		for (unsigned i = 0; i < BH_SMP_ATTEMPTS; i++) {
			const struct bh_smp_attempt *a = &S[B].smp.attempts[i];
			CHECK(!memcmp(a->addr, addr(A), 6) == (i == out));
		}
		CHECK(S[B].smp.attempts[out].failures == 1);
	}
}

int main(void)
{
	t_functions();
	t_passkey_numbers();
	for (int sc_a = 0; sc_a < 2; sc_a++)
		for (int sc_b = 0; sc_b < 2; sc_b++)
			t_models(sc_a, sc_b, false);
	t_models(true, true, true);
	t_models(false, false, true);
	t_peripheral_starts();
	t_refusals();
	t_secure();
	t_policy();
	t_claimed_identity();
	t_identity();
	t_wrong_values();
	t_keys_refused();
	t_values_reflected();
	t_every_code(true, BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
	t_every_code(false, BH_IO_NONE, BH_IO_NONE);
	t_every_code(true, BH_IO_KEYBOARD_ONLY, BH_IO_DISPLAY_ONLY);
	t_every_code(false, BH_IO_KEYBOARD_ONLY, BH_IO_DISPLAY_ONLY);
	t_lengths(true, BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
	t_lengths(false, BH_IO_NONE, BH_IO_NONE);
	t_lengths(false, BH_IO_KEYBOARD_ONLY, BH_IO_DISPLAY_ONLY);
	t_other_lengths();
	t_keys_out_of_place();
	t_keys_overtake();
	t_overtaking_refused();
	t_key_too_soon();
	t_silence();
	t_link_lost();
	t_crypto_fails();
	t_repeated();
	t_reentry();
	t_fragments();
	t_ltk();
	t_encryption_goes_wrong();
	t_failed_unheard();
	t_after_the_end();
	t_no_address();
	t_static_identities();
	t_no_bonding();
	t_eviction();
	return check_done();
}
