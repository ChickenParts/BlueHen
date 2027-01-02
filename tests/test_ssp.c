// Classic pairing between two whole stacks (controller core, links, pairing, L2CAP) over
// btsim's air, and against a bare host that stands for a device older than Bluetooth 2.1.
// Time is made up: nothing here waits. Association models are those of Core 6.0 Vol 3
// Part C 5.2.2.6, Table 5.7, the order of events that of Vol 2 Part F 4.
#include "air.h"
#include "check.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include "core/ssp.h"
#include "proto/l2cap.h"

#define MS UINT64_C(1000000)
#define SEC (1000 * MS)
static uint64_t now = 1000 * SEC;

enum { A, B, STACKS };
#define QUEUE 256
#define ASKS 16
#define KEYBOARD_COD 0x002540u // peripheral, keyboard (Assigned Numbers 2.8)

struct asked {
	uint16_t handle;
	enum bh_ask ask;
	uint32_t value;
};

static struct stack {
	struct btsim sim;
	struct bh_hci hci;
	struct bh_links links;
	struct bh_ssp ssp;
	struct bh_l2cap l2cap;
	uint8_t q[QUEUE][260]; // on the way from the controller to the host
	size_t qn[QUEUE];
	unsigned qhead, qtail;
	uint16_t handle; // of the classic link, 0 none
	// what the person and the key store did
	struct asked asked[ASKS];
	int n_ask, n_done, n_down;
	enum bh_pair_result result;
	struct bh_bond got, kept[2]; // the last bond given, and the store
	bool had_bond;
	uint32_t cod; // what this host knows of the other device's class
	uint16_t sent[512];
	unsigned n_sent;
	// a bare host instead of a stack: a device from before Simple Pairing
	bool old, old_encrypts, old_refuses, old_has_key, old_encrypted;
	char old_pin[17];
	uint8_t old_key[16];
} S[STACKS];
static struct btsim_air air;

// Every packet between our hosts and their controllers, keys blanked as for a trace.
static uint8_t wire[1u << 20];
static size_t wire_n;

// ---- random numbers ----
static struct {
	uint32_t next[8]; // what to hand out, then a count
	unsigned n, at, count;
	bool later;
	struct bh_crypto_req *held;
} Rnd;

static void rnd_finish(struct bh_crypto_req *r)
{
	for (unsigned i = 0; i + 4 <= r->len && i + 4 <= sizeof r->out; i += 4) {
		uint32_t v = Rnd.at < Rnd.n ? Rnd.next[Rnd.at++] : ++Rnd.count * 7919u;
		r->out[i] = (uint8_t)(v >> 24);
		r->out[i + 1] = (uint8_t)(v >> 16);
		r->out[i + 2] = (uint8_t)(v >> 8);
		r->out[i + 3] = (uint8_t)v;
	}
	r->busy = false;
	r->done(r, true);
}
static void rnd_submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	CHECK(r->op == BH_C_RANDOM && r->len >= 4 && !r->busy);
	r->busy = true;
	if (Rnd.later)
		Rnd.held = r;
	else
		rnd_finish(r);
}
static const struct bh_crypto RND = { NULL, rnd_submit };

// ---- the key store and the person ----
static struct bh_bond *kept(struct stack *s, const uint8_t addr[6])
{
	for (int i = 0; i < 2; i++)
		if ((s->kept[i].has_link_key || s->kept[i].has_ltk) && !memcmp(s->kept[i].addr, addr, 6))
			return &s->kept[i];
	return NULL;
}
static void (*on_done_hook)(struct stack *);
static void (*on_ask_hook)(struct stack *, uint16_t, enum bh_ask, uint32_t);

static void p_ask(void *ctx, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	struct stack *s = ctx;
	if (s->n_ask < ASKS)
		s->asked[s->n_ask] = (struct asked){ handle, ask, value };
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
	memset(&s->got, 0, sizeof s->got);
	if (b) {
		s->got = *b;
		struct bh_bond *k = kept(s, b->addr);
		if (!k)
			k = s->kept[0].has_link_key || s->kept[0].has_ltk ? &s->kept[1] : &s->kept[0];
		*k = *b;
	}
	if (on_done_hook)
		on_done_hook(s);
}
static const struct bh_bond *p_bond(void *ctx, const uint8_t addr[6], bool random)
{
	CHECK(!random);
	return kept(ctx, addr);
}
static uint32_t p_cod(void *ctx, const uint8_t addr[6])
{
	(void)addr;
	return ((struct stack *)ctx)->cod;
}

// ---- wiring ----
static void note_wire(const uint8_t *p, size_t len)
{
	size_t from = 0, n = 0;
	bh_hci_secret(p, len, &from, &n);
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
	if (h4[0] == BH_H4_COMMAND && s->n_sent < 512)
		s->sent[s->n_sent++] = (uint16_t)(h4[1] | h4[2] << 8);
	note_wire(h4, len);
	btsim_rx(&s->sim, h4, len, now);
	return 0;
}
static int sent(int i, uint16_t op)
{
	int n = 0;
	for (unsigned k = 0; k < S[i].n_sent; k++)
		n += S[i].sent[k] == op;
	return n;
}

static void h_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	struct stack *s = ctx;
	bh_links_cmd_done(&s->links, cookie, op, status, ret, len, now);
	bh_ssp_cmd_done(&s->ssp, cookie, op, status, ret, len, now);
}
static void h_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	struct stack *s = ctx;
	bh_links_event(&s->links, code, p, len, now);
	// Every event first comes with a wrong length: that changes nothing, sends nothing and
	// asks nobody.
	static struct bh_ssp was;
	static struct bh_hci queue;
	memcpy(&was, &s->ssp, sizeof was);
	memcpy(&queue, &s->hci, sizeof queue);
	int asks = s->n_ask, dones = s->n_done;
	if (len) {
		bh_ssp_event(&s->ssp, code, p, len - 1, now);
		bh_ssp_event(&s->ssp, code, p, len + 1, now);
	}
	CHECK(!memcmp(&was, &s->ssp, sizeof was) && !memcmp(&queue, &s->hci, sizeof queue) && s->n_ask == asks && s->n_done == dones);
	bh_ssp_event(&s->ssp, code, p, len, now);
}
static void h_state(void *ctx, enum bh_hci_state st)
{
	struct stack *s = ctx;
	bh_links_hci_state(&s->links, st, now);
	bh_ssp_hci_state(&s->ssp, st, now);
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
	s->n_down++;
	bh_l2cap_link_down(&s->l2cap, l->handle, now);
	bh_ssp_link_down(&s->ssp, l->handle, now);
}
static bool l_accept(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx, (void)addr, (void)cod;
	return true;
}
static void l_encrypted(void *ctx, const struct bh_link *l, int status)
{
	struct stack *s = ctx;
	bh_ssp_encrypted(&s->ssp, l, status, now);
}
static void l_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	struct stack *s = ctx;
	bh_l2cap_acl(&s->l2cap, l->handle, first, d, n, now);
}

// ---- the old device ----
static void old_cmd(struct stack *s, uint16_t op, const void *p, size_t n)
{
	uint8_t b[4 + 255] = { BH_H4_COMMAND, (uint8_t)op, (uint8_t)(op >> 8), (uint8_t)n };
	if (n)
		memcpy(b + 4, p, n);
	btsim_rx(&s->sim, b, 4 + n, now);
}
static void old_encrypt(struct stack *s)
{
	uint8_t p[3] = { (uint8_t)s->handle, (uint8_t)(s->handle >> 8), 1 };
	old_cmd(s, BH_OP_SET_CONNECTION_ENCRYPTION, p, 3);
}
static void old_pin_reply(struct stack *s, const uint8_t addr[6])
{
	uint8_t p[23] = { 0 };
	memcpy(p, addr, 6);
	p[6] = (uint8_t)strlen(s->old_pin);
	memcpy(p + 7, s->old_pin, p[6]);
	old_cmd(s, BH_OP_PIN_CODE_REPLY, p, sizeof p);
}
static void old_rx(struct stack *s, const uint8_t *h4, size_t len)
{
	if (h4[0] != BH_H4_EVENT || len < 3)
		return;
	const uint8_t *p = h4 + 3;
	uint8_t q[23] = { 0 };
	switch (h4[1]) {
	case BH_EV_CONNECTION_REQUEST:
		memcpy(q, p, 6);
		q[6] = 1; // stay peripheral
		old_cmd(s, BH_OP_ACCEPT_CONNECTION_REQUEST, q, 7);
		break;
	case BH_EV_CONNECTION_COMPLETE:
		if (!p[0])
			s->handle = (uint16_t)(p[1] | p[2] << 8);
		break;
	case BH_EV_DISCONNECTION_COMPLETE:
		s->handle = 0;
		s->n_down++;
		break;
	case BH_EV_LINK_KEY_REQUEST:
		memcpy(q, p, 6);
		memcpy(q + 6, s->old_key, 16);
		if (s->old_has_key)
			old_cmd(s, BH_OP_LINK_KEY_REPLY, q, 22);
		else
			old_cmd(s, BH_OP_LINK_KEY_NEGATIVE_REPLY, q, 6);
		break;
	case BH_EV_PIN_CODE_REQUEST:
		if (s->old_refuses)
			old_cmd(s, BH_OP_PIN_CODE_NEGATIVE_REPLY, p, 6);
		else if (s->old_pin[0])
			old_pin_reply(s, p);
		break; // without a PIN it says nothing
	case BH_EV_LINK_KEY_NOTIFICATION:
		memcpy(s->old_key, p + 6, 16);
		s->old_has_key = true;
		break;
	case BH_EV_AUTHENTICATION_COMPLETE:
		if (!p[0] && s->old_encrypts)
			old_encrypt(s);
		break;
	case BH_EV_ENCRYPTION_CHANGE:
		s->old_encrypted = !p[0] && p[3];
		break;
	}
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
				if (s->old) {
					old_rx(s, p, n);
				} else {
					note_wire(p, n);
					bh_hci_rx(&s->hci, p, n, now);
				}
			}
		}
		if (did)
			continue;
		uint64_t next = UINT64_MAX;
		for (int i = 0; i < STACKS; i++) {
			struct stack *s = &S[i];
			sooner(&next, btsim_next(&s->sim));
			if (s->old)
				continue;
			sooner(&next, bh_hci_next(&s->hci));
			sooner(&next, bh_links_next(&s->links));
			sooner(&next, bh_ssp_next(&s->ssp));
			sooner(&next, bh_l2cap_next(&s->l2cap));
		}
		if (next > end)
			break;
		if (next > now)
			now = next;
		for (int i = 0; i < STACKS; i++) {
			struct stack *s = &S[i];
			btsim_tick(&s->sim, now);
			if (s->old)
				continue;
			bh_hci_tick(&s->hci, now);
			bh_links_tick(&s->links, now);
			bh_ssp_tick(&s->ssp, now);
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
static bool OLD_B;

static const uint8_t *addr(int i) { return S[i].sim.cfg.addr; }

static void fresh(void)
{
	memset(CFG, 0, sizeof CFG);
	OLD_B = false;
	memset(&Rnd, 0, sizeof Rnd);
	on_done_hook = NULL;
	on_ask_hook = NULL;
}
static void boot(void)
{
	memset(S, 0, sizeof S);
	wire_n = 0;
	btsim_air_init(&air);
	for (int i = 0; i < STACKS; i++) {
		struct stack *s = &S[i];
		memcpy(CFG[i].addr, (const uint8_t[]){ (uint8_t)(1 + i), 0x11, 0x22, 0x33, 0x44, 0x02 }, 6);
		btsim_init(&s->sim, &CFG[i], to_host, s);
		btsim_air_join(&air, &s->sim);
		if (i == B && OLD_B) {
			s->old = s->old_encrypts = true;
			static const uint8_t all[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F };
			old_cmd(s, BH_OP_SET_EVENT_MASK, all, 8);
			old_cmd(s, BH_OP_WRITE_SCAN_ENABLE, (const uint8_t[]){ 3 }, 1);
			continue;
		}
		const struct bh_hci_io hio = { .ctx = s, .send = to_controller, .cmd_done = h_done, .event = h_event,
					       .state = h_state, .acl_rx = h_acl };
		const struct bh_link_io lio = { .ctx = s, .up = l_up, .down = l_down, .accept = l_accept,
						.encrypted = l_encrypted, .acl = l_acl };
		const struct bh_pair_io pio = { .ctx = s, .ask = p_ask, .done = p_done, .bond = p_bond, .cod = p_cod };
		bh_hci_init(&s->hci, &hio);
		bh_links_init(&s->links, &s->hci, &lio);
		bh_ssp_init(&s->ssp, &s->links, &pio, &RND);
		bh_l2cap_init(&s->l2cap, &s->hci, &s->links);
		bh_hci_link(&s->hci, true, now);
	}
	settle();
	for (int i = 0; i < STACKS; i++)
		if (!S[i].old) {
			CHECK(S[i].hci.state == BH_HCI_READY);
			CHECK(bh_link_connectable(&S[i].links, true, true) == 0);
		}
	settle();
}
static void connect(void)
{
	CHECK(bh_link_connect(&S[A].links, BH_CLASSIC, addr(B), false, now) == 0);
	settle();
	CHECK(S[A].handle && S[B].handle);
}
static void setup(void)
{
	boot();
	connect();
}
static void old_setup(void)
{
	OLD_B = true;
	setup();
}
static void drop_link(void)
{
	if (S[A].handle)
		CHECK(bh_link_disconnect(&S[A].links, S[A].handle, BH_ST_REMOTE_USER_TERMINATED, now) == 0);
	settle();
	CHECK(!S[A].handle && !S[B].handle);
}
static void reconnect(void)
{
	drop_link();
	connect();
	for (int i = 0; i < STACKS; i++)
		S[i].n_ask = S[i].n_done = 0;
}

static int pair(int i, enum bh_io_cap cap) { return bh_ssp_pair(&S[i].ssp, S[i].handle, cap, now); }
static int secure(int i) { return bh_ssp_secure(&S[i].ssp, S[i].handle, now); }
static void pairable(int i, enum bh_io_cap cap) { bh_ssp_pairable(&S[i].ssp, true, cap); }
static int say(int i, bool yes, uint32_t passkey)
{
	return bh_ssp_answer(&S[i].ssp, S[i].handle, yes, passkey, now);
}
static int type_pin(int i, const char *pin)
{
	return bh_ssp_answer_pin(&S[i].ssp, S[i].handle, pin, strlen(pin), now);
}
static bool asked(int i, enum bh_ask ask) { return S[i].n_ask == 1 && S[i].asked[0].ask == ask; }
static bool done_with(int i, enum bh_pair_result r) { return S[i].n_done == 1 && S[i].result == r; }
static bool encrypted(int i)
{
	const struct bh_link *l = bh_link_find(&S[i].links, S[i].handle);
	return l && l->encrypted;
}
static bool same_key(void)
{
	return S[A].got.has_link_key && S[B].got.has_link_key &&
	       bh_equal_ct(S[A].got.link_key, S[B].got.link_key, 16) && S[A].got.link_key_type == S[B].got.link_key_type;
}
static void keep(int i, uint8_t type, uint8_t fill)
{
	struct bh_bond *b = &S[i].kept[0];
	memset(b, 0, sizeof *b);
	memcpy(b->addr, addr(!i), 6);
	b->has_link_key = true;
	memset(b->link_key, fill, 16);
	b->link_key_type = type;
	b->sc = type == 7 || type == 8;
	b->authenticated = type == 5 || type == 8;
}
static bool unchanged(int i, const struct bh_bond *was) { return !memcmp(&S[i].kept[0], was, sizeof *was); }

// A pairing that works, both people saying yes where asked.
static void paired(enum bh_io_cap a, enum bh_io_cap b)
{
	pairable(B, b);
	CHECK(pair(A, a) == 0);
	settle();
	if (S[A].n_ask)
		CHECK(say(A, true, 0) == 0);
	if (S[B].n_ask)
		CHECK(say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
}

// ---- Simple Pairing: every association model in both directions ----
static void t_models(bool sc_a, bool sc_b)
{
	for (int a = BH_IO_DISPLAY_ONLY; a <= BH_IO_NONE; a++)
		for (int b = BH_IO_DISPLAY_ONLY; b <= BH_IO_NONE; b++) {
			bool ka = a == BH_IO_KEYBOARD_ONLY, kb = b == BH_IO_KEYBOARD_ONLY;
			bool passkey = (ka || kb) && a != BH_IO_NONE && b != BH_IO_NONE;
			bool compare = a == BH_IO_DISPLAY_YESNO && b == BH_IO_DISPLAY_YESNO;
			fresh();
			CFG[A].no_sc = !sc_a;
			CFG[B].no_sc = !sc_b;
			setup();
			pairable(B, (enum bh_io_cap)b);
			CHECK(pair(A, (enum bh_io_cap)a) == 0);
			settle();
			if (passkey && ka && kb) {
				CHECK(asked(A, BH_ASK_TYPE_PASSKEY) && asked(B, BH_ASK_TYPE_PASSKEY));
				CHECK(say(B, true, 123456) == 0 && say(A, true, 123456) == 0);
			} else if (passkey) {
				int k = ka ? A : B;
				CHECK(asked(k, BH_ASK_TYPE_PASSKEY) && asked(!k, BH_SHOW_PASSKEY));
				CHECK(say(!k, true, 0) == -BH_E_INVAL); // nothing to say to a number shown
				CHECK(say(k, true, S[!k].asked[0].value) == 0);
			} else if (compare) {
				CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
				CHECK(S[A].asked[0].value == S[B].asked[0].value);
				CHECK(say(A, true, 0) == 0);
				settle();
				CHECK(S[A].n_done == 0); // not before the other one has answered
				CHECK(say(B, true, 0) == 0);
			} else { // just works: nothing here, a person there
				CHECK(S[A].n_ask == 0 && asked(B, BH_ASK_ALLOW));
				settle();
				CHECK(S[A].n_done == 0 && S[B].n_done == 0); // never accepted by itself
				CHECK(say(B, true, 0) == 0);
			}
			finish();
			CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
			CHECK(encrypted(A) && encrypted(B) && same_key());
			CHECK(S[A].got.authenticated == (passkey || compare) && S[B].got.authenticated == (passkey || compare));
			bool sc = sc_a && sc_b;
			CHECK(S[A].got.sc == sc && S[B].got.sc == sc);
			CHECK(S[A].got.link_key_type == (passkey || compare ? (sc ? 8 : 5) : (sc ? 7 : 4)));
			CHECK(!S[A].got.random && !S[A].got.has_ltk && !memcmp(S[A].got.addr, addr(B), 6));
			CHECK(bh_link_find(&S[A].links, S[A].handle)->aes_ccm == sc);
			CHECK(!on_wire(S[A].got.link_key, 16));
		}
}

static void t_keyboard_display(void) // DisplayYesNo on a classic link
{
	fresh();
	setup();
	pairable(B, BH_IO_KEYBOARD_DISPLAY);
	CHECK(pair(A, BH_IO_KEYBOARD_DISPLAY) == 0);
	settle();
	CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
}

static void t_refusals(void)
{
	struct bh_bond was;
	// not pairable: refused without a question or a word
	for (int a = BH_IO_DISPLAY_YESNO; a <= BH_IO_NONE; a++) {
		fresh();
		setup();
		keep(B, 5, 0x5A);
		was = S[B].kept[0];
		CHECK(pair(A, (enum bh_io_cap)a) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask == 0 && S[B].n_done == 0 && unchanged(B, &was));
		CHECK(!encrypted(A));
	}
	// pairable was switched off again
	fresh();
	setup();
	pairable(B, BH_IO_NONE);
	bh_ssp_pairable(&S[B].ssp, false, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && S[B].n_ask == 0);
	// the person says no: to just works, to a number to compare, to typing one
	for (int model = 0; model < 3; model++) {
		fresh();
		setup();
		keep(B, 4, 0x5A);
		was = S[B].kept[0];
		enum bh_io_cap a = model == 0 ? BH_IO_NONE : BH_IO_DISPLAY_YESNO;
		pairable(B, model == 2 ? BH_IO_KEYBOARD_ONLY : BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, a) == 0);
		settle();
		if (model == 2)
			CHECK(asked(B, BH_ASK_TYPE_PASSKEY));
		CHECK(say(B, false, 0) == 0);
		CHECK(done_with(B, BH_PAIR_REFUSED_HERE)); // at once
		CHECK(say(B, true, 0) == -BH_E_NOENT);
		finish();
		CHECK(S[B].n_done == 1 && done_with(A, BH_PAIR_REFUSED_THERE) && unchanged(B, &was));
		CHECK(!encrypted(A) && !S[A].had_bond);
	}
	// the one who started says no
	fresh();
	setup();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(say(A, false, 0) == 0 && done_with(A, BH_PAIR_REFUSED_HERE));
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == -BH_E_AGAIN); // the controller is not done with it
	finish();
	CHECK(done_with(B, BH_PAIR_REFUSED_THERE) && S[A].n_done == 1);
	// and a second attempt works
	S[A].n_ask = S[A].n_done = S[B].n_ask = S[B].n_done = 0;
	if (!S[A].handle)
		connect();
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(say(A, true, 0) == 0 && say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK));
}

// ---- authenticating with a stored key ----
static void t_secure(void)
{
	fresh();
	setup();
	CHECK(secure(A) == -BH_E_NOENT); // nothing kept
	paired(BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
	CHECK(secure(A) == -BH_E_EXIST && pair(A, BH_IO_NONE) == -BH_E_EXIST);
	struct bh_bond was = S[A].kept[0];
	for (int from = A; from <= B; from++) { // either side, whoever called
		reconnect();
		bh_ssp_pairable(&S[B].ssp, false, BH_IO_NONE);
		S[A].n_sent = S[B].n_sent = 0;
		CHECK(secure(from) == 0);
		CHECK(secure(from) == -BH_E_AGAIN && pair(from, BH_IO_NONE) == -BH_E_AGAIN);
		finish();
		CHECK(done_with(from, BH_PAIR_OK) && S[!from].n_done == 0 && S[A].n_ask + S[B].n_ask == 0);
		CHECK(encrypted(A) && encrypted(B) && S[from].had_bond);
		CHECK(sent(A, BH_OP_IO_CAPABILITY_REPLY) + sent(B, BH_OP_IO_CAPABILITY_REPLY) == 0);
		CHECK(!on_wire(was.link_key, 16));
		CHECK(unchanged(A, &was));
	}
	// both at once
	reconnect();
	CHECK(secure(A) == 0 && secure(B) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && encrypted(A) && encrypted(B));
	// the device has forgotten us: said, the bond stays, no pairing starts by itself
	for (int pairable_too = 0; pairable_too < 2; pairable_too++) {
		reconnect();
		memset(S[B].kept, 0, sizeof S[B].kept);
		bh_ssp_pairable(&S[B].ssp, pairable_too, BH_IO_NONE);
		was = S[A].kept[0];
		S[A].n_sent = S[B].n_sent = 0;
		CHECK(secure(A) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_NO_KEY_THERE) && !S[A].had_bond && unchanged(A, &was));
		CHECK(sent(A, BH_OP_IO_CAPABILITY_REPLY) == 0 && sent(B, BH_OP_IO_CAPABILITY_REPLY) == 0);
		CHECK(S[B].n_ask == 0 && S[B].n_done == 0 && !S[A].handle);
	}
	// it has another key
	fresh();
	setup();
	keep(A, 8, 0x11);
	keep(B, 8, 0x22);
	was = S[A].kept[0];
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_NO_KEY_THERE) && unchanged(A, &was));
	// a debug key is never used, also when stored
	fresh();
	setup();
	keep(A, 3, 0x11);
	CHECK(secure(A) == -BH_E_NOENT);
	keep(B, 3, 0x11);
	keep(A, 8, 0x11);
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_NO_KEY_THERE) && sent(B, BH_OP_LINK_KEY_REPLY) == 0);
}

// ---- nothing weaker than it was ----
static void t_downgrade(void)
{
	struct bh_bond was;
	// bonded with Secure Connections, now offered without
	fresh();
	CFG[B].no_sc = true;
	setup();
	keep(A, 8, 0x33);
	keep(B, 5, 0x33);
	was = S[A].kept[0];
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK) && unchanged(A, &was) && !S[A].handle);
	connect();
	S[A].n_ask = S[A].n_done = 0;
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(say(A, true, 0) == 0 && say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK) && !S[A].had_bond && unchanged(A, &was) && !S[A].handle);
	// the same when the device is the one that calls for it
	fresh();
	CFG[B].no_sc = true;
	setup();
	keep(A, 7, 0x33);
	keep(B, 4, 0x33);
	CHECK(secure(B) == 0);
	finish();
	CHECK(!S[A].handle && S[A].n_done == 0 && S[B].n_done == 1);
	// protected against someone in the middle, now not
	fresh();
	setup();
	keep(A, 8, 0x44);
	was = S[A].kept[0];
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK) && unchanged(A, &was) && !S[A].handle);
	// an LE bond made with Secure Connections counts too
	fresh();
	CFG[B].no_sc = true;
	setup();
	S[A].kept[0] = (struct bh_bond){ .has_ltk = true, .sc = true };
	memcpy(S[A].kept[0].addr, addr(B), 6);
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK));
	// as good as before, or better: taken
	fresh();
	setup();
	keep(A, 7, 0x44);
	paired(BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
	CHECK(S[A].got.link_key_type == 8 && S[A].kept[0].link_key[0] == S[A].got.link_key[0]);
	reconnect();
	paired(BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
}

static void t_bad_keys(void)
{
	static const struct {
		uint8_t type, size;
		enum bh_pair_result want;
	} k[] = {
		{ 0x03, 0, BH_PAIR_WEAK },   // the debug key
		{ 0x06, 0, BH_PAIR_FAILED }, // a changed key, which nobody asked for
		{ 0x01, 0, BH_PAIR_FAILED }, // a unit key
		{ 0x09, 0, BH_PAIR_FAILED }, // no such type
		{ 0, 7, BH_PAIR_WEAK },      // 16 byte keys only
		{ 0, 15, BH_PAIR_WEAK },
	};
	for (unsigned i = 0; i < sizeof k / sizeof k[0]; i++) {
		fresh();
		CFG[B].key_type = k[i].type;
		CFG[B].key_size = k[i].size;
		setup();
		keep(A, 4, 0x55);
		struct bh_bond was = S[A].kept[0];
		pairable(B, BH_IO_NONE);
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		CHECK(say(B, true, 0) == 0);
		finish();
		CHECK(done_with(A, k[i].want) && !S[A].had_bond && unchanged(A, &was) && !S[A].handle);
		CHECK(S[B].result != BH_PAIR_OK && !S[B].had_bond);
	}
}

// ---- when something stops ----
static void t_silence(void)
{
	// nobody answers the question
	fresh();
	setup();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
	run_for(29 * SEC);
	CHECK(S[A].n_done == 0 && S[B].n_done == 0);
	run_for(2 * SEC);
	CHECK(done_with(A, BH_PAIR_TIMEOUT) && done_with(B, BH_PAIR_TIMEOUT));
	CHECK(say(A, true, 0) == -BH_E_NOENT);
	finish();
	CHECK(S[A].n_done == 1 && S[B].n_done == 1 && !S[A].handle && !S[B].handle);
	connect();
	S[A].n_ask = S[A].n_done = S[B].n_ask = S[B].n_done = 0;
	paired(BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO); // a second attempt works
	// the device goes out of range while we ask, or while we wait
	for (int answered = 0; answered < 2; answered++) {
		fresh();
		setup();
		pairable(B, BH_IO_DISPLAY_YESNO);
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		btsim_air_cut(&air, &S[A].sim, &S[B].sim);
		if (answered)
			CHECK(say(A, true, 0) == 0);
		run_for(31 * SEC);
		CHECK(S[A].n_done == 1 && (S[A].result == BH_PAIR_LOST || S[A].result == BH_PAIR_TIMEOUT));
		CHECK(!S[A].had_bond && !S[A].handle);
	}
}

static void t_link_gone(void)
{
	fresh();
	setup();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	uint16_t h = S[A].handle;
	CHECK(bh_link_disconnect(&S[A].links, h, BH_ST_REMOTE_USER_TERMINATED, now) == 0);
	settle();
	CHECK(done_with(A, BH_PAIR_LOST) && done_with(B, BH_PAIR_LOST));
	CHECK(bh_ssp_answer(&S[A].ssp, h, true, 0, now) == -BH_E_NOENT);
	CHECK(bh_ssp_pair(&S[A].ssp, h, BH_IO_NONE, now) == -BH_E_NOENT && bh_ssp_secure(&S[A].ssp, h, now) == -BH_E_NOENT);
	finish();
	CHECK(S[A].n_done == 1 && S[B].n_done == 1);
	// our controller is switched off
	fresh();
	setup();
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	bh_hci_block(&S[A].hci, true, now);
	finish();
	CHECK(done_with(A, BH_PAIR_LOST));
	CHECK(bh_ssp_pair(&S[A].ssp, h, BH_IO_NONE, now) == -BH_E_NODEV);
	// cancelled
	fresh();
	setup();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(bh_ssp_cancel(&S[A].ssp, S[A].handle, now) == -BH_E_NOENT);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(bh_ssp_cancel(&S[A].ssp, S[A].handle, now) == 0 && done_with(A, BH_PAIR_REFUSED_HERE));
	CHECK(bh_ssp_cancel(&S[A].ssp, S[A].handle, now) == -BH_E_NOENT);
	finish();
	CHECK(S[A].n_done == 1 && !S[A].handle && S[B].n_done == 1);
}

static void t_both_at_once(void)
{
	for (int round = 0; round < 2; round++) {
		enum bh_io_cap cap = round ? BH_IO_NONE : BH_IO_DISPLAY_YESNO;
		fresh();
		setup(); // neither is pairable: both were asked to
		CHECK(pair(A, cap) == 0 && pair(B, cap) == 0);
		CHECK(pair(A, cap) == -BH_E_AGAIN && secure(A) != 0);
		settle();
		if (!round) {
			CHECK(asked(A, BH_ASK_COMPARE) && asked(B, BH_ASK_COMPARE));
			CHECK(say(A, true, 0) == 0 && say(B, true, 0) == 0);
		} else {
			CHECK(S[A].n_ask == 0 && S[B].n_ask == 0);
		}
		finish();
		CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && same_key() && encrypted(A) && encrypted(B));
	}
	// we ask to pair just after the other side has begun: the one pairing is ours too
	fresh();
	setup();
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(pair(B, BH_IO_DISPLAY_YESNO) == 0);
	CHECK(say(A, true, 0) == 0 && say(B, true, 0) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && S[B].n_ask == 1);
}

// ---- callbacks that call back ----
static void answer_at_once(struct stack *s, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	(void)value;
	if (ask == BH_ASK_COMPARE || ask == BH_ASK_ALLOW)
		CHECK(bh_ssp_answer(&s->ssp, handle, true, 0, now) == 0);
}
static int again;
static void secure_again(struct stack *s)
{
	if (s != &S[A])
		return;
	// called from done(): a defined answer, not a crash
	again = bh_ssp_secure(&s->ssp, s->handle, now);
}
static void t_reentry(void)
{
	fresh();
	setup();
	on_ask_hook = answer_at_once;
	on_done_hook = secure_again;
	again = 1;
	pairable(B, BH_IO_DISPLAY_YESNO);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && done_with(B, BH_PAIR_OK) && again == -BH_E_EXIST);
}

// ---- devices that only have a PIN ----
#define PIN "7391x!"

static void t_pin_outgoing(void)
{
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(asked(A, BH_ASK_TYPE_PIN));
	CHECK(say(A, true, 0) == -BH_E_INVAL);
	CHECK(type_pin(A, PIN) == 0 && type_pin(A, PIN) == -BH_E_NOENT);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && !S[A].got.authenticated && !S[A].got.sc && S[A].got.link_key_type == 0);
	CHECK(encrypted(A) && S[B].old_encrypted && !memcmp(S[A].got.link_key, S[B].old_key, 16));
	CHECK(!on_wire(PIN, strlen(PIN)) && !on_wire(S[A].got.link_key, 16));
	// and again with the stored key, PIN pairing switched off or not
	reconnect();
	bh_ssp_allow_pin(&S[A].ssp, false);
	CHECK(secure(A) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && S[A].n_ask == 0 && encrypted(A));
}

static void t_pin_lengths(void)
{
	static const char *const good[] = { "1", "0123456789abcdef" };
	for (int i = 0; i < 2; i++) {
		fresh();
		old_setup();
		strcpy(S[B].old_pin, good[i]);
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		S[A].n_sent = 0;
		CHECK(type_pin(A, "") == -BH_E_INVAL && type_pin(A, "0123456789abcdefg") == -BH_E_INVAL);
		CHECK(bh_ssp_answer_pin(&S[A].ssp, S[A].handle, NULL, 4, now) == -BH_E_INVAL);
		CHECK(sent(A, BH_OP_PIN_CODE_REPLY) == 0 && S[A].n_done == 0); // still asking
		CHECK(type_pin(A, good[i]) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_OK));
	}
}

static void t_pin_wrong_or_refused(void)
{
	fresh();
	old_setup();
	keep(A, 0, 0x66);
	struct bh_bond was = S[A].kept[0];
	strcpy(S[B].old_pin, PIN);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(type_pin(A, "0000") == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE) && unchanged(A, &was) && !S[A].handle);
	// the device will not
	fresh();
	old_setup();
	S[B].old_refuses = true;
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(type_pin(A, PIN) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_REFUSED_THERE));
	// we will not
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(say(A, false, 0) == 0 && done_with(A, BH_PAIR_REFUSED_HERE));
	finish();
	CHECK(S[A].n_done == 1 && sent(A, BH_OP_PIN_CODE_NEGATIVE_REPLY) == 1 && !S[B].old_has_key);
	// the person never types it
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	CHECK(pair(A, BH_IO_NONE) == 0);
	run_for(31 * SEC);
	CHECK(done_with(A, BH_PAIR_TIMEOUT) && !S[A].handle);
	CHECK(type_pin(A, PIN) == -BH_E_NOENT);
	// the device never answers
	fresh();
	old_setup();
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(type_pin(A, PIN) == 0);
	run_for(31 * SEC);
	CHECK(done_with(A, BH_PAIR_TIMEOUT) && !S[A].handle);
}

static void t_pin_incoming(void)
{
	for (int encrypts = 0; encrypts < 2; encrypts++) {
		fresh();
		old_setup();
		S[B].old_encrypts = encrypts;
		strcpy(S[B].old_pin, PIN);
		pairable(A, BH_IO_NONE);
		old_cmd(&S[B], BH_OP_AUTHENTICATION_REQUESTED, (const uint8_t[]){ (uint8_t)S[B].handle, (uint8_t)(S[B].handle >> 8) }, 2);
		settle();
		CHECK(asked(A, BH_ASK_TYPE_PIN)); // a person, always
		CHECK(type_pin(A, PIN) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_OK) && !S[A].got.authenticated && encrypted(A) && S[B].old_encrypted);
		CHECK(!memcmp(S[A].got.link_key, S[B].old_key, 16));
	}
	// not pairable
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	old_cmd(&S[B], BH_OP_AUTHENTICATION_REQUESTED, (const uint8_t[]){ (uint8_t)S[B].handle, (uint8_t)(S[B].handle >> 8) }, 2);
	finish();
	CHECK(S[A].n_ask == 0 && S[A].n_done == 0 && !S[B].old_has_key);
	CHECK(sent(A, BH_OP_PIN_CODE_NEGATIVE_REPLY) == 1 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
	// switched off
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	pairable(A, BH_IO_NONE);
	bh_ssp_allow_pin(&S[A].ssp, false);
	old_cmd(&S[B], BH_OP_AUTHENTICATION_REQUESTED, (const uint8_t[]){ (uint8_t)S[B].handle, (uint8_t)(S[B].handle >> 8) }, 2);
	finish();
	CHECK(done_with(A, BH_PAIR_PIN_OFF) && S[A].n_ask == 0 && !S[B].old_has_key);
}

static void t_pin_never_instead(void)
{
	// switched off
	fresh();
	old_setup();
	strcpy(S[B].old_pin, PIN);
	bh_ssp_allow_pin(&S[A].ssp, false);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_PIN_OFF) && S[A].n_ask == 0 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
	// a device that has Simple Pairing and asks for a PIN
	fresh();
	CFG[B].legacy_pin = true;
	setup();
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK) && S[A].n_ask == 0 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
	// one that was bonded with something better
	static const uint8_t types[] = { 4, 5, 7, 8 };
	for (unsigned i = 0; i < 5; i++) {
		fresh();
		old_setup();
		strcpy(S[B].old_pin, PIN);
		if (i < 4) {
			keep(A, types[i], 0x77);
		} else { // over Low Energy
			S[A].kept[0] = (struct bh_bond){ .has_ltk = true };
			memcpy(S[A].kept[0].addr, addr(B), 6);
		}
		struct bh_bond was = S[A].kept[0];
		CHECK(pair(A, BH_IO_NONE) == 0);
		finish();
		CHECK(done_with(A, BH_PAIR_WEAK) && S[A].n_ask == 0 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
		CHECK(unchanged(A, &was));
	}
}

static void t_without_simple_pairing(void) // our controller has none
{
	fresh();
	CFG[A].no_ssp = true;
	old_setup();
	CHECK(!S[A].hci.ssp);
	strcpy(S[B].old_pin, PIN);
	CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
	settle();
	CHECK(type_pin(A, PIN) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && S[A].got.link_key_type == 0);
	// and the device can do better than we can
	fresh();
	CFG[A].no_ssp = true;
	setup();
	pairable(B, BH_IO_NONE);
	CHECK(pair(A, BH_IO_NONE) == 0);
	finish();
	CHECK(done_with(A, BH_PAIR_WEAK) && S[A].n_ask == 0 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
}

static void t_keyboard_pin(void)
{
	for (int later = 0; later < 2; later++) {
		fresh();
		old_setup();
		S[A].cod = KEYBOARD_COD;
		// 2^32 - 1 is beyond the last full million and is not taken
		Rnd.next[0] = 0xFFFFFFFF;
		Rnd.next[1] = 4294000000u;
		Rnd.next[2] = 1000042;
		Rnd.n = 3;
		Rnd.later = later;
		CHECK(pair(A, BH_IO_DISPLAY_YESNO) == 0);
		settle();
		if (later) {
			CHECK(S[A].n_ask == 0 && Rnd.held);
			rnd_finish(Rnd.held);
		}
		CHECK(asked(A, BH_SHOW_PIN) && S[A].asked[0].value == 42);
		CHECK(type_pin(A, PIN) == -BH_E_NOENT && say(A, true, 0) == -BH_E_INVAL);
		// the keyboard: the person types the six digits
		strcpy(S[B].old_pin, "000042");
		old_pin_reply(&S[B], addr(A));
		finish();
		CHECK(done_with(A, BH_PAIR_OK) && !S[A].got.authenticated && encrypted(A));
		CHECK(!on_wire("000042", 6));
	}
	// the largest number that counts, and every one of the first draw refused
	fresh();
	old_setup();
	S[A].cod = KEYBOARD_COD | 0x40u << 1; // also a pointing device: a keyboard still
	for (int i = 0; i < 4; i++)
		Rnd.next[i] = 0xFFFFFFFF;
	Rnd.next[4] = 4293999999u;
	Rnd.n = 5;
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(asked(A, BH_SHOW_PIN) && S[A].asked[0].value == 999999);
	// the person gives up
	CHECK(say(A, false, 0) == 0 && done_with(A, BH_PAIR_REFUSED_HERE));
	// other classes are asked for the PIN instead: a mouse, a headset
	static const uint32_t cods[] = { 0x002580, 0x240404, 0 };
	for (int i = 0; i < 3; i++) {
		fresh();
		old_setup();
		S[A].cod = cods[i];
		CHECK(pair(A, BH_IO_NONE) == 0);
		settle();
		CHECK(asked(A, BH_ASK_TYPE_PIN));
	}
	// a keyboard that calls us
	fresh();
	old_setup();
	S[A].cod = KEYBOARD_COD;
	pairable(A, BH_IO_NONE);
	Rnd.next[0] = 31337;
	Rnd.n = 1;
	// The one who starts is asked for its PIN first: the keyboard has typed nothing
	// until the person is shown the number, which here it is to know beforehand.
	strcpy(S[B].old_pin, "031337");
	old_cmd(&S[B], BH_OP_AUTHENTICATION_REQUESTED, (const uint8_t[]){ (uint8_t)S[B].handle, (uint8_t)(S[B].handle >> 8) }, 2);
	settle();
	CHECK(asked(A, BH_SHOW_PIN) && S[A].asked[0].value == 31337);
	finish();
	CHECK(done_with(A, BH_PAIR_OK) && encrypted(A));
	// the link goes while the number is being made: nothing is sent or shown
	fresh();
	old_setup();
	S[A].cod = KEYBOARD_COD;
	Rnd.later = true;
	CHECK(pair(A, BH_IO_NONE) == 0);
	settle();
	CHECK(Rnd.held != NULL);
	drop_link();
	CHECK(done_with(A, BH_PAIR_LOST));
	rnd_finish(Rnd.held);
	CHECK(S[A].n_ask == 0 && S[A].n_done == 1 && sent(A, BH_OP_PIN_CODE_REPLY) == 0);
}

// ---- the whole stack: nothing on a channel that wants encryption before there is any ----
static struct {
	int ch, opened, closed, reason;
	char got[64];
	size_t n;
} Ch[STACKS];
static void c_open(void *arg, int ch, uint16_t mtu)
{
	int i = (int)(intptr_t)arg;
	(void)mtu;
	Ch[i].ch = ch;
	Ch[i].opened++;
}
static void c_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	int i = (int)(intptr_t)arg;
	CHECK(ch == Ch[i].ch && n < sizeof Ch[i].got);
	memcpy(Ch[i].got, d, n < sizeof Ch[i].got ? n : 0);
	Ch[i].n = n;
}
static void c_closed(void *arg, int ch, int reason)
{
	int i = (int)(intptr_t)arg;
	(void)ch;
	Ch[i].closed++;
	Ch[i].reason = reason;
}
static const struct bh_chan_ops OPS = { c_open, c_rx, c_closed, NULL };
#define PSM 0x1001

static void t_whole_stack(void)
{
	fresh();
	boot();
	memset(Ch, 0, sizeof Ch);
	CHECK(bh_l2cap_listen(&S[B].l2cap, PSM, true, &OPS, (void *)(intptr_t)B) == 0);
	connect();
	// before pairing: our side does not ask, and a peer that asks anyway is refused
	CHECK(bh_l2cap_connect(&S[A].l2cap, S[A].handle, PSM, &OPS, (void *)(intptr_t)A) == -BH_E_INVAL);
	static const uint8_t request[] = { 8, 0, 1, 0, 0x02, 7, 4, 0, 0x01, 0x10, 0x40, 0 }; // Vol 3 Part A 4.2
	CHECK(bh_hci_acl_send(&S[A].hci, S[A].handle, request, sizeof request) == 0);
	settle();
	CHECK(Ch[B].opened == 0 && S[B].l2cap.chan[0].state == 0);
	// paired and encrypted
	paired(BH_IO_DISPLAY_YESNO, BH_IO_DISPLAY_YESNO);
	CHECK(bh_l2cap_connect(&S[A].l2cap, S[A].handle, PSM, &OPS, (void *)(intptr_t)A) > 0);
	settle();
	CHECK(Ch[A].opened == 1 && Ch[B].opened == 1 && !Ch[A].closed);
	CHECK(bh_l2cap_send(&S[A].l2cap, Ch[A].ch, "to the device", 13) == 0);
	CHECK(bh_l2cap_send(&S[B].l2cap, Ch[B].ch, "and back", 8) == 0);
	settle();
	CHECK(Ch[B].n == 13 && !memcmp(Ch[B].got, "to the device", 13));
	CHECK(Ch[A].n == 8 && !memcmp(Ch[A].got, "and back", 8));
	// bonded: authenticate, and it opens again
	reconnect();
	CHECK(bh_l2cap_connect(&S[A].l2cap, S[A].handle, PSM, &OPS, (void *)(intptr_t)A) == -BH_E_INVAL);
	CHECK(secure(A) == 0);
	finish();
	memset(Ch, 0, sizeof Ch);
	CHECK(bh_l2cap_connect(&S[A].l2cap, S[A].handle, PSM, &OPS, (void *)(intptr_t)A) > 0);
	settle();
	CHECK(Ch[A].opened == 1 && Ch[B].opened == 1);
}

int main(void)
{
	t_models(true, true);
	t_models(true, false);
	t_models(false, false);
	t_keyboard_display();
	t_refusals();
	t_secure();
	t_downgrade();
	t_bad_keys();
	t_silence();
	t_link_gone();
	t_both_at_once();
	t_reentry();
	t_pin_outgoing();
	t_pin_lengths();
	t_pin_wrong_or_refused();
	t_pin_incoming();
	t_pin_never_instead();
	t_without_simple_pairing();
	t_keyboard_pin();
	t_whole_stack();
	return check_done();
}
