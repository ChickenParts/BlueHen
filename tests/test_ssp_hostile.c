// Classic pairing against a controller, or a device behind it, that does what it likes:
// events for nobody, twice, in an impossible order, cut short, after the link has gone,
// commands that fail, and a transport that breaks in the middle of an answer. The rig's
// controller reports no Simple Pairing of its own, which pairing does not depend on.
#include "check.h"
#include "core/secret.h"
#include "core/ssp.h"
#include "l2cap_rig.h"

#define H1 0x21
static struct bh_ssp P;
static const uint8_t ADDR[6] = { H1, 2, 3, 4, 5, 6 };

static struct {
	int asks, dones;
	enum bh_ask ask;
	enum bh_pair_result result;
	bool had_bond;
	struct bh_bond got, kept;
} T;

static void t_ask(void *ctx, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	(void)ctx, (void)value;
	CHECK(handle == H1);
	T.asks++;
	T.ask = ask;
}
static void t_done(void *ctx, uint16_t handle, enum bh_pair_result r, const struct bh_bond *b)
{
	(void)ctx;
	CHECK(handle == H1);
	T.dones++;
	T.result = r;
	T.had_bond = b != NULL;
	if (b)
		T.got = *b;
}
static const struct bh_bond *t_bond(void *ctx, const uint8_t addr[6], bool random)
{
	(void)ctx, (void)random;
	return (T.kept.has_link_key || T.kept.has_ltk) && !memcmp(addr, T.kept.addr, 6) ? &T.kept : NULL;
}
// Random numbers that come when the test says, or not at all.
static struct bh_crypto_req *held[4];
static int n_held;
static void random_later(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	CHECK(!r->busy && n_held < 4);
	r->busy = true;
	held[n_held++] = r;
}
static const struct bh_crypto RANDOM = { NULL, random_later };
static void random_arrives(int i, bool ok)
{
	struct bh_crypto_req *r = held[i];
	memset(r->out, 0, sizeof r->out);
	r->busy = false;
	r->done(r, ok);
}
static uint32_t t_cod(void *ctx, const uint8_t addr[6])
{
	(void)ctx, (void)addr;
	return 0x002540; // a keyboard
}
static bool keyboards; // whether pairing is told the class

static void x_cmd_done(uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	bh_ssp_cmd_done(&P, cookie, op, status, ret, len, g_now);
}
static void x_event(uint8_t code, const uint8_t *p, size_t len) { bh_ssp_event(&P, code, p, len, g_now); }
static void x_state(enum bh_hci_state s) { bh_ssp_hci_state(&P, s, g_now); }
static void x_down(uint16_t h) { bh_ssp_link_down(&P, h, g_now); }
static void x_encrypted(const struct bh_link *l, int status) { bh_ssp_encrypted(&P, l, status, g_now); }

static void boot(void)
{
	memset(&T, 0, sizeof T);
	n_held = 0;
	HOOK.cmd_done = x_cmd_done;
	HOOK.event = x_event;
	HOOK.state = x_state;
	HOOK.down = x_down;
	HOOK.encrypted = x_encrypted;
	const struct bh_pair_io io = { .ask = t_ask, .done = t_done, .bond = t_bond,
				       .cod = keyboards ? t_cod : NULL };
	bh_ssp_init(&P, &L, &io, &RANDOM); // before: the core reports from the first command on
	rig_boot();
}
static void up(void)
{
	boot();
	rig_classic(H1);
}
static void tick(uint64_t after)
{
	g_now += after;
	bh_hci_tick(&H, g_now);
	bh_links_tick(&L, g_now);
	bh_ssp_tick(&P, g_now);
	rig_run();
}

// How often a command went out since boot.
static int sent(uint16_t op)
{
	int n = 0;
	for (int i = 0; i < R.n_cmd && i < 64; i++)
		n += (R.cmd[i][1] | R.cmd[i][2] << 8) == op;
	return n;
}
static void forget_commands(void) { R.n_cmd = R.answered = 0; }

// ---- events, as Vol 4 Part E 7.7 lays them out ----
static void ev(uint8_t code, const uint8_t *p, size_t n)
{
	rig_event(code, p, n);
	rig_run();
}
static void ev_addr(uint8_t code) { ev(code, ADDR, 6); }
static void ev_io_rsp(uint8_t cap, uint8_t authreq)
{
	uint8_t p[9];
	memcpy(p, ADDR, 6);
	p[6] = cap;
	p[7] = 0;
	p[8] = authreq;
	ev(BH_EV_IO_CAPABILITY_RESPONSE, p, sizeof p);
}
static void ev_number(uint8_t code, uint32_t v) // confirmation request, passkey notification
{
	uint8_t p[10];
	memcpy(p, ADDR, 6);
	for (int i = 0; i < 4; i++)
		p[6 + i] = (uint8_t)(v >> 8 * i);
	ev(code, p, sizeof p);
}
static void ev_key(uint8_t type)
{
	uint8_t p[23];
	memcpy(p, ADDR, 6);
	memset(p + 6, 0x5C, 16);
	p[22] = type;
	ev(BH_EV_LINK_KEY_NOTIFICATION, p, sizeof p);
}
static void ev_auth(uint8_t status)
{
	uint8_t p[3] = { status, H1, 0 };
	ev(BH_EV_AUTHENTICATION_COMPLETE, p, sizeof p);
}
static void ev_complete(uint8_t status)
{
	uint8_t p[7] = { status };
	memcpy(p + 1, ADDR, 6);
	ev(BH_EV_SIMPLE_PAIRING_COMPLETE, p, sizeof p);
}
static void ev_features(uint8_t status, uint8_t page, uint8_t first)
{
	uint8_t p[13] = { status, H1, 0, page, 1, first };
	ev(BH_EV_REMOTE_EXTENDED_FEATURES, p, sizeof p);
}

static void pair(enum bh_io_cap cap)
{
	CHECK(bh_ssp_pair(&P, H1, cap, g_now) == 0);
	rig_run();
}
// Our pairing, as far as the number to compare.
static void to_compare(void)
{
	pair(BH_IO_DISPLAY_YESNO);
	ev_addr(BH_EV_LINK_KEY_REQUEST);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 123456);
}
static void yes(void)
{
	CHECK(bh_ssp_answer(&P, H1, true, 0, g_now) == 0);
	rig_run();
}
static void once(enum bh_pair_result r) { CHECK(T.dones == 1 && T.result == r && (T.had_bond == (r == BH_PAIR_OK))); }

// The way it should go, to show that the rig can.
static void t_straight(void)
{
	up();
	to_compare();
	CHECK(T.asks == 1 && T.ask == BH_ASK_COMPARE);
	yes();
	ev_complete(0);
	ev_key(5);
	ev_auth(0);
	CHECK(sent(BH_OP_SET_CONNECTION_ENCRYPTION) == 1 && T.dones == 0);
	rig_encrypt(H1);
	once(BH_PAIR_OK);
	CHECK(T.got.authenticated && T.got.link_key[3] == 0x5C && sent(BH_OP_LINK_KEY_NEGATIVE_REPLY) == 1);
}

static void t_nobody(void)
{
	static const uint8_t codes[] = { 0x06, 0x16, 0x17, 0x18, 0x23, 0x31, 0x32, 0x33, 0x34, 0x36, 0x3B, 0x3C };
	up();
	uint8_t stranger[32];
	memset(stranger, 0x7E, sizeof stranger);
	forget_commands();
	for (unsigned c = 0; c < sizeof codes; c++)
		for (size_t n = 0; n <= 30; n++) {
			ev(codes[c], stranger, n);
			ev(codes[c], ADDR, n < 6 ? n : 6);
		}
	CHECK(T.asks == 0 && T.dones == 0 && sent(BH_OP_AUTHENTICATION_REQUESTED) == 0);
	CHECK(sent(BH_OP_LINK_KEY_REPLY) + sent(BH_OP_PIN_CODE_REPLY) + sent(BH_OP_IO_CAPABILITY_REPLY) +
		      sent(BH_OP_USER_CONFIRMATION_REPLY) + sent(BH_OP_USER_PASSKEY_REPLY) ==
	      0);
	CHECK(!R.broken);
}

// Every request for a stranger is answered no, so that the controller does not wait.
static void t_negatives(void)
{
	up();
	forget_commands();
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	ev_addr(BH_EV_LINK_KEY_REQUEST);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 1);
	ev_addr(BH_EV_USER_PASSKEY_REQUEST);
	CHECK(sent(BH_OP_PIN_CODE_NEGATIVE_REPLY) == 1 && sent(BH_OP_LINK_KEY_NEGATIVE_REPLY) == 1);
	CHECK(sent(BH_OP_IO_CAPABILITY_NEGATIVE_REPLY) == 1 && sent(BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY) == 1);
	CHECK(sent(BH_OP_USER_PASSKEY_NEGATIVE_REPLY) == 1 && T.dones == 0 && T.asks == 0);
}

// A key nobody agreed to: not kept, and the link ends.
static void t_key_from_nowhere(void)
{
	up();
	ev_key(8);
	CHECK(T.dones == 0 && sent(BH_OP_DISCONNECT) == 1);
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) != 0 || sent(BH_OP_AUTHENTICATION_REQUESTED) == 1);
	// before the person has said anything
	up();
	to_compare();
	ev_key(5);
	once(BH_PAIR_FAILED);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && sent(BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY) == 1);
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) == -BH_E_NOENT);
	// a second one
	up();
	to_compare();
	yes();
	ev_key(5);
	ev_key(5);
	once(BH_PAIR_FAILED);
	// after the link was encrypted already
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(3, 4);
	rig_encrypt(H1);
	CHECK(T.dones == 1 && T.result == BH_PAIR_FAILED); // encrypted with what?
}

// Nothing the other side repeats keeps a pairing open.
static void t_repeats_do_not_extend(void)
{
	for (int what = 0; what < 5; what++) {
		up();
		if (what < 3)
			to_compare();
		else {
			pair(what == 3 ? BH_IO_KEYBOARD_ONLY : BH_IO_DISPLAY_ONLY);
			ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
			ev_io_rsp(what == 3 ? 1 : 2, 5);
			if (what == 3)
				ev_addr(BH_EV_USER_PASSKEY_REQUEST);
			else
				ev_number(BH_EV_USER_PASSKEY_NOTIFICATION, 1);
		}
		if (what != 4)
			yes();
		tick(20 * SEC);
		forget_commands();
		int asks = T.asks;
		if (what == 0)
			ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
		else if (what == 1)
			ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 123456);
		else if (what == 2)
			ev_io_rsp(1, 5);
		else if (what == 3)
			ev_addr(BH_EV_USER_PASSKEY_REQUEST);
		else
			ev_number(BH_EV_USER_PASSKEY_NOTIFICATION, 1);
		CHECK(T.asks == asks && R.n_cmd == 0); // not asked again, not answered again
		tick(11 * SEC);
		once(BH_PAIR_TIMEOUT);
	}
}

static void t_impossible(void)
{
	// numbers before capabilities
	up();
	pair(BH_IO_DISPLAY_YESNO);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 1);
	ev_addr(BH_EV_USER_PASSKEY_REQUEST);
	ev_number(BH_EV_USER_PASSKEY_NOTIFICATION, 1);
	CHECK(T.asks == 0 && sent(BH_OP_USER_CONFIRMATION_REPLY) == 0);
	// results nobody waits for
	up();
	ev_auth(0);
	ev_auth(5);
	ev_complete(0);
	ev_complete(5);
	ev_features(0, 1, 0);
	rig_encrypt(H1);
	CHECK(T.asks == 0 && T.dones == 0 && sent(BH_OP_DISCONNECT) == 0);
	// authentication succeeds without a key
	up();
	to_compare();
	yes();
	ev_auth(0);
	once(BH_PAIR_FAILED);
	// a passkey for a side that cannot type one, and one shown to a side that cannot show
	up();
	pair(BH_IO_DISPLAY_YESNO);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(2, 5);
	forget_commands();
	ev_addr(BH_EV_USER_PASSKEY_REQUEST);
	CHECK(T.asks == 0 && sent(BH_OP_USER_PASSKEY_NEGATIVE_REPLY) == 1);
	up();
	pair(BH_IO_KEYBOARD_ONLY);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_number(BH_EV_USER_PASSKEY_NOTIFICATION, 1);
	CHECK(T.asks == 0);
	once(BH_PAIR_FAILED);
	// a number to compare when the capabilities say a passkey
	up();
	pair(BH_IO_KEYBOARD_ONLY);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 1);
	CHECK(T.asks == 0);
	once(BH_PAIR_FAILED);
	// numbers of seven digits
	up();
	pair(BH_IO_DISPLAY_YESNO);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 1000000);
	CHECK(T.asks == 0);
	once(BH_PAIR_FAILED);
	up();
	pair(BH_IO_DISPLAY_ONLY);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(2, 5);
	ev_number(BH_EV_USER_PASSKEY_NOTIFICATION, 1000000);
	CHECK(T.asks == 0);
	once(BH_PAIR_FAILED);
	// capabilities that do not exist
	for (int i = 0; i < 2; i++) {
		up();
		pair(BH_IO_NONE);
		ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
		ev_io_rsp(i ? 1 : 4, i ? 6 : 5);
		once(BH_PAIR_FAILED);
	}
	// a key of the wrong kind for a PIN, and a features page nobody asked for
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	CHECK(sent(BH_OP_READ_REMOTE_EXTENDED_FEATURES) == 1);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	CHECK(sent(BH_OP_READ_REMOTE_EXTENDED_FEATURES) == 1 && T.asks == 0);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST); // Simple Pairing in the middle of a PIN
	CHECK(sent(BH_OP_IO_CAPABILITY_REPLY) == 0);
	ev_features(0, 0, 1); // page 0: its bits mean something else
	CHECK(T.asks == 1 && T.ask == BH_ASK_TYPE_PIN);
	ev_features(0, 1, 1);
	CHECK(T.asks == 1 && T.dones == 0);
	CHECK(bh_ssp_answer_pin(&P, H1, "1234", 4, g_now) == 0);
	rig_run();
	ev_key(4);
	once(BH_PAIR_FAILED);
}

static void t_errors(void)
{
	static const struct {
		uint8_t status;
		enum bh_pair_result result;
	} e[] = {
		{ 0x05, BH_PAIR_REFUSED_THERE }, { 0x06, BH_PAIR_REFUSED_THERE }, { 0x17, BH_PAIR_REFUSED_THERE },
		{ 0x18, BH_PAIR_REFUSED_THERE }, { 0x38, BH_PAIR_REFUSED_THERE }, { 0x08, BH_PAIR_LOST },
		{ 0x22, BH_PAIR_TIMEOUT },       { 0x10, BH_PAIR_TIMEOUT },       { 0x2F, BH_PAIR_WEAK },
		{ 0x1F, BH_PAIR_FAILED },
	};
	for (unsigned i = 0; i < sizeof e / sizeof e[0]; i++) {
		// as Authentication Complete, as the command's status, as Simple Pairing Complete
		for (int how = 0; how < 3; how++) {
			up();
			if (how == 1) {
				R.fail_op = BH_OP_AUTHENTICATION_REQUESTED;
				R.fail_status = e[i].status;
			}
			pair(BH_IO_NONE);
			if (how == 0)
				ev_auth(e[i].status);
			else if (how == 2)
				ev_complete(e[i].status);
			once(e[i].result);
			CHECK(sent(BH_OP_DISCONNECT) == 1);
		}
	}
	// "too many attempts": a later try on a new link goes through
	up();
	pair(BH_IO_NONE);
	ev_auth(0x17);
	rig_unlink(H1);
	rig_classic(H1);
	forget_commands();
	pair(BH_IO_NONE);
	CHECK(sent(BH_OP_AUTHENTICATION_REQUESTED) == 1);
	// a reply the controller does not take
	up();
	R.fail_op = BH_OP_USER_CONFIRMATION_REPLY;
	R.fail_status = 0x0C;
	to_compare();
	yes();
	once(BH_PAIR_FAILED);
	// encryption fails
	up();
	to_compare();
	yes();
	ev_key(5);
	ev_auth(0);
	uint8_t p[4] = { 0x06, H1, 0, 0 };
	ev(BH_EV_ENCRYPTION_CHANGE, p, sizeof p);
	CHECK(T.dones == 1 && T.result != BH_PAIR_OK && !T.had_bond);
}

static void t_link_gone(void)
{
	up();
	to_compare();
	rig_unlink(H1);
	once(BH_PAIR_LOST);
	forget_commands();
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 1);
	ev_key(5);
	ev_auth(0);
	ev_complete(0);
	CHECK(T.dones == 1 && T.asks == 1 && bh_ssp_answer(&P, H1, true, 0, g_now) == -BH_E_NOENT);
	CHECK(sent(BH_OP_USER_CONFIRMATION_REPLY) == 0 && bh_ssp_next(&P) == UINT64_MAX);
}

// The transport breaks while the answer is on its way out: done() comes, once.
static void t_transport_breaks(void)
{
	for (int how = 0; how < 3; how++) {
		up();
		to_compare();
		R.break_op = how == 0 ? BH_OP_USER_CONFIRMATION_REPLY : BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY;
		if (how == 0)
			CHECK(bh_ssp_answer(&P, H1, true, 0, g_now) == 0);
		else if (how == 1)
			CHECK(bh_ssp_answer(&P, H1, false, 0, g_now) == 0);
		else
			tick(31 * SEC);
		CHECK(T.dones == 1 && !T.had_bond && T.result != BH_PAIR_OK);
		tick(40 * SEC);
		CHECK(T.dones == 1);
	}
}

// With the command queue full, what has to be said is said later.
static void t_queue_full(void)
{
	up();
	pair(BH_IO_DISPLAY_YESNO);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 123456);
	forget_commands();
	R.mute = true;
	while (!bh_hci_cmd(&H, BH_OP_READ_BD_ADDR, NULL, 0, 0))
		;
	CHECK(bh_ssp_answer(&P, H1, true, 0, g_now) == 0);
	CHECK(bh_ssp_next(&P) <= g_now + SEC); // it asks to be woken
	R.mute = false;
	rig_run();
	tick(MS * 50);
	CHECK(sent(BH_OP_USER_CONFIRMATION_REPLY) == 1 && T.dones == 0);
}

static void keep(uint8_t type)
{
	T.kept = (struct bh_bond){ .has_link_key = true, .link_key_type = type, .sc = type >= 7 };
	memcpy(T.kept.addr, ADDR, 6);
	memset(T.kept.link_key, 0x3D, 16);
}
static void secure(void)
{
	CHECK(bh_ssp_secure(&P, H1, g_now) == 0);
	rig_run();
}
static void pairable(enum bh_io_cap cap) { bh_ssp_pairable(&P, true, cap); }
// Their pairing, as far as both sides' capabilities.
static void their_start(uint8_t authreq)
{
	ev_io_rsp(1, authreq);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
}
static void ev_encryption(void)
{
	uint8_t p[4] = { 0, H1, 0, 1 };
	ev(BH_EV_ENCRYPTION_CHANGE, p, sizeof p);
}
// A classic link that is not up yet.
static void coming(void)
{
	boot();
	uint8_t q[10] = { H1, 2, 3, 4, 5, 6, 0x04, 0x04, 0x24, 1 };
	ev(BH_EV_CONNECTION_REQUEST, q, sizeof q);
}

// Keys for a link that is coming, up, or not there.
static void t_link_keys(void)
{
	boot();
	keep(5);
	forget_commands();
	ev_addr(BH_EV_LINK_KEY_REQUEST); // no link: nobody's business
	CHECK(sent(BH_OP_LINK_KEY_REPLY) == 0 && sent(BH_OP_LINK_KEY_NEGATIVE_REPLY) == 1);
	coming();
	keep(5);
	pairable(BH_IO_NONE);
	forget_commands();
	ev_addr(BH_EV_LINK_KEY_REQUEST);
	CHECK(sent(BH_OP_LINK_KEY_REPLY) == 1);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST); // too early to pair
	CHECK(sent(BH_OP_IO_CAPABILITY_REPLY) == 0 && sent(BH_OP_IO_CAPABILITY_NEGATIVE_REPLY) == 1);
	coming();
	keep(8); // its encryption could not be held to Secure Connections yet
	forget_commands();
	ev_addr(BH_EV_LINK_KEY_REQUEST);
	CHECK(sent(BH_OP_LINK_KEY_REPLY) == 0 && sent(BH_OP_LINK_KEY_NEGATIVE_REPLY) == 1);
	up();
	T.kept = (struct bh_bond){ .has_ltk = true }; // bonded over Low Energy only
	memcpy(T.kept.addr, ADDR, 6);
	forget_commands();
	ev_addr(BH_EV_LINK_KEY_REQUEST);
	CHECK(sent(BH_OP_LINK_KEY_REPLY) == 0 && sent(BH_OP_LINK_KEY_NEGATIVE_REPLY) == 1);
	CHECK(bh_ssp_secure(&P, H1, g_now) == -BH_E_NOENT);
}

// While we authenticate with a stored key nothing makes a new one.
static void t_while_securing(void)
{
	up();
	keep(5);
	pairable(BH_IO_NONE);
	secure();
	forget_commands();
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	CHECK(sent(BH_OP_PIN_CODE_NEGATIVE_REPLY) == 1 && T.dones == 0 && T.asks == 0);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	CHECK(sent(BH_OP_IO_CAPABILITY_NEGATIVE_REPLY) == 1 && sent(BH_OP_IO_CAPABILITY_REPLY) == 0);
	CHECK(sent(BH_OP_READ_REMOTE_EXTENDED_FEATURES) == 0);
	// it pairs instead: it has lost our key, which is said first
	ev_io_rsp(3, 4);
	once(BH_PAIR_NO_KEY_THERE);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	CHECK(sent(BH_OP_IO_CAPABILITY_REPLY) == 1); // and then it is an ordinary new pairing
}

static void t_their_pairing(void)
{
	// an authentication result we did not ask for
	up();
	pairable(BH_IO_DISPLAY_YESNO);
	their_start(5);
	ev_auth(5);
	CHECK(T.dones == 0 && sent(BH_OP_DISCONNECT) == 0);
	// a key before anyone was asked anything
	ev_key(5);
	once(BH_PAIR_FAILED);
	// on a link that is encrypted already
	up();
	keep(5);
	rig_encrypt(H1);
	pairable(BH_IO_NONE);
	forget_commands();
	their_start(4);
	CHECK(sent(BH_OP_IO_CAPABILITY_REPLY) == 0 && sent(BH_OP_IO_CAPABILITY_NEGATIVE_REPLY) == 1 && T.dones == 0);
	// they keep no bond, so neither do we
	for (int authreq = 0; authreq < 2; authreq++) {
		up();
		pairable(BH_IO_DISPLAY_YESNO);
		their_start((uint8_t)authreq);
		ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 7);
		yes();
		ev_complete(0);
		ev_key(4);
		rig_encrypt(H1);
		CHECK(T.dones == 1 && T.result == BH_PAIR_OK && !T.had_bond);
	}
	// but what we ask for is kept, whatever they say
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(3, 0);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 7);
	ev_key(4);
	ev_auth(0);
	rig_encrypt(H1);
	once(BH_PAIR_OK);
}

static void t_claims(void)
{
	// a key type that says "a person checked" when nobody could have
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(3, 4);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 7);
	ev_key(5);
	ev_auth(0);
	rig_encrypt(H1);
	once(BH_PAIR_OK);
	CHECK(!T.got.authenticated);
	// capabilities given twice: the first ones hold
	up();
	pair(BH_IO_DISPLAY_YESNO);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_io_rsp(3, 4);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 7);
	CHECK(T.asks == 1 && T.ask == BH_ASK_COMPARE);
	// a passkey wanted before capabilities were exchanged
	up();
	pair(BH_IO_KEYBOARD_ONLY);
	forget_commands();
	ev_addr(BH_EV_USER_PASSKEY_REQUEST);
	CHECK(T.asks == 0 && sent(BH_OP_USER_PASSKEY_NEGATIVE_REPLY) == 1);
	// a PIN from a device that has just spoken Simple Pairing
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	once(BH_PAIR_WEAK);
	CHECK(sent(BH_OP_READ_REMOTE_EXTENDED_FEATURES) == 0 && sent(BH_OP_PIN_CODE_NEGATIVE_REPLY) == 1);
	// encrypted before there is a key, and a key while the size of that one is read
	up();
	to_compare();
	yes();
	R.mute = true;
	ev_encryption();
	ev_key(5);
	R.mute = false;
	rig_run();
	CHECK(T.dones == 1 && T.result == BH_PAIR_FAILED && !T.had_bond && sent(BH_OP_DISCONNECT) == 1);
}

static void t_after_no(void)
{
	// the controller has yet to end it: nothing new meanwhile, and no key from it
	up();
	to_compare();
	CHECK(bh_ssp_answer(&P, H1, false, 0, g_now) == 0);
	rig_run();
	once(BH_PAIR_REFUSED_HERE);
	ev_complete(0x05);
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) == -BH_E_AGAIN); // our request is still out
	ev_key(5);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && T.dones == 1);
	// the controller never ends it
	up();
	to_compare();
	CHECK(bh_ssp_answer(&P, H1, false, 0, g_now) == 0);
	rig_run();
	tick(6 * SEC);
	CHECK(sent(BH_OP_DISCONNECT) == 1 && T.dones == 1);
}

// We refuse their pairing: once the controller says it is over, we can ask.
static void t_drained(void)
{
	up();
	pairable(BH_IO_DISPLAY_YESNO);
	their_start(5);
	ev_number(BH_EV_USER_CONFIRMATION_REQUEST, 7);
	CHECK(bh_ssp_answer(&P, H1, false, 0, g_now) == 0);
	rig_run();
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) == -BH_E_AGAIN);
	ev_complete(0x05);
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) == 0);
}

// An Encryption Change of the wrong length says nothing.
static void t_cut_short(void)
{
	up();
	to_compare();
	uint8_t p[5] = { 0, H1, 0, 1, 0 };
	ev(BH_EV_ENCRYPTION_CHANGE, p, 5);
	ev(BH_EV_ENCRYPTION_CHANGE, p, 3);
	CHECK(T.dones == 0 && T.asks == 1);
}

static void t_requests(void)
{
	up();
	CHECK(bh_ssp_pair(&P, H1, (enum bh_io_cap)5, g_now) == -BH_E_INVAL);
	CHECK(bh_ssp_pair(&P, H1 + 1, BH_IO_NONE, g_now) == -BH_E_NOENT);
	pair(BH_IO_KEYBOARD_ONLY);
	CHECK(bh_ssp_answer(&P, H1, true, 0, g_now) == -BH_E_NOENT); // nothing asked yet
	CHECK(bh_ssp_answer_pin(&P, H1, "1", 1, g_now) == -BH_E_NOENT);
	ev_addr(BH_EV_IO_CAPABILITY_REQUEST);
	ev_io_rsp(1, 5);
	ev_addr(BH_EV_USER_PASSKEY_REQUEST);
	forget_commands();
	CHECK(bh_ssp_answer(&P, H1, true, 1000000, g_now) == -BH_E_INVAL && R.n_cmd == 0);
	CHECK(bh_ssp_answer(&P, H1, true, 999999, g_now) == 0);
	rig_run();
	CHECK(sent(BH_OP_USER_PASSKEY_REPLY) == 1);
	boot();
	rig_le(0x40, true);
	CHECK(bh_ssp_pair(&P, 0x40, BH_IO_NONE, g_now) == -BH_E_INVAL);
	CHECK(bh_ssp_secure(&P, 0x40, g_now) == -BH_E_INVAL);
}

// The status of a command sent for an earlier pairing is not the current one's.
static void t_late_status(void)
{
	up();
	R.mute = true;
	CHECK(bh_ssp_pair(&P, H1, BH_IO_NONE, g_now) == 0);
	rig_unlink(H1);
	once(BH_PAIR_LOST);
	R.mute = false;
	rig_classic(H1); // answers what was held back, before this link has a pairing
	forget_commands();
	R.mute = true;
	pair(BH_IO_NONE);
	rig_unlink(H1);
	R.mute = false;
	uint8_t c[64];
	memcpy(c, R.cmd[0], sizeof c);
	R.answered = R.n_cmd;
	R.mute = true;
	rig_classic(H1);
	pair(BH_IO_NONE);
	R.fail_op = BH_OP_AUTHENTICATION_REQUESTED;
	R.fail_status = 0x05;
	rig_answer(c); // the one from before
	CHECK(T.dones == 2);
	R.fail_op = 0;
}

// The keyboard's number comes after its pairing is over: the next one is not disturbed.
static void t_late_random(void)
{
	keyboards = true;
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	ev_features(0, 1, 0);
	CHECK(n_held == 1 && T.asks == 0);
	rig_unlink(H1);
	once(BH_PAIR_LOST);
	rig_classic(H1);
	forget_commands();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	ev_features(0, 1, 0);
	CHECK(n_held == 2 && held[0] != held[1]);
	random_arrives(0, true);
	CHECK(T.asks == 0 && sent(BH_OP_PIN_CODE_REPLY) == 0);
	random_arrives(1, true);
	rig_run();
	CHECK(T.asks == 1 && T.ask == BH_SHOW_PIN && sent(BH_OP_PIN_CODE_REPLY) == 1);
	// no random numbers at all: no PIN
	up();
	pair(BH_IO_NONE);
	ev_addr(BH_EV_PIN_CODE_REQUEST);
	ev_features(0, 1, 0);
	random_arrives(0, false);
	rig_run();
	once(BH_PAIR_FAILED);
	CHECK(T.asks == 0 && sent(BH_OP_PIN_CODE_REPLY) == 0);
	keyboards = false;
}

int main(void)
{
	t_link_keys();
	t_while_securing();
	t_their_pairing();
	t_claims();
	t_after_no();
	t_requests();
	t_drained();
	t_cut_short();
	t_late_status();
	t_late_random();
	t_straight();
	t_nobody();
	t_negatives();
	t_key_from_nowhere();
	t_repeats_do_not_extend();
	t_impossible();
	t_errors();
	t_link_gone();
	t_transport_breaks();
	t_queue_full();
	return check_done();
}
