// libFuzzer: the input is a script of what the controller reports about pairing, what the
// user does and what the keys are. Checked throughout: done() comes once for every pairing
// we started, a bond is given only with a success, success means an encrypted link, nothing
// is asked about a link that is not there, and the timer moves forward.
//
// build/fuzz_ssp -max_total_time=60
#include "core/ssp.h"
#include "l2cap_rig.h"

static const uint16_t handles[] = { 0x21, 0x22, 0x40 }; // two classic, one LE
static struct bh_ssp P;

static struct {
	const uint8_t *p;
	size_t n;
} in;
static uint8_t byte(void)
{
	if (!in.n)
		return 0;
	in.n--;
	return *in.p++;
}
static void take(uint8_t *out, size_t n)
{
	for (size_t i = 0; i < n; i++)
		out[i] = byte();
}

static struct {
	bool owed; // we started a pairing and have not heard its end
} T[3];
static struct bh_bond kept;
static struct bh_crypto_req *held;
static uint32_t cod;

static int which(uint16_t handle)
{
	for (int i = 0; i < 3; i++)
		if (handles[i] == handle)
			return i;
	abort();
}

static void act(uint16_t h);
static void f_ask(void *ctx, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	(void)ctx;
	if (ask > BH_SHOW_PASSKEY || value > 999999 || !bh_link_find(&L, handle))
		abort();
	act(handle);
}
static void f_done(void *ctx, uint16_t handle, enum bh_pair_result r, const struct bh_bond *b)
{
	(void)ctx;
	const struct bh_link *l = bh_link_find(&L, handle);
	if (r > BH_PAIR_FAILED || (b && r != BH_PAIR_OK))
		abort();
	if (r == BH_PAIR_OK && (!l || !l->encrypted))
		abort();
	if (b && (b->has_link_key && b->link_key_type == 3))
		abort();
	T[which(handle)].owed = false;
	if (b && (byte() & 1))
		kept = *b;
	act(handle);
}
static const struct bh_bond *f_bond(void *ctx, const uint8_t addr[6], bool random)
{
	(void)ctx, (void)random;
	return (kept.has_link_key || kept.has_ltk) && !memcmp(addr, kept.addr, 6) ? &kept : NULL;
}
static uint32_t f_cod(void *ctx, const uint8_t addr[6])
{
	(void)ctx, (void)addr;
	return cod;
}
static void finish_random(bool ok)
{
	struct bh_crypto_req *r = held;
	held = NULL;
	take(r->out, sizeof r->out);
	r->busy = false;
	r->done(r, ok);
}
static bool later;
static void f_submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	if (r->busy)
		abort();
	r->busy = true;
	if (later && !held) {
		held = r;
		return;
	}
	take(r->out, sizeof r->out);
	r->busy = false;
	r->done(r, true);
}
static const struct bh_crypto CRYPTO = { NULL, f_submit };

static void user_start(uint16_t h, bool pair, uint8_t cap)
{
	int i = which(h);
	bool was = T[i].owed;
	T[i].owed = true; // done() may come from inside
	int rc = pair ? bh_ssp_pair(&P, h, (enum bh_io_cap)(cap % 6), g_now) : bh_ssp_secure(&P, h, g_now);
	if (rc && !was)
		T[i].owed = false;
}
static void user(uint16_t h, uint8_t what)
{
	char pin[20];
	switch (what % 8) {
	case 0:
		user_start(h, true, byte());
		break;
	case 1:
		user_start(h, false, 0);
		break;
	case 2: {
		uint8_t b = byte();
		bh_ssp_answer(&P, h, b & 1, b & 2 ? 1000000u : byte() * 3921u, g_now);
		break;
	}
	case 3: {
		size_t n = byte() % 18;
		memset(pin, '7', sizeof pin);
		bh_ssp_answer_pin(&P, h, pin, n, g_now);
		break;
	}
	case 4:
		bh_ssp_cancel(&P, h, g_now);
		break;
	case 5: {
		uint8_t b = byte();
		bh_ssp_pairable(&P, b & 1, (enum bh_io_cap)((b >> 1) % 6));
		break;
	}
	case 6:
		bh_ssp_allow_pin(&P, byte() & 1);
		break;
	}
}
// What a callback does.
static void act(uint16_t h)
{
	static int depth;
	if (depth > 3)
		return;
	depth++;
	uint8_t what = byte();
	if (what < 128)
		user(h, what);
	depth--;
}

static void x_cmd_done(uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	bh_ssp_cmd_done(&P, cookie, op, status, ret, len, g_now);
}
static void x_event(uint8_t code, const uint8_t *p, size_t len) { bh_ssp_event(&P, code, p, len, g_now); }
static void x_state(enum bh_hci_state s) { bh_ssp_hci_state(&P, s, g_now); }
static void x_down(uint16_t h) { bh_ssp_link_down(&P, h, g_now); }
static void x_encrypted(const struct bh_link *l, int status) { bh_ssp_encrypted(&P, l, status, g_now); }

// One pairing event, mostly well formed, about one of the links.
static void event(uint16_t h)
{
	static const uint8_t codes[] = { 0x06, 0x08, 0x16, 0x17, 0x18, 0x23, 0x31, 0x32, 0x33, 0x34, 0x36, 0x3B };
	static const uint8_t lens[] = { 3, 4, 6, 6, 23, 13, 6, 9, 10, 6, 7, 10 };
	static const uint8_t statuses[] = { 0, 0, 0, 0, 0x05, 0x06, 0x17, 0x18, 0x23, 0x2A, 0x0C, 0x22 };
	unsigned c = byte() % sizeof codes;
	uint8_t p[40] = { 0 };
	take(p, lens[c]);
	const uint8_t addr[6] = { (uint8_t)h, 2, 3, 4, 5, 6 };
	uint8_t flags = byte();
	if (!(flags & 1)) { // right about who
		uint8_t st = statuses[p[0] % sizeof statuses];
		switch (codes[c]) {
		case 0x06:
		case 0x08:
		case 0x23:
			p[0] = st;
			p[1] = (uint8_t)h;
			p[2] = 0;
			if (codes[c] == 0x08)
				p[3] &= 1;
			if (codes[c] == 0x23)
				p[3] &= 1;
			break;
		case 0x36:
			p[0] = st;
			memcpy(p + 1, addr, 6);
			break;
		default:
			memcpy(p, addr, 6);
			if (codes[c] == 0x32) {
				p[6] %= 5;
				p[8] %= 7;
			}
			if (codes[c] == 0x33 || codes[c] == 0x3B)
				p[9] = 0, p[8] &= 7;
			if (codes[c] == 0x18)
				p[22] %= 10;
		}
	}
	size_t n = lens[c];
	if (flags >= 0xF0)
		n = flags & 0x1F;
	rig_event(codes[c], p, n);
	rig_run();
}

// The next few events of a pairing or of an authentication as they should go, so that
// the later states are reached often; what is between them is the input's.
static void in_order(uint16_t h)
{
	const uint8_t a[6] = { (uint8_t)h, 2, 3, 4, 5, 6 };
	uint8_t from = byte() % 8, b = byte();
	uint8_t p[23] = { 0 };
	memcpy(p, a, 6);
	switch (from) {
	case 0:
		rig_event(BH_EV_LINK_KEY_REQUEST, p, 6);
		break;
	case 1: {
		rig_event(BH_EV_IO_CAPABILITY_REQUEST, p, 6);
		rig_run();
		p[6] = b % 4;
		p[8] = (b >> 2) % 6;
		rig_event(BH_EV_IO_CAPABILITY_RESPONSE, p, 9);
		break;
	}
	case 2:
		p[6] = b;
		rig_event(b & 1 ? BH_EV_USER_PASSKEY_REQUEST : BH_EV_USER_CONFIRMATION_REQUEST, p, b & 1 ? 6 : 10);
		break;
	case 3:
		p[6] = b;
		rig_event(BH_EV_USER_PASSKEY_NOTIFICATION, p, 10);
		break;
	case 4: {
		static const uint8_t types[] = { 0, 3, 4, 5, 7, 8 };
		memset(p + 6, b, 16);
		p[22] = types[b % 6];
		rig_event(BH_EV_LINK_KEY_NOTIFICATION, p, 23);
		break;
	}
	case 5: {
		uint8_t q[3] = { 0, (uint8_t)h, 0 };
		rig_event(BH_EV_AUTHENTICATION_COMPLETE, q, 3);
		break;
	}
	case 6:
		if (bh_link_find(&L, h))
			rig_encrypt(h);
		return;
	case 7:
		rig_event(BH_EV_PIN_CODE_REQUEST, p, 6);
		rig_run();
		uint8_t q[13] = { 0, (uint8_t)h, 0, 1, 1, b & 1 };
		rig_event(BH_EV_REMOTE_EXTENDED_FEATURES, q, 13);
		break;
	}
	rig_run();
}

static void link_up(int i)
{
	uint16_t h = handles[i];
	if (bh_link_find(&L, h))
		return;
	if (i < 2)
		rig_classic(h);
	else
		rig_le(h, true);
}
static void tick(uint64_t after)
{
	g_now += after;
	bh_hci_tick(&H, g_now);
	bh_links_tick(&L, g_now);
	bh_ssp_tick(&P, g_now);
	rig_run();
	if (bh_ssp_next(&P) <= g_now)
		abort(); // it asks to be woken again and again
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	in.p = data;
	in.n = size;
	memset(T, 0, sizeof T);
	memset(&kept, 0, sizeof kept);
	held = NULL;
	later = false;
	cod = 0;
	g_now = 1000 * SEC;
	HOOK.cmd_done = x_cmd_done;
	HOOK.event = x_event;
	HOOK.state = x_state;
	HOOK.down = x_down;
	HOOK.encrypted = x_encrypted;
	const struct bh_pair_io io = { .ask = f_ask, .done = f_done, .bond = f_bond, .cod = f_cod };
	bh_ssp_init(&P, &L, &io, &CRYPTO);
	rig_boot();
	for (int i = 0; i < 3; i++)
		link_up(i);
	while (in.n) {
		uint8_t op = byte();
		int li = byte() % 3;
		uint16_t h = handles[li];
		switch (op % 16) {
		default:
			event(h);
			break;
		case 6:
		case 7:
		case 8:
			user(h, byte());
			rig_run();
			break;
		case 9:
			tick((uint64_t)byte() * SEC / 4);
			break;
		case 10:
			if (byte() & 1) {
				if (bh_link_find(&L, h))
					rig_unlink(h);
			} else {
				link_up(li);
			}
			break;
		case 11: { // what is stored
			uint8_t b = byte();
			memset(&kept, 0, sizeof kept);
			memcpy(kept.addr, (const uint8_t[]){ (uint8_t)h, 2, 3, 4, 5, 6 }, 6);
			kept.has_link_key = b & 1;
			kept.has_ltk = b & 2;
			kept.sc = b & 4;
			kept.authenticated = b & 8;
			kept.link_key_type = b >> 4 & 7;
			break;
		}
		case 12: {
			uint8_t b = byte();
			cod = b & 1 ? 0x002540 : 0;
			later = b & 2;
			R.mute = b & 4;
			R.fail_op = b & 8 ? (uint16_t)(byte() & 0x3F) | 0x0400 : 0; // a link control command
			R.fail_status = byte();
			rig_run();
			break;
		}
		case 13:
			if (held)
				finish_random(byte() & 1);
			rig_run();
			break;
		case 15:
		case 0:
		case 1:
			in_order(h);
			break;
		case 14:
			if (byte() < 8) { // the controller is switched off and on
				bh_hci_block(&H, true, g_now);
				rig_run();
				bh_hci_block(&H, false, g_now);
				rig_run();
				bh_link_connectable(&L, true, false);
				rig_run();
			}
			break;
		}
		if (R.broken)
			abort();
	}
	R.mute = false;
	R.fail_op = 0;
	rig_run();
	for (int i = 0; i < 3; i++)
		if (bh_link_find(&L, handles[i]))
			rig_unlink(handles[i]);
	for (int i = 0; i < 3; i++) {
		bh_ssp_link_down(&P, handles[i], g_now);
		if (T[i].owed)
			abort();
	}
	if (held)
		finish_random(true);
	return 0;
}
