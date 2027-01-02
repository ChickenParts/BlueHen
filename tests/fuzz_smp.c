// libFuzzer: the input is a script of what the other device sends, what the controller
// reports, what the user does and what the keys are. The cryptography answers with bytes
// of the script, zeroes as a rule, so that a value of zeroes passes every check and the
// late states are reached. Checked throughout: done() comes once for every pairing we
// started, a bond only with a success, success means an encrypted link, nothing is asked
// about a link that is not there, what we send is well formed, no secret outlives its
// pairing, and the timer moves forward.
//
// build/fuzz_smp -max_total_time=60
#include "l2cap_rig.h"
#include "proto/smp.h"

static const uint16_t handles[] = { 0x21, 0x22, 0x23 }; // 0x22 as peripheral
static struct bh_smp P;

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
#define HELD 8
static struct bh_crypto_req *held[HELD];
static unsigned n_held;
static bool later;
static uint8_t fill; // what the block functions answer with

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
	if (b && b->has_link_key)
		abort();
	T[which(handle)].owed = false;
	if (b && (byte() & 1))
		kept = *b;
	act(handle);
}
static const struct bh_bond *f_bond(void *ctx, const uint8_t addr[6], bool random)
{
	(void)ctx, (void)random;
	return (kept.has_ltk || kept.has_local_ltk) && !memcmp(addr, kept.addr, 6) ? &kept : NULL;
}

static void answer_crypto(struct bh_crypto_req *r, bool ok)
{
	r->busy = false;
	memset(r->out, ok ? fill : 0, sizeof r->out);
	if (ok && r->op == BH_C_RANDOM)
		take(r->out, 4);
	if (ok && r->op == BH_C_KEYGEN)
		r->out[0] = 1; // not the X of a peer that sends zeroes
	if (r->op == BH_C_DH)
		memset(r->priv, 0, sizeof r->priv);
	r->done(r, ok);
}
static void f_submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	if (r->busy || (r->op == BH_C_CMAC && r->len > sizeof r->in))
		abort();
	r->busy = true;
	if (later && n_held < HELD)
		held[n_held++] = r;
	else
		answer_crypto(r, true);
}
static const struct bh_crypto CRYPTO = { NULL, f_submit };
static void finish_crypto(bool ok)
{
	if (!n_held)
		return;
	struct bh_crypto_req *r = held[0];
	memmove(held, held + 1, --n_held * sizeof held[0]);
	answer_crypto(r, ok);
}

static void user_start(uint16_t h, bool pair, uint8_t cap)
{
	int i = which(h);
	bool was = T[i].owed;
	T[i].owed = true; // done() may come from inside
	int rc = pair ? bh_smp_pair(&P, h, (enum bh_io_cap)(cap % 6), g_now) : bh_smp_secure(&P, h, g_now);
	if (rc && !was)
		T[i].owed = false;
}
static void user(uint16_t h, uint8_t what)
{
	switch (what % 7) {
	case 0:
		user_start(h, true, byte());
		break;
	case 1:
		user_start(h, false, 0);
		break;
	case 2: {
		uint8_t b = byte();
		bh_smp_answer(&P, h, b & 1, b & 2 ? 1000000u : byte() * 3921u, g_now);
		break;
	}
	case 3:
		bh_smp_answer(&P, h, true, 0, g_now);
		break;
	case 4:
		bh_smp_cancel(&P, h, g_now);
		break;
	case 5: {
		uint8_t b = byte();
		bh_smp_pairable(&P, b & 1, (enum bh_io_cap)((b >> 1) % 6));
		break;
	}
	case 6: {
		uint8_t b = byte();
		bh_smp_policy(&P, b & 1);
		bh_smp_secure_connections(&P, b & 2);
		break;
	}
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

static void x_down(uint16_t h) { (void)h; }
static void x_encrypted(const struct bh_link *l, int status) { bh_smp_encrypted(&P, l, status, g_now); }
static void x_ltk(const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	bh_smp_ltk_wanted(&P, l, rand, ediv, g_now);
}

static const uint8_t lengths[] = { 2, 7, 7, 17, 17, 2, 17, 11, 17, 8, 17, 2, 65, 17, 2, 2 };

// A PDU of the script, mostly of a length that fits its code.
static void peer(uint16_t h)
{
	uint8_t p[80] = { 0 };
	uint8_t code = byte(), flags = byte();
	size_t n = code < sizeof lengths ? lengths[code] : 3;
	if (flags >= 0xF0)
		n = byte() % sizeof p;
	take(p, flags & 1 ? n : n < 7 ? n : 7);
	p[0] = code;
	rig_frame(h, BH_CID_SMP, p, n, flags >> 4 & 7);
}

// What the pairing waits for, so that the later states are reached often; the values are
// zeroes or the script's.
static void in_order(uint16_t h)
{
	struct bh_smp_slot *s = NULL;
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		if (P.slot[i].ch && P.slot[i].handle == h)
			s = &P.slot[i];
	const struct bh_link *l = bh_link_find(&L, h);
	if (!s || !l)
		return;
	uint8_t p[65] = { 0 }, what = byte();
	if (!s->expect && (what & 3) == 0) { // the link is encrypted, or wants the key
		if (l->outgoing) {
			rig_encrypt(h);
		} else {
			uint8_t q[13] = { 5, (uint8_t)h, 0 };
			if (what & 4)
				take(q + 3, 10);
			rig_event(BH_EV_LE_META, q, sizeof q);
			rig_run();
			if (what & 8)
				rig_encrypt(h);
		}
		return;
	}
	unsigned code = 0;
	for (unsigned c = 1; c < 16 && !code; c++)
		if (s->expect & 1u << c)
			code = c;
	if (!code)
		code = l->outgoing ? (what & 16 ? 11 : 2) : 1;
	p[0] = (uint8_t)code;
	if (code == 1 || code == 2) { // a request or response that is acceptable
		uint8_t a = byte(), b = byte();
		p[1] = a % 5;
		p[3] = (a >> 3) & 0x0F;
		p[4] = 16;
		p[5] = b & 3;
		p[6] = (b >> 2) & 3;
		if (code == 2) {
			p[5] &= s->preq[5];
			p[6] &= s->preq[6];
		}
	}
	if (code == 11)
		p[1] = 0x0D;
	if (code == 9 && (what & 32)) { // an identity address, mostly one that is taken
		p[1] = what >> 6 & 1;
		take(p + 2, 6);
		p[7] |= 0xC0;
	}
	if (code == 7 && (what & 32))
		take(p + 1, 10);
	rig_frame(h, BH_CID_SMP, p, lengths[code], 0);
}

static void link_up(int i)
{
	uint16_t h = handles[i];
	if (!bh_link_find(&L, h))
		rig_le(h, i != 1);
}
static void tick(uint64_t after)
{
	g_now += after;
	bh_hci_tick(&H, g_now);
	bh_links_tick(&L, g_now);
	bh_smp_tick(&P, g_now);
	rig_run();
	if (bh_smp_next(&P) <= g_now)
		abort(); // it asks to be woken again and again
}

// What we send, and what we keep.
static unsigned checked;
static void check(void)
{
	for (; checked < R.n_pdu; checked++) {
		const struct pdu *p = &R.pdu[checked % RIG_PDUS];
		if (p->cid == BH_CID_SMP &&
		    (!p->len || p->data[0] >= sizeof lengths - 1 || !p->data[0] || p->len != lengths[p->data[0]]))
			abort();
	}
	static const struct bh_smp_secrets none;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		const struct bh_smp_slot *s = &P.slot[i];
		if ((s->state <= 1 || s->state >= 9) && memcmp(&s->secrets, &none, sizeof none))
			abort(); // free, idle, spent or dead
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	in.p = data;
	in.n = size;
	memset(T, 0, sizeof T);
	memset(&kept, 0, sizeof kept);
	n_held = checked = 0;
	later = false;
	fill = 0;
	g_now = 1000 * SEC;
	HOOK.down = x_down;
	HOOK.encrypted = x_encrypted;
	HOOK.ltk = x_ltk;
	const struct bh_pair_io io = { .ask = f_ask, .done = f_done, .bond = f_bond };
	rig_boot();
	bh_smp_init(&P, &C, &L, &CRYPTO, &io);
	bh_smp_pairable(&P, true, BH_IO_NONE);
	for (int i = 0; i < 3; i++)
		link_up(i);
	while (in.n) {
		uint8_t op = byte();
		int li = byte() % 3;
		uint16_t h = handles[li];
		switch (op % 16) {
		default:
			in_order(h);
			break;
		case 0:
		case 1:
		case 2:
			peer(h);
			break;
		case 3:
		case 4:
			user(h, byte());
			rig_run();
			break;
		case 5:
			tick((uint64_t)byte() * SEC / 4);
			break;
		case 6:
			if (byte() & 1) {
				if (bh_link_find(&L, h))
					rig_unlink(h);
			} else {
				link_up(li);
			}
			break;
		case 7: { // what is stored
			uint8_t b = byte();
			const struct bh_link *l = bh_link_find(&L, h);
			memset(&kept, 0, sizeof kept);
			if (l)
				memcpy(kept.addr, l->addr, 6);
			kept.has_ltk = b & 1;
			kept.has_local_ltk = b & 2;
			kept.sc = b & 4;
			kept.authenticated = b & 8;
			break;
		}
		case 8: {
			uint8_t b = byte();
			later = b & 1;
			fill = b & 2 ? byte() : 0;
			R.mute = b & 4;
			R.stall = b & 8;
			R.fail_op = b & 16 ? BH_OP_LE_ENABLE_ENCRYPTION : 0;
			R.fail_status = byte();
			rig_run();
			break;
		}
		case 9:
			finish_crypto(byte() & 7);
			rig_run();
			break;
		case 10: { // the link is encrypted, fails to be, or has a new key
			uint8_t b = byte();
			uint8_t q[4] = { b & 1 ? byte() : 0, (uint8_t)h, 0, 1 };
			rig_event(b & 2 ? BH_EV_ENCRYPTION_KEY_REFRESH : BH_EV_ENCRYPTION_CHANGE, q, b & 2 ? 3 : 4);
			rig_run();
			break;
		}
		}
		if (R.broken)
			abort();
		check();
	}
	R.mute = R.stall = false;
	R.fail_op = 0;
	rig_run();
	for (int i = 0; i < 3; i++)
		if (bh_link_find(&L, handles[i]))
			rig_unlink(handles[i]);
	while (n_held)
		finish_crypto(true);
	check();
	for (int i = 0; i < 3; i++)
		if (T[i].owed)
			abort();
	return 0;
}
