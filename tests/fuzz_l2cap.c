// libFuzzer: the input is a script of what the other side sends, what the user does and
// what the controller does. Checked throughout: what we send is well formed, every channel
// the user knows of is reported closed exactly once, and nothing is said of one after.
//
// build/fuzz_l2cap -max_total_time=60
#include "l2cap_rig.h"

static const uint16_t handles[] = { 0x41, 0x42, 0x03, 0x04 }; // two classic, LE central and peripheral

#define NCH 1024
static struct {
	int ch;
	bool live;
} T[NCH];
static unsigned n_t;
static bool overflowed;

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
static size_t take(uint8_t *out, size_t max)
{
	size_t n = byte();
	if (n > max)
		n = max;
	if (n > in.n)
		n = in.n;
	if (n)
		memcpy(out, in.p, n);
	in.p += n;
	in.n -= n;
	return n;
}

static int slot(int ch)
{
	for (unsigned i = 0; i < n_t; i++)
		if (T[i].ch == ch)
			return (int)i;
	return -1;
}
static void born(int ch)
{
	if (n_t == NCH) {
		overflowed = true;
		return;
	}
	T[n_t].ch = ch;
	T[n_t++].live = true;
}
static void must_live(int ch)
{
	int i = slot(ch);
	if (i < 0 ? !overflowed : !T[i].live)
		abort();
}
static void act(int ch);
static void on_open(void *arg, int ch, uint16_t mtu)
{
	(void)arg;
	if (mtu < 48 || mtu > BH_L2CAP_MTU)
		abort();
	if (slot(ch) < 0)
		born(ch);
	must_live(ch);
	act(ch);
}
static void on_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	(void)arg;
	if (n > BH_L2CAP_MTU || (n && memchr(d, 0, n) == d + n)) // reads all of it
		abort();
	must_live(ch);
	act(ch);
}
static void on_closed(void *arg, int ch, int reason)
{
	(void)arg;
	if (reason < BH_L2CAP_LOCAL || reason > BH_L2CAP_PROTOCOL)
		abort();
	must_live(ch);
	int i = slot(ch);
	if (i >= 0)
		T[i].live = false;
	act(ch);
}
static void on_writable(void *arg, int ch)
{
	(void)arg;
	must_live(ch);
	act(ch);
}
static const struct bh_chan_ops OPS = { on_open, on_rx, on_closed, on_writable };

static uint8_t payload[BH_L2CAP_MTU + 8];

static void user_connect(uint16_t h)
{
	int ch = bh_l2cap_connect(&C, h, BH_PSM_SDP, &OPS, NULL);
	if (ch > 0)
		born(ch);
}
static void user_send(int ch)
{
	size_t n = (size_t)byte() * 5;
	int rc = bh_l2cap_send(&C, ch, payload, n > BH_L2CAP_MTU ? BH_L2CAP_MTU : n);
	if (rc != 0 && rc != -BH_E_AGAIN && rc != -BH_E_INVAL && rc != -BH_E_PIPE && rc != -BH_E_NOENT)
		abort();
}

// What a callback does.
static void act(int ch)
{
	static int depth;
	if (depth > 3)
		return;
	depth++;
	switch (byte() % 8) {
	case 1:
		user_send(ch);
		break;
	case 2:
		bh_l2cap_close(&C, ch);
		break;
	case 3:
		user_connect(handles[byte() % 2]);
		break;
	case 4: { // the link goes while we are told about it
		int h = bh_l2cap_handle(&C, ch);
		if (h > 0)
			bh_l2cap_link_down(&C, (uint16_t)h, g_now);
		break;
	}
	}
	depth--;
}

static void link_up(unsigned i)
{
	uint16_t h = handles[i];
	if (bh_link_find(&L, h))
		return;
	if (i < 2)
		rig_classic(h);
	else
		rig_le(h, i == 2);
}

static uint16_t some_cid(uint16_t h, uint8_t pick)
{
	if (pick < 96)
		return (h < 0x40) ? 5 : 1;
	if (pick < 192)
		return C.chan[pick % BH_CHANNELS_MAX].scid; // one that is open, or 0
	return (uint16_t)(pick % 16);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	in.p = data;
	in.n = size;
	n_t = 0;
	overflowed = false;
	g_now = 1000 * SEC;
	rig_boot();
	bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL);
	bh_l2cap_fixed(&C, BH_CID_SMP, &OPS, NULL);
	bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL);
	bh_l2cap_listen(&C, 0x1001, true, &OPS, NULL);
	for (unsigned i = 0; i < 4; i++)
		link_up(i);
	while (in.n) {
		uint8_t op = byte();
		unsigned li = byte() % 4;
		uint16_t h = handles[li];
		uint8_t buf[256];
		switch (op % 10) {
		case 0:
		case 1: { // a signaling command, well framed; 0x40 and up are our CIDs
			uint8_t f[4 + 64] = { byte(), byte() };
			size_t n = take(f + 4, 64);
			f[2] = (uint8_t)n;
			rig_frame(h, (h < 0x40) ? 5 : 1, f, 4 + n, 0);
			break;
		}
		case 2: { // any frame, in pieces
			uint16_t cid = some_cid(h, byte());
			uint8_t frag = byte();
			size_t n = take(buf, sizeof buf);
			rig_frame(h, cid, buf, n, frag);
			break;
		}
		case 3: { // any ACL packet
			bool first = byte() & 1;
			size_t n = take(buf, sizeof buf);
			rig_acl_in(h, first, buf, n);
			rig_run();
			break;
		}
		case 4:
			user_connect(h);
			rig_run();
			break;
		case 5: // the user, on a channel it knows
			if (n_t) {
				int ch = T[byte() % n_t].ch;
				if (byte() & 1)
					user_send(ch);
				else
					bh_l2cap_close(&C, ch);
				rig_run();
			}
			break;
		case 6:
			rig_tick((uint64_t)byte() * SEC);
			break;
		case 7:
			if (byte() & 1) {
				if (bh_link_find(&L, h))
					rig_unlink(h);
			} else {
				link_up(li);
			}
			break;
		case 8:
			R.stall = !R.stall;
			rig_run();
			break;
		case 9:
			if (bh_link_find(&L, h))
				rig_encrypt(h);
			break;
		}
		if (R.broken)
			abort();
	}
	R.stall = false;
	rig_run();
	for (unsigned i = 0; i < 4; i++)
		bh_l2cap_link_down(&C, handles[i], g_now);
	for (unsigned i = 0; i < n_t; i++)
		if (T[i].live)
			abort();
	return 0;
}
