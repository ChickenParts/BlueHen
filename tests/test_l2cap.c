// L2CAP against a peer that is this file: every frame it sends is written out by hand,
// well formed or not, cut wherever a test likes. Time is made up: nothing here waits.
// Section numbers are Core 6.0 Vol 3 Part A.
#include "check.h"
#include "l2cap_rig.h"

// ---- what L2CAP told its users ----
enum { OPEN = 1, RX, CLOSED, WRITABLE };
struct ev {
	int what, ch, reason;
	void *arg;
	uint16_t mtu;
	size_t len;
	uint8_t data[BH_L2CAP_MTU];
};
#define NEV 256
static struct ev E[NEV];
static unsigned n_ev;
static void (*hook)(int what, int ch);

static struct ev *note(int what, void *arg, int ch)
{
	struct ev *e = &E[n_ev++ % NEV];
	e->what = what;
	e->arg = arg;
	e->ch = ch;
	e->len = 0;
	e->mtu = 0;
	e->reason = 0;
	return e;
}
static void on_open(void *arg, int ch, uint16_t mtu)
{
	note(OPEN, arg, ch)->mtu = mtu;
	if (hook)
		hook(OPEN, ch);
}
static void on_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	struct ev *e = note(RX, arg, ch);
	e->len = n;
	if (n && n <= sizeof e->data)
		memcpy(e->data, d, n);
	if (hook)
		hook(RX, ch);
}
static void on_closed(void *arg, int ch, int reason)
{
	note(CLOSED, arg, ch)->reason = reason;
	if (hook)
		hook(CLOSED, ch);
}
static void on_writable(void *arg, int ch)
{
	note(WRITABLE, arg, ch);
	if (hook)
		hook(WRITABLE, ch);
}
static const struct bh_chan_ops OPS = { on_open, on_rx, on_closed, on_writable };

static int count(int what)
{
	int n = 0;
	for (unsigned i = 0; i < n_ev && i < NEV; i++)
		n += E[i].what == what;
	return n;
}
static struct ev *last(int what)
{
	static struct ev none;
	for (unsigned i = n_ev < NEV ? n_ev : NEV; i > 0; i--)
		if (E[i - 1].what == what)
			return &E[i - 1];
	memset(&none, 0, sizeof none);
	return &none;
}
static int count_closed(int ch)
{
	int n = 0;
	for (unsigned i = 0; i < n_ev && i < NEV; i++)
		n += E[i].what == CLOSED && E[i].ch == ch;
	return n;
}
static void forget(void)
{
	n_ev = 0;
	R.n_pdu = R.taken = 0;
}

// ---- the peer ----
#define REJECT 0x01
#define CONN_REQ 0x02
#define CONN_RSP 0x03
#define CONF_REQ 0x04
#define CONF_RSP 0x05
#define DISC_REQ 0x06
#define DISC_RSP 0x07
#define ECHO_REQ 0x08
#define ECHO_RSP 0x09
#define INFO_REQ 0x0A
#define INFO_RSP 0x0B
#define PARAM_REQ 0x12
#define PARAM_RSP 0x13

#define CH 0x0041  // the classic link's handle
#define CH2 0x0042 // a second one
#define LEH 0x0003 // an LE link we made
#define LEP 0x0004 // an LE link made to us

static bool is_le(uint16_t h) { return h == LEH || h == LEP; }
static uint16_t sig_cid(uint16_t h) { return is_le(h) ? 5 : 1; }
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static void sig(uint16_t h, uint8_t code, uint8_t ident, const void *data, size_t n)
{
	uint8_t f[4 + 128] = { code, ident, (uint8_t)n, (uint8_t)(n >> 8) };
	if (n)
		memcpy(f + 4, data, n);
	rig_frame(h, sig_cid(h), f, 4 + n, 0);
}
#define SIG(h, code, ident, ...) \
	sig(h, code, ident, (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))
#define W(v) (uint8_t)(v), (uint8_t)((v) >> 8)

// The next frame we sent, or an empty one.
static struct pdu *pdu(void)
{
	static struct pdu none;
	if (R.taken == R.n_pdu) {
		memset(&none, 0, sizeof none);
		return &none;
	}
	return &R.pdu[R.taken++ % RIG_PDUS];
}
static bool quiet(void) { return R.taken == R.n_pdu; }

// The next frame is this signaling command, with this many bytes of data: its data.
struct cmd {
	bool ok;
	uint8_t ident;
	uint16_t len;
	uint8_t d[BH_L2CAP_MTU];
};
static struct cmd expect(uint16_t h, uint8_t code)
{
	struct cmd c = { 0 };
	const struct pdu *p = pdu();
	if (p->handle != h || p->cid != sig_cid(h) || p->len < 4 || p->data[0] != code || le16(p->data + 2) != p->len - 4)
		return c;
	c.ok = true;
	c.ident = p->data[1];
	c.len = (uint16_t)(p->len - 4);
	memcpy(c.d, p->data + 4, c.len);
	return c;
}
static bool bytes(const struct cmd *c, const void *want, size_t n) { return c->ok && c->len == n && !memcmp(c->d, want, n); }
#define IS(c, ...) bytes(&(c), (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))

// ---- setting up ----
static void boot(void)
{
	hook = NULL;
	rig_boot();
	n_ev = 0;
}
static void with_classic(void)
{
	boot();
	rig_classic(CH);
	forget();
}
// A channel the peer opens on our PSM 1. `theirs` is its CID; returns ours, 0 if refused.
static uint16_t peer_connects(uint16_t h, uint16_t psm, uint16_t theirs)
{
	R.taken = R.n_pdu;
	SIG(h, CONN_REQ, 7, W(psm), W(theirs));
	struct cmd c = expect(h, CONN_RSP);
	if (!c.ok || c.ident != 7 || c.len != 8 || le16(c.d + 4) != 0 || le16(c.d + 2) != theirs)
		return 0;
	return le16(c.d);
}
// Both configurations, after our request `req` for the channel we know as `ours`.
static void configure(uint16_t h, uint16_t ours, uint16_t mtu)
{
	struct cmd req = expect(h, CONF_REQ);
	SIG(h, CONF_REQ, 20, W(ours), W(0), 1, 2, W(mtu));
	struct cmd rsp = expect(h, CONF_RSP);
	CHECK(req.ok && rsp.ok);
	SIG(h, CONF_RSP, req.ident, W(ours), W(0), W(0));
}
static int open_ch; // the channel of the last open()
static uint16_t open_ours;
// PSM 1 served, and one channel of it open, the peer's CID 0x0050.
static void with_open(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, (void *)1) == 0);
	open_ours = peer_connects(CH, BH_PSM_SDP, 0x0050);
	CHECK(open_ours >= 0x40);
	configure(CH, open_ours, 900);
	open_ch = last(OPEN)->ch;
	CHECK(count(OPEN) == 1 && open_ch > 0 && last(OPEN)->mtu == 900);
	CHECK(quiet());
	forget();
}

static const uint8_t fill[4] = { 0, 0, 0x3F, 0 }; // an empty frame, to take up a buffer

// ---- registering ----
static void t_register(void)
{
	boot();
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL) == 0);
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL) == -BH_E_EXIST);
	CHECK(bh_l2cap_fixed(&C, 5, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_fixed(&C, 1, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_fixed(&C, 0x40, &OPS, NULL) == -BH_E_INVAL);
	// 4.2: a PSM is odd, and its upper byte even.
	CHECK(bh_l2cap_listen(&C, 0, false, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_listen(&C, 2, false, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_listen(&C, 0x0101, false, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == -BH_E_EXIST);
	for (unsigned i = 1; i < BH_L2CAP_SERVERS; i++)
		CHECK(bh_l2cap_listen(&C, (uint16_t)(0x1001 + 2 * i), true, &OPS, NULL) == 0);
	CHECK(bh_l2cap_listen(&C, 0x1201, true, &OPS, NULL) == -BH_E_NOBUFS);
}

// ---- fixed channels ----
static void t_fixed(void)
{
	boot();
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, (void *)4) == 0);
	CHECK(bh_l2cap_fixed(&C, BH_CID_SMP, &OPS, (void *)6) == 0);
	rig_classic(CH);
	CHECK(count(OPEN) == 0); // not on a classic link
	rig_le(LEH, true);
	CHECK(count(OPEN) == 2);
	int att = 0, smp = 0;
	for (unsigned i = 0; i < n_ev; i++)
		if (E[i].what == OPEN)
			*(E[i].arg == (void *)4 ? &att : &smp) = E[i].ch;
	CHECK(att > 0 && smp > 0 && att != smp);
	CHECK(bh_l2cap_handle(&C, att) == LEH && bh_l2cap_mtu(&C, att) == BH_L2CAP_MTU);
	forget();

	const uint8_t q[3] = { 2, 0x17, 0 };
	rig_frame(LEH, BH_CID_ATT, q, sizeof q, 0);
	CHECK(count(RX) == 1 && last(RX)->ch == att && last(RX)->len == 3 && !memcmp(last(RX)->data, q, 3));
	rig_frame(LEH, BH_CID_SMP, q, 2, 0);
	CHECK(count(RX) == 2 && last(RX)->ch == smp && last(RX)->len == 2);
	CHECK(bh_l2cap_send(&C, smp, "abc", 3) == 0);
	struct pdu *p = pdu();
	CHECK(p->handle == LEH && p->cid == BH_CID_SMP && p->len == 3 && !memcmp(p->data, "abc", 3));
	{ // many ACL packets on LE's small buffers
		static uint8_t big[200];
		for (unsigned i = 0; i < sizeof big; i++)
			big[i] = (uint8_t)i;
		CHECK(bh_l2cap_send(&C, att, big, sizeof big) == 0);
		rig_run();
		p = pdu();
		CHECK(p->len == sizeof big && !memcmp(p->data, big, sizeof big) && !R.broken);
	}

	bh_l2cap_close(&C, att); // 6.2.1: a fixed channel cannot be closed
	rig_run();
	CHECK(quiet() && count(CLOSED) == 0 && bh_l2cap_send(&C, att, "x", 1) == 0);

	rig_unlink(LEH);
	CHECK(count(CLOSED) == 2 && count_closed(att) == 1 && count_closed(smp) == 1);
	CHECK(last(CLOSED)->reason == BH_L2CAP_LINK);
	CHECK(bh_l2cap_send(&C, att, "x", 1) == -BH_E_NOENT && bh_l2cap_handle(&C, att) == -BH_E_NOENT);
	CHECK(bh_l2cap_mtu(&C, att) == 0);
	// the next link's channels have other names
	forget();
	rig_le(LEH, true);
	CHECK(count(OPEN) == 2 && last(OPEN)->ch != att && last(OPEN)->ch != smp);
	CHECK(bh_l2cap_send(&C, att, "x", 1) == -BH_E_NOENT);

	// a link reported twice has one set of channels; more links than there can be, none
	forget();
	bh_l2cap_link_up(&C, bh_link_find(&L, LEH), g_now);
	CHECK(count(OPEN) == 0);
	boot();
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL) == 0);
	for (uint16_t i = 0; i < BH_CONN_MAX + 2; i++) {
		struct bh_link l = { .used = true, .kind = BH_LE, .handle = (uint16_t)(1 + i) };
		bh_l2cap_link_up(&C, &l, g_now);
	}
	CHECK(count(OPEN) == BH_CONN_MAX);

	// no registration, no channel; an unknown channel is ignored (3)
	boot();
	rig_le(LEH, true);
	forget();
	rig_frame(LEH, BH_CID_ATT, q, 3, 0);
	CHECK(count(RX) == 0 && quiet() && C.st.unknown_cid == 1);
}

// ---- recombination (7.2.2) ----
static void t_recombination(void)
{
	static uint8_t d[BH_L2CAP_MTU + 4];
	for (unsigned i = 0; i < sizeof d; i++)
		d[i] = (uint8_t)(i * 7 + 1);
	with_open();

	// a frame cut into pieces of every size
	for (size_t frag = 1; frag <= 24; frag++) {
		forget();
		rig_frame(CH, open_ours, d, 20, frag);
		CHECK(count(RX) == 1 && last(RX)->len == 20 && !memcmp(last(RX)->data, d, 20));
	}
	// and in two at every byte
	for (size_t cut = 1; cut < 24; cut++) {
		uint8_t f[24] = { 20, 0, W(open_ours) };
		memcpy(f + 4, d, 20);
		forget();
		rig_acl_in(CH, true, f, cut);
		CHECK(count(RX) == 0);
		rig_acl_in(CH, false, f + cut, sizeof f - cut);
		CHECK(count(RX) == 1 && last(RX)->len == 20 && !memcmp(last(RX)->data, d, 20));
	}
	// an empty start, which controllers may send
	{
		uint8_t f[5] = { 1, 0, W(open_ours), 'z' };
		forget();
		rig_acl_in(CH, true, f, 0);
		rig_acl_in(CH, false, f, sizeof f);
		CHECK(count(RX) == 1 && last(RX)->len == 1 && last(RX)->data[0] == 'z');
	}
	unsigned dropped = C.st.dropped_frames;
	CHECK(dropped == 0);
	// an empty frame, and the largest
	forget();
	rig_frame(CH, open_ours, d, 0, 0);
	CHECK(count(RX) == 1 && last(RX)->len == 0);
	rig_frame(CH, open_ours, d, BH_L2CAP_MTU, 100);
	CHECK(count(RX) == 2 && last(RX)->len == BH_L2CAP_MTU && !memcmp(last(RX)->data, d, BH_L2CAP_MTU));

	// one byte too long: dropped, once, however it is cut
	forget();
	rig_frame(CH, open_ours, d, BH_L2CAP_MTU + 1, 100);
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 1);
	rig_frame(CH, open_ours, d, BH_L2CAP_MTU + 1, 1);
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 2);
	rig_frame(CH, open_ours, d, 5, 0);
	CHECK(count(RX) == 1 && C.st.dropped_frames == dropped + 2);

	// a continuation of nothing
	forget();
	dropped = C.st.dropped_frames;
	rig_acl_in(CH, false, d, 10);
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 1);
	// a start inside a frame: the old one is lost, the new one arrives
	uint8_t f[14] = { 10, 0, W(open_ours), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	rig_acl_in(CH, true, f, 7);
	rig_acl_in(CH, true, f, sizeof f);
	CHECK(count(RX) == 1 && last(RX)->len == 10 && C.st.dropped_frames == dropped + 2);
	// more than the frame said
	forget();
	rig_acl_in(CH, true, f, 7);
	rig_acl_in(CH, false, d, 8);
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 3);
	rig_acl_in(CH, false, d, 3); // what is left of it belongs to nothing
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 4);
	// and more than it said, all in the first piece
	uint8_t g[9] = { 1, 0, W(open_ours), 1, 2, 3, 4, 5 };
	rig_acl_in(CH, true, g, sizeof g);
	CHECK(count(RX) == 0 && C.st.dropped_frames == dropped + 5);
	rig_frame(CH, open_ours, d, 5, 2);
	CHECK(count(RX) == 1);
}

// ---- a channel the peer opens ----
static void t_incoming(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, (void *)1) == 0);
	SIG(CH, CONN_REQ, 9, W(BH_PSM_SDP), W(0x0070));
	struct cmd rsp = expect(CH, CONN_RSP);
	CHECK(rsp.ok && rsp.ident == 9 && rsp.len == 8);
	uint16_t ours = le16(rsp.d);
	CHECK(ours >= 0x40 && le16(rsp.d + 2) == 0x70 && le16(rsp.d + 4) == 0 && le16(rsp.d + 6) == 0);
	struct cmd req = expect(CH, CONF_REQ); // our MTU, which is not the default 672 (5.1)
	CHECK(req.ident != 0 && IS(req, W(0x70), W(0), 1, 2, W(BH_L2CAP_MTU)));
	CHECK(quiet() && count(OPEN) == 0);

	SIG(CH, CONF_REQ, 10, W(ours), W(0)); // no options: MTU 672
	struct cmd c = expect(CH, CONF_RSP);
	CHECK(c.ident == 10 && IS(c, W(0x70), W(0), W(0), 1, 2, W(672)));
	CHECK(count(OPEN) == 0);
	SIG(CH, CONF_RSP, req.ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 1 && last(OPEN)->mtu == 672 && last(OPEN)->arg == (void *)1 && quiet());
	int ch = last(OPEN)->ch;
	CHECK(bh_l2cap_handle(&C, ch) == CH && bh_l2cap_mtu(&C, ch) == 672);

	CHECK(bh_l2cap_send(&C, ch, "hello", 5) == 0);
	struct pdu *p = pdu();
	CHECK(p->handle == CH && p->cid == 0x70 && p->len == 5 && !memcmp(p->data, "hello", 5));
	static const uint8_t big[700];
	CHECK(bh_l2cap_send(&C, ch, big, 672) == 0 && pdu()->len == 672);
	CHECK(bh_l2cap_send(&C, ch, big, 673) == -BH_E_INVAL && quiet());
	CHECK(bh_l2cap_send(&C, ch, big, 0) == 0 && pdu()->len == 0);
	rig_frame(CH, ours, (const uint8_t *)"there", 5, 0);
	CHECK(count(RX) == 1 && last(RX)->ch == ch && !memcmp(last(RX)->data, "there", 5));

	SIG(CH, DISC_REQ, 11, W(ours), W(0x70));
	c = expect(CH, DISC_RSP);
	CHECK(c.ident == 11 && IS(c, W(ours), W(0x70)));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_PEER);
	CHECK(bh_l2cap_send(&C, ch, "x", 1) == -BH_E_NOENT);
	forget();
	rig_frame(CH, ours, big, 3, 0);
	CHECK(count(RX) == 0 && quiet());
}

// ---- a channel we open ----
static void t_outgoing(void)
{
	with_classic();
	CHECK(bh_l2cap_connect(&C, 0x99, BH_PSM_SDP, &OPS, NULL) == -BH_E_NOENT);
	CHECK(bh_l2cap_connect(&C, CH, 2, &OPS, NULL) == -BH_E_INVAL);
	rig_le(LEH, true);
	forget();
	CHECK(bh_l2cap_connect(&C, LEH, BH_PSM_SDP, &OPS, NULL) == -BH_E_INVAL);
	CHECK(quiet());

	int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, (void *)2);
	CHECK(ch > 0 && bh_l2cap_handle(&C, ch) == CH);
	struct cmd req = expect(CH, CONN_REQ);
	CHECK(req.ok && req.ident != 0 && req.len == 4 && le16(req.d) == BH_PSM_SDP && le16(req.d + 2) >= 0x40);
	uint16_t ours = le16(req.d + 2);
	CHECK(bh_l2cap_send(&C, ch, "x", 1) == -BH_E_PIPE);
	// "pending" first (4.3): the channel numbers may say anything
	SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(1), W(2));
	CHECK(count(CLOSED) == 0 && quiet());
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	struct cmd conf = expect(CH, CONF_REQ);
	CHECK(IS(conf, W(0x90), W(0), 1, 2, W(BH_L2CAP_MTU)) && conf.ident != req.ident);
	// our response first, then the peer's request
	SIG(CH, CONF_RSP, conf.ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 0);
	SIG(CH, CONF_REQ, 30, W(ours), W(0), 1, 2, W(48));
	struct cmd c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x90), W(0), W(0), 1, 2, W(48)));
	CHECK(count(OPEN) == 1 && last(OPEN)->ch == ch && last(OPEN)->mtu == 48 && last(OPEN)->arg == (void *)2);

	bh_l2cap_close(&C, ch);
	struct cmd d = expect(CH, DISC_REQ);
	CHECK(IS(d, W(0x90), W(ours)));
	CHECK(count(CLOSED) == 0 && bh_l2cap_send(&C, ch, "x", 1) == -BH_E_PIPE);
	rig_frame(CH, ours, (const uint8_t *)"late", 4, 0);
	CHECK(count(RX) == 0);
	bh_l2cap_close(&C, ch); // again: nothing
	rig_run();
	CHECK(quiet());
	SIG(CH, DISC_RSP, d.ident, W(0x90), W(ours));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_LOCAL);
	bh_l2cap_close(&C, ch);
	rig_run();
	CHECK(quiet() && count(CLOSED) == 1);

	// a peer's MTU above ours is cut to ours
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	ours = le16(req.d + 2);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	forget();
	rig_run();
	SIG(CH, CONF_REQ, 31, W(ours), W(0), 1, 2, W(0xFFFF));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x90), W(0), W(0), 1, 2, W(BH_L2CAP_MTU)) && bh_l2cap_mtu(&C, ch) == BH_L2CAP_MTU);
}

static void t_refused(void)
{
	static const struct {
		uint16_t result;
		int reason;
	} t[] = { { 2, BH_L2CAP_REFUSED_PSM }, { 3, BH_L2CAP_REFUSED_SECURITY }, { 4, BH_L2CAP_REFUSED_RESOURCES },
		  { 6, BH_L2CAP_REFUSED },     { 7, BH_L2CAP_REFUSED },          { 0x55, BH_L2CAP_REFUSED } };
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		with_classic();
		int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
		struct cmd req = expect(CH, CONN_REQ);
		SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(t[i].result), W(0));
		CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == t[i].reason && quiet());
		CHECK(bh_l2cap_send(&C, ch, "x", 1) == -BH_E_NOENT);
	}
	// an answer that makes no channel: a CID outside the dynamic range
	with_classic();
	int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	struct cmd req = expect(CH, CONN_REQ);
	SIG(CH, CONN_RSP, req.ident, W(0x3F), req.d[2], req.d[3], W(0), W(0));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_PROTOCOL && quiet());
	// or one already in use
	with_open();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	SIG(CH, CONN_RSP, req.ident, W(0x50), req.d[2], req.d[3], W(0), W(0));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_PROTOCOL && quiet());
	CHECK(bh_l2cap_send(&C, open_ch, "x", 1) == 0);
	// Command Reject instead of an answer (4.1)
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	SIG(CH, REJECT, (uint8_t)(req.ident + 1), W(0));
	CHECK(count(CLOSED) == 0);
	SIG(CH, REJECT, req.ident, W(0));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_REFUSED);
}

// ---- who may reach what ----
static int n_unencrypted;
static void on_unencrypted(void *ctx, uint16_t handle)
{
	CHECK(ctx == &n_unencrypted && handle == CH);
	n_unencrypted++;
}
// GAP (Vol 3 Part C 5.2.2.2) has such a link ended: the owner hears of every request
// for a service other than SDP on a link that is not encrypted.
static void t_unencrypted_told(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	CHECK(bh_l2cap_listen(&C, 0x0011, false, &OPS, NULL) == 0);
	bh_l2cap_on_unencrypted(&C, on_unencrypted, &n_unencrypted);
	n_unencrypted = 0;
	CHECK(peer_connects(CH, BH_PSM_SDP, 0x50) != 0 && n_unencrypted == 0);
	SIG(CH, CONN_REQ, 3, W(0x0011), W(0x51));
	expect(CH, CONN_RSP);
	CHECK(n_unencrypted == 1);
	SIG(CH, CONN_REQ, 4, W(0x0033), W(0x52)); // also one we do not serve
	expect(CH, CONN_RSP);
	CHECK(n_unencrypted == 2);
	rig_encrypt(CH);
	forget();
	CHECK(peer_connects(CH, 0x0011, 0x53) != 0 && n_unencrypted == 2);
}

static void t_security(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	CHECK(bh_l2cap_listen(&C, 0x0011, false, &OPS, NULL) == 0); // asks for nothing, still not reachable
	CHECK(bh_l2cap_listen(&C, 0x1001, true, &OPS, NULL) == 0);
	const uint16_t psm[2] = { 0x0011, 0x1001 };
	for (int i = 0; i < 2; i++) {
		SIG(CH, CONN_REQ, 3, W(psm[i]), W(0x50));
		struct cmd c = expect(CH, CONN_RSP);
		CHECK(IS(c, W(0), W(0x50), W(3), W(0))); // 4.3: refused, security block
		CHECK(quiet());
	}
	CHECK(bh_l2cap_connect(&C, CH, 0x0011, &OPS, NULL) == -BH_E_INVAL);
	SIG(CH, CONN_REQ, 4, W(0x0033), W(0x50));
	struct cmd c = expect(CH, CONN_RSP);
	CHECK(IS(c, W(0), W(0x50), W(2), W(0))); // no such PSM
	CHECK(peer_connects(CH, BH_PSM_SDP, 0x50) != 0);

	rig_encrypt(CH);
	forget();
	CHECK(peer_connects(CH, 0x0011, 0x51) != 0);
	CHECK(peer_connects(CH, 0x1001, 0x52) != 0);
	CHECK(bh_l2cap_connect(&C, CH, 0x0011, &OPS, NULL) > 0);

	// SDP's server too, if it asks for it
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, true, &OPS, NULL) == 0);
	CHECK(peer_connects(CH, BH_PSM_SDP, 0x50) == 0);
}

static void t_channel_numbers(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	SIG(CH, CONN_REQ, 2, W(BH_PSM_SDP), W(0x3F));
	struct cmd c = expect(CH, CONN_RSP);
	CHECK(IS(c, W(0), W(0x3F), W(6), W(0))); // invalid Source CID
	SIG(CH, CONN_REQ, 2, W(BH_PSM_SDP), W(0));
	c = expect(CH, CONN_RSP);
	CHECK(IS(c, W(0), W(0), W(6), W(0)) && quiet());
	uint16_t ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	CHECK(ours != 0 && expect(CH, CONF_REQ).ok);
	// the same request again gets the same answer, and no second channel (4)
	SIG(CH, CONN_REQ, 7, W(BH_PSM_SDP), W(0x50));
	c = expect(CH, CONN_RSP);
	CHECK(IS(c, W(ours), W(0x50), W(0), W(0)) && quiet());
	// another request with a CID in use does not
	SIG(CH, CONN_REQ, 8, W(BH_PSM_SDP), W(0x50));
	c = expect(CH, CONN_RSP);
	CHECK(IS(c, W(0), W(0x50), W(7), W(0)) && quiet());
	// the same CID on another link is another channel (2.1)
	rig_classic(CH2);
	forget();
	CHECK(peer_connects(CH2, BH_PSM_SDP, 0x50) != 0);
}

// ---- configuration (4.4, 4.5, 5, 7.1) ----
// An incoming channel, waiting for the peer's configuration. Our request is `ours_req`.
static uint16_t with_config(uint8_t *ours_req)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	uint16_t ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	struct cmd req = expect(CH, CONF_REQ);
	CHECK(ours && req.ok);
	if (ours_req)
		*ours_req = req.ident;
	return ours;
}

static void t_config_options(void)
{
	uint8_t ident;
	uint16_t ours = with_config(&ident);
	// unknown option: refused, and named. A hint (top bit) is ignored.
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 0x88, 1, 0xAA, 0x33, 2, 0xBB, 0xCC, 1, 2, W(100));
	struct cmd c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(3), 0x33, 2, 0xBB, 0xCC));
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 0x88, 1, 0xAA, 1, 2, W(100));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(100)));

	// a long unknown option is still named
	ours = with_config(&ident);
	{
		uint8_t q[4 + 2 + 60] = { W(ours), W(0), 0x34, 60 };
		sig(CH, CONF_REQ, 1, q, sizeof q);
	}
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(3), 0x34, 0));

	// 5.1: at least 48
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 1, 2, W(47));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(1), 1, 2, W(48)) && count(OPEN) == 0);
	SIG(CH, CONF_REQ, 2, W(ours), W(0), 1, 2, W(48));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(48)));
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 1 && last(OPEN)->mtu == 48);

	// 5.4: only basic mode; asked for another again, we leave
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 4, 9, 3, 8, 3, W(1000), W(2000), W(100));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(1), 4, 9, 0, 0, 0, W(0), W(0), W(0)));
	SIG(CH, CONF_REQ, 2, W(ours), W(0), 4, 9, 4, 8, 3, W(1000), W(2000), W(100));
	c = expect(CH, CONF_RSP);
	struct cmd d = expect(CH, DISC_REQ);
	CHECK(c.ok && le16(c.d + 4) == 1 && IS(d, W(0x50), W(ours)));
	SIG(CH, DISC_RSP, d.ident, W(0x50), W(ours));
	CHECK(count(CLOSED) == 0 && count(OPEN) == 0); // never told of it
	// a window size of the wrong length
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 7, 1, 0);
	c = expect(CH, CONF_RSP);
	CHECK(c.ok && le16(c.d + 4) == 2);
	// basic mode asked for is fine, as are flush timeout, best-effort QoS and FCS
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 4, 9, 0, 0, 0, W(0), W(0), W(0), 2, 2, W(0xFFFF), 5, 1, 1, 7, 2, W(0),
	    3, 22, 0, 1, W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0));
	c = expect(CH, CONF_RSP);
	CHECK(c.ok && le16(c.d + 4) == 0);
	// guaranteed service is not ours to give (5.3)
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 3, 22, 0, 2, W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0), W(0));
	c = expect(CH, CONF_RSP);
	CHECK(c.ok && le16(c.d + 4) == 1 && c.len == 6 + 24 && c.d[6] == 3 && c.d[7] == 22 && c.d[9] == 1);
	// an extended flow specification was never offered (5.6)
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 6, 16, 1, 1, W(0), W(0), W(0), W(0), W(0), W(0), W(0));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(2)));

	// options that do not add up: rejected, nothing read past them
	static const uint8_t bad[][5] = {
		{ 1 },                // half a header
		{ 1, 2, 100 },        // short of its data
		{ 1, 1, 100 },        // an MTU of one byte
		{ 2, 1, 0 },          // flush timeout of one
		{ 5, 2, 0, 0 },       // FCS of two
		{ 4, 1, 0 },          // mode of one
		{ 3, 1, 1 },          // QoS of one
		{ 0x40, 250 },        // unknown, and longer than the packet
		{ 0x80, 250 },        // a hint, too
	};
	static const uint8_t bad_len[] = { 1, 3, 3, 3, 4, 3, 3, 2, 2 };
	for (unsigned i = 0; i < sizeof bad_len; i++) {
		ours = with_config(&ident);
		uint8_t q[4 + 5] = { W(ours), W(0) };
		memcpy(q + 4, bad[i], bad_len[i]);
		sig(CH, CONF_REQ, 1, q, 4u + bad_len[i]);
		c = expect(CH, CONF_RSP);
		CHECK(IS(c, W(0x50), W(0), W(2)));
	}
	// refused twice: we leave
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0), 1, 2, W(2));
	CHECK(expect(CH, CONF_RSP).ok && quiet());
	SIG(CH, CONF_REQ, 2, W(ours), W(0), 1, 2, W(2));
	CHECK(expect(CH, CONF_RSP).ok && expect(CH, DISC_REQ).ok);
}

static void t_config_pieces(void)
{
	uint8_t ident;
	uint16_t ours = with_config(&ident);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0));
	// flag C: more to come. Each piece is answered, with the flag (4.4, 4.5).
	SIG(CH, CONF_REQ, 1, W(ours), W(1), 1, 2, W(200));
	struct cmd c = expect(CH, CONF_RSP);
	CHECK(c.ident == 1 && IS(c, W(0x50), W(1), W(0)) && count(OPEN) == 0);
	SIG(CH, CONF_REQ, 2, W(ours), W(1), 2, 2, W(0xFFFF));
	c = expect(CH, CONF_RSP);
	CHECK(c.ident == 2 && IS(c, W(0x50), W(1), W(0)) && count(OPEN) == 0);
	SIG(CH, CONF_REQ, 3, W(ours), W(0));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(200)));
	CHECK(count(OPEN) == 1 && last(OPEN)->mtu == 200);

	// one bad piece spoils the whole
	ours = with_config(&ident);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0));
	SIG(CH, CONF_REQ, 1, W(ours), W(1), 0x33, 0);
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(1), W(3), 0x33, 0));
	SIG(CH, CONF_REQ, 2, W(ours), W(0), 1, 2, W(200));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(2)) && count(OPEN) == 0);
	// and the next try starts clean
	SIG(CH, CONF_REQ, 3, W(ours), W(0), 1, 2, W(300));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(300)) && count(OPEN) == 1 && last(OPEN)->mtu == 300);
}

static void t_config_response(void)
{
	// C set in the response: ask for the rest with empty requests (4.4)
	uint8_t ident;
	uint16_t ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0));
	CHECK(expect(CH, CONF_RSP).ok);
	SIG(CH, CONF_RSP, ident, W(ours), W(1), W(0));
	struct cmd again = expect(CH, CONF_REQ);
	CHECK(again.ident != ident && IS(again, W(0x50), W(0)) && count(OPEN) == 0);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0)); // the old identifier: ignored
	CHECK(count(OPEN) == 0);
	SIG(CH, CONF_RSP, again.ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 1);

	// pending, then success with the same identifier
	ours = with_config(&ident);
	SIG(CH, CONF_REQ, 1, W(ours), W(0));
	CHECK(expect(CH, CONF_RSP).ok);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(4));
	CHECK(count(OPEN) == 0 && quiet());
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 1);

	// our MTU refused: nothing to offer instead
	for (unsigned result = 1; result <= 5; result++) {
		if (result == 4)
			continue;
		ours = with_config(&ident);
		SIG(CH, CONF_RSP, ident, W(ours), W(0), W(result));
		struct cmd d = expect(CH, DISC_REQ);
		CHECK(IS(d, W(0x50), W(ours)));
		SIG(CH, DISC_RSP, d.ident, W(0x50), W(ours));
		CHECK(count(CLOSED) == 0 && count(OPEN) == 0);
	}
	// an outgoing channel hears why
	with_classic();
	int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	struct cmd req = expect(CH, CONN_REQ);
	ours = le16(req.d + 2);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	struct cmd conf = expect(CH, CONF_REQ);
	SIG(CH, CONF_RSP, conf.ident, W(ours), W(0), W(2));
	struct cmd d = expect(CH, DISC_REQ);
	SIG(CH, DISC_RSP, d.ident, W(0x90), W(ours));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_CONFIG);
	// Command Reject of our request: the channel is not there
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	ours = le16(req.d + 2);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	conf = expect(CH, CONF_REQ);
	SIG(CH, REJECT, conf.ident, W(2), W(0x90), W(ours));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_PROTOCOL && quiet());
	// any other reason: we close it ourselves
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	ours = le16(req.d + 2);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	conf = expect(CH, CONF_REQ);
	SIG(CH, REJECT, conf.ident, W(0));
	CHECK(expect(CH, DISC_REQ).ok);
}

// 6.1.5: an open channel configured again.
static void t_reconfigure(void)
{
	with_open();
	SIG(CH, CONF_REQ, 40, W(open_ours), W(0), 1, 2, W(100));
	struct cmd c = expect(CH, CONF_RSP);
	struct cmd req = expect(CH, CONF_REQ);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(100)) && IS(req, W(0x50), W(0), 1, 2, W(BH_L2CAP_MTU)));
	CHECK(bh_l2cap_mtu(&C, open_ch) == 100);
	// data stops going out, not coming in (7.1)
	CHECK(bh_l2cap_send(&C, open_ch, "x", 1) == -BH_E_AGAIN && quiet());
	rig_run();
	CHECK(count(WRITABLE) == 0);
	rig_frame(CH, open_ours, (const uint8_t *)"in", 2, 0);
	CHECK(count(RX) == 1);
	SIG(CH, CONF_RSP, req.ident, W(open_ours), W(0), W(0));
	CHECK(count(WRITABLE) == 1 && last(WRITABLE)->ch == open_ch && count(OPEN) == 0);
	CHECK(bh_l2cap_send(&C, open_ch, "x", 1) == 0 && pdu()->len == 1);

	// one we do not like leaves the channel as it was
	with_open();
	SIG(CH, CONF_REQ, 41, W(open_ours), W(0), 1, 2, W(10));
	c = expect(CH, CONF_RSP);
	CHECK(c.ok && le16(c.d + 4) == 1 && quiet());
	CHECK(bh_l2cap_mtu(&C, open_ch) == 900 && bh_l2cap_send(&C, open_ch, "x", 1) == 0);

	// with no MTU option the last one stands
	with_open();
	SIG(CH, CONF_REQ, 42, W(open_ours), W(0));
	c = expect(CH, CONF_RSP);
	CHECK(IS(c, W(0x50), W(0), W(0), 1, 2, W(900)) && bh_l2cap_mtu(&C, open_ch) == 900);
	// and no answer to our request ends it after 30 s
	rig_run();
	rig_tick(29 * SEC);
	CHECK(count(CLOSED) == 0);
	rig_tick(2 * SEC);
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_TIMEOUT);
}

// ---- the signaling channels themselves (4) ----
static void t_signals(void)
{
	with_classic();
	static const uint8_t unknown[] = { 0x00, 0x0C, 0x11, 0x14, 0x17, 0x19, 0x1B, 0x7F, 0xFF, PARAM_REQ };
	for (unsigned i = 0; i < sizeof unknown; i++) {
		SIG(CH, unknown[i], 5, 1, 0, 1, 0, 1, 0, 1, 0);
		struct cmd c = expect(CH, REJECT);
		CHECK(c.ident == 5 && IS(c, W(0))); // command not understood
		CHECK(quiet());
	}
	// answers nobody asked for are not answered (4.1)
	static const uint8_t rsp[] = { REJECT, CONN_RSP, CONF_RSP, DISC_RSP, ECHO_RSP, INFO_RSP, PARAM_RSP, 0x15, 0x16,
				       0x18, 0x1A };
	for (unsigned i = 0; i < sizeof rsp; i++) {
		SIG(CH, rsp[i], 5, W(0x40), W(0x40), W(0), W(0));
		CHECK(quiet());
	}
	// identifier 0 is no identifier
	SIG(CH, ECHO_REQ, 0, 1);
	CHECK(quiet());
	// echo: the data comes back, if it is not too much
	SIG(CH, ECHO_REQ, 6, 'a', 'b', 'c');
	struct cmd c = expect(CH, ECHO_RSP);
	CHECK(c.ident == 6 && IS(c, 'a', 'b', 'c'));
	sig(CH, ECHO_REQ, 6, NULL, 0);
	c = expect(CH, ECHO_RSP);
	CHECK(c.ok && c.len == 0);
	{
		uint8_t q[100] = { 0 };
		sig(CH, ECHO_REQ, 6, q, 44);
		c = expect(CH, ECHO_RSP);
		CHECK(c.ok && c.len == 44);
		sig(CH, ECHO_REQ, 6, q, 45);
		c = expect(CH, ECHO_RSP);
		CHECK(c.ok && c.len == 0);
	}
	// 4.10, 4.11: features (bit 7: fixed channels), fixed channels (signaling only)
	SIG(CH, INFO_REQ, 7, W(2));
	c = expect(CH, INFO_RSP);
	CHECK(c.ident == 7 && IS(c, W(2), W(0), 0x80, 0, 0, 0));
	SIG(CH, INFO_REQ, 8, W(3));
	c = expect(CH, INFO_RSP);
	CHECK(IS(c, W(3), W(0), 0x02, 0, 0, 0, 0, 0, 0, 0));
	SIG(CH, INFO_REQ, 9, W(1));
	c = expect(CH, INFO_RSP);
	CHECK(IS(c, W(1), W(1))); // not supported
	SIG(CH, INFO_REQ, 9, W(0x99));
	c = expect(CH, INFO_RSP);
	CHECK(IS(c, W(0x99), W(1)));

	// wrong lengths (4)
	static const struct {
		uint8_t code, len;
	} wrong[] = { { CONN_REQ, 3 }, { CONN_REQ, 5 }, { CONF_REQ, 3 }, { DISC_REQ, 3 }, { DISC_REQ, 5 },
		      { INFO_REQ, 1 }, { INFO_REQ, 3 } };
	for (unsigned i = 0; i < sizeof wrong / sizeof *wrong; i++) {
		uint8_t q[5] = { 1, 0, 0x40, 0, 0 };
		sig(CH, wrong[i].code, 3, q, wrong[i].len);
		c = expect(CH, REJECT);
		CHECK(c.ident == 3 && IS(c, W(0)));
	}
	// a short response is nothing
	static const struct {
		uint8_t code, len;
	} short_rsp[] = { { CONN_RSP, 7 }, { CONF_RSP, 5 }, { DISC_RSP, 3 }, { REJECT, 1 } };
	unsigned bad = C.st.bad_signals;
	for (unsigned i = 0; i < 4; i++) {
		uint8_t q[8] = { 0 };
		sig(CH, short_rsp[i].code, 3, q, short_rsp[i].len);
		CHECK(quiet() && C.st.bad_signals == ++bad);
	}

	// several commands in one frame are all answered
	const uint8_t two[] = { ECHO_REQ, 1, 1, 0, 'x', INFO_REQ, 2, 2, 0, 2, 0 };
	rig_frame(CH, 1, two, sizeof two, 0);
	struct cmd a = expect(CH, ECHO_RSP), b = expect(CH, INFO_RSP);
	CHECK(a.ident == 1 && IS(a, 'x') && b.ident == 2 && b.ok && quiet());
	// a length that runs past the frame: what came before stands, the rest is not read
	const uint8_t over[] = { ECHO_REQ, 1, 0, 0, ECHO_REQ, 2, 9, 0, 1, 2 };
	rig_frame(CH, 1, over, sizeof over, 0);
	a = expect(CH, ECHO_RSP);
	b = expect(CH, REJECT);
	CHECK(a.ident == 1 && a.ok && b.ident == 2 && b.ok && quiet() && C.st.bad_signals == ++bad);
	// a scrap at the end, and a frame that is only a scrap
	const uint8_t scrap[] = { ECHO_REQ, 1, 0, 0, ECHO_REQ, 2, 0 };
	rig_frame(CH, 1, scrap, sizeof scrap, 0);
	CHECK(expect(CH, ECHO_RSP).ok && quiet() && C.st.bad_signals == ++bad);
	rig_frame(CH, 1, scrap, 3, 0);
	CHECK(quiet() && C.st.bad_signals == ++bad);

	// longer than we take: Command Reject with what we do (4.1)
	static uint8_t huge[BH_L2CAP_MTU + 20] = { ECHO_REQ, 0x21 };
	huge[2] = (uint8_t)(sizeof huge - 4);
	huge[3] = (uint8_t)((sizeof huge - 4) >> 8);
	for (size_t frag = 1; frag <= 9; frag += 4) {
		rig_frame(CH, 1, huge, sizeof huge, frag);
		c = expect(CH, REJECT);
		CHECK(c.ident == 0x21 && IS(c, W(1), W(BH_L2CAP_MTU)) && quiet());
	}
	huge[0] = ECHO_RSP;
	rig_frame(CH, 1, huge, sizeof huge, 100);
	CHECK(quiet());
	huge[0] = ECHO_REQ;
	huge[1] = 0;
	rig_frame(CH, 1, huge, sizeof huge, 100);
	CHECK(quiet());

	// LE: one command a frame, and only LE's
	rig_le(LEH, true);
	forget();
	const uint8_t pair[] = { 0x08, 1, 0, 0, 0x08, 2, 0, 0 };
	bad = C.st.bad_signals;
	rig_frame(LEH, 5, pair, sizeof pair, 0);
	CHECK(quiet() && C.st.bad_signals == bad + 1);
	static const uint8_t classic[] = { CONN_REQ, CONF_REQ, ECHO_REQ, INFO_REQ, 0x14, 0x17 };
	for (unsigned i = 0; i < sizeof classic; i++) {
		SIG(LEH, classic[i], 4, W(1), W(0x40));
		c = expect(LEH, REJECT);
		CHECK(c.ident == 4 && IS(c, W(0)) && quiet());
	}
	// a channel number that is not a channel, on LE
	SIG(LEH, DISC_REQ, 4, W(0x40), W(0x41));
	c = expect(LEH, REJECT);
	CHECK(IS(c, W(2), W(0x40), W(0x41)));
	// the other signaling channel is nobody's
	unsigned unknown_cid = C.st.unknown_cid;
	rig_frame(LEH, 1, pair, 4, 0);
	rig_frame(CH, 5, pair, 4, 0);
	CHECK(quiet() && C.st.unknown_cid == unknown_cid + 2);
}

// ---- channels that are not theirs ----
static void t_not_theirs(void)
{
	with_open();
	rig_classic(CH2);
	CHECK(bh_l2cap_connect(&C, CH2, BH_PSM_SDP, &OPS, NULL) > 0);
	struct cmd req = expect(CH2, CONN_REQ);
	uint16_t ours = le16(req.d + 2);
	forget();
	// the other link answers for it, and closes and configures it
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	SIG(CH, CONN_RSP, req.ident, W(0), W(ours), W(2), W(0));
	CHECK(quiet() && count(CLOSED) == 0);
	SIG(CH, DISC_REQ, 2, W(ours), W(0x90));
	struct cmd c = expect(CH, REJECT);
	CHECK(IS(c, W(2), W(ours), W(0x90))); // invalid CID: ours, theirs
	SIG(CH, CONF_REQ, 3, W(ours), W(0));
	c = expect(CH, REJECT);
	CHECK(IS(c, W(2), W(ours), W(0)));
	rig_frame(CH, ours, (const uint8_t *)"x", 1, 0);
	CHECK(count(RX) == 0);
	// before the channel is made, its own link can do none of that either
	SIG(CH2, CONF_REQ, 3, W(ours), W(0));
	CHECK(expect(CH2, REJECT).ok);
	SIG(CH2, DISC_REQ, 3, W(ours), W(0));
	CHECK(expect(CH2, REJECT).ok && count(CLOSED) == 0);
	rig_frame(CH2, ours, (const uint8_t *)"x", 1, 0);
	CHECK(count(RX) == 0);
	// a wrong identifier, and success for a channel that is not the one asked
	SIG(CH2, CONN_RSP, (uint8_t)(req.ident + 1), W(0x90), W(ours), W(0), W(0));
	SIG(CH2, CONN_RSP, req.ident, W(0x90), W(ours + 1), W(0), W(0));
	CHECK(quiet() && count(CLOSED) == 0);
	SIG(CH2, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	CHECK(expect(CH2, CONF_REQ).ok);

	// our open channel: a disconnect must name both ends (4.6)
	SIG(CH, DISC_REQ, 4, W(open_ours), W(0x51));
	CHECK(quiet() && count(CLOSED) == 0);
	CHECK(bh_l2cap_send(&C, open_ch, "x", 1) == 0);
	forget();
	// and so must the answer to ours (4.7)
	bh_l2cap_close(&C, open_ch);
	struct cmd d = expect(CH, DISC_REQ);
	SIG(CH, DISC_RSP, (uint8_t)(d.ident + 1), W(0x50), W(open_ours));
	SIG(CH, DISC_RSP, d.ident, W(0x51), W(open_ours));
	SIG(CH, DISC_RSP, d.ident, W(0x50), W(open_ours + 1));
	SIG(CH2, DISC_RSP, d.ident, W(0x50), W(open_ours));
	CHECK(count(CLOSED) == 0);
	// a configuration of a channel on its way out is turned away (6.1.6)
	SIG(CH, CONF_REQ, 6, W(open_ours), W(0));
	c = expect(CH, REJECT);
	CHECK(IS(c, W(2), W(open_ours), W(0)));
	// both close at once
	SIG(CH, DISC_REQ, 7, W(open_ours), W(0x50));
	CHECK(expect(CH, DISC_RSP).ok && count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_LOCAL);
	SIG(CH, DISC_RSP, d.ident, W(0x50), W(open_ours));
	CHECK(count(CLOSED) == 1);
}

// ---- limits ----
static void t_limits(void)
{
	boot();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	rig_classic(CH);
	rig_classic(CH2);
	forget();
	for (uint16_t i = 0; i < BH_CHANNELS_PER_LINK; i++)
		CHECK(peer_connects(CH, BH_PSM_SDP, (uint16_t)(0x40 + i)) != 0);
	SIG(CH, CONN_REQ, 60, W(BH_PSM_SDP), W(0x70));
	struct cmd c;
	do
		c = expect(CH, CONN_RSP);
	while (!c.ok && !quiet());
	CHECK(IS(c, W(0), W(0x70), W(4), W(0))); // no resources
	CHECK(bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL) == -BH_E_NOBUFS);
	rig_encrypt(CH); // a PSM must be odd, with an even upper byte (4.2)
	CHECK(bh_l2cap_connect(&C, CH, 0x1002, &OPS, NULL) == -BH_E_INVAL);
	CHECK(bh_l2cap_connect(&C, CH, 0x0101, &OPS, NULL) == -BH_E_INVAL);
	forget();
	for (uint16_t i = 0; i < BH_CHANNELS_PER_LINK; i++)
		CHECK(peer_connects(CH2, BH_PSM_SDP, (uint16_t)(0x40 + i)) != 0);

	// greedy links cannot take what is kept for another
	boot();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	for (uint16_t l = 0; l < 5; l++)
		rig_classic((uint16_t)(CH + l));
	unsigned got[5] = { 0 }, all = 0;
	for (uint16_t l = 0; l < 5; l++) {
		for (uint16_t i = 0; i < BH_CHANNELS_PER_LINK + 2; i++) {
			R.n_pdu = R.taken = 0;
			got[l] += peer_connects((uint16_t)(CH + l), BH_PSM_SDP, (uint16_t)(0x40 + i)) != 0;
		}
		all += got[l];
	}
	CHECK(got[0] == BH_CHANNELS_PER_LINK && got[1] == BH_CHANNELS_PER_LINK && got[2] == BH_CHANNELS_PER_LINK);
	CHECK(got[3] == BH_CHANNELS_MAX - 3 * BH_CHANNELS_PER_LINK - BH_CHANNELS_RESERVED);
	CHECK(got[4] == BH_CHANNELS_RESERVED && all == BH_CHANNELS_MAX);
	// ours count against the same room, and a free one can be had again
	CHECK(bh_l2cap_connect(&C, CH + 4, BH_PSM_SDP, &OPS, NULL) == -BH_E_NOBUFS);
	rig_unlink(CH);
	CHECK(bh_l2cap_connect(&C, CH + 4, BH_PSM_SDP, &OPS, NULL) > 0);
}

// ---- time (6.2, 7.1.4) ----
static void t_timeouts(void)
{
	// no answer to a connection
	with_classic();
	rig_tick(1000 * SEC); // time before it does not count
	int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	g_now += 500 * SEC; // nor time before the first tick
	CHECK(bh_l2cap_next(&C) <= g_now);
	rig_run();
	CHECK(bh_l2cap_next(&C) == g_now + 30 * SEC);
	rig_tick(30 * SEC - 1);
	CHECK(count(CLOSED) == 0);
	rig_tick(1);
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_TIMEOUT);
	CHECK(bh_l2cap_next(&C) == UINT64_MAX);

	// "pending" buys 60 s, but not for ever: 300 s
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	struct cmd req = expect(CH, CONN_REQ);
	rig_run();
	SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(1), W(0));
	rig_tick(59 * SEC);
	CHECK(count(CLOSED) == 0);
	rig_tick(1 * SEC);
	CHECK(count(CLOSED) == 1);
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	uint64_t from = g_now;
	rig_run();
	while (g_now - from < 400 * SEC && !count(CLOSED)) {
		SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(1), W(0));
		rig_tick(20 * SEC);
	}
	CHECK(count(CLOSED) == 1 && g_now - from == 300 * SEC);

	// no answer to our configuration, and none from the peer
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	uint16_t ours = le16(req.d + 2);
	rig_run();
	rig_tick(20 * SEC);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	struct cmd conf = expect(CH, CONF_REQ);
	rig_run();
	rig_tick(30 * SEC - 1);
	CHECK(count(CLOSED) == 0);
	rig_tick(1);
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_TIMEOUT);
	struct cmd d = expect(CH, DISC_REQ); // and the peer is told
	CHECK(conf.ok && IS(d, W(0x90), W(ours)));

	// What the peer still sends to the channel given up does not reach the next one.
	int next = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	uint16_t newer = le16(req.d + 2);
	CHECK(next > 0 && newer >= 0x40 && newer != ours);
	SIG(CH, CONN_RSP, req.ident, W(0x91), W(newer), W(0), W(0));
	conf = expect(CH, CONF_REQ);
	SIG(CH, CONF_RSP, conf.ident, W(newer), W(0), W(0));
	SIG(CH, CONF_REQ, 7, W(newer), W(0));
	CHECK(count(OPEN) == 1);
	rig_frame(CH, ours, (const uint8_t *)"old", 3, 0);
	CHECK(count(RX) == 0);
	rig_frame(CH, newer, (const uint8_t *)"new", 3, 0);
	CHECK(count(RX) == 1 && last(RX)->ch == next);
	// However many there have been, a number in use is not given out again.
	for (unsigned i = 0; i < 70000; i++) {
		int c = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
		uint16_t cid = C.chan[c & 0xFF].scid;
		if (c <= 0 || cid < 0x40 || cid == newer) {
			CHECK(!"a number given out twice");
			break;
		}
		bh_l2cap_close(&C, c);
		req = expect(CH, CONN_REQ);
		SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(4), W(0));
	}

	// ours answered, but no request from the peer
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	ours = le16(req.d + 2);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	conf = expect(CH, CONF_REQ);
	SIG(CH, CONF_RSP, conf.ident, W(ours), W(0), W(0));
	rig_run();
	rig_tick(30 * SEC);
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_TIMEOUT);

	// pieces for ever: 120 s and no more
	uint8_t ident;
	ours = with_config(&ident);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0)); // ours is settled; theirs never is
	from = g_now;
	rig_run();
	while (g_now - from < 400 * SEC && !quiet())
		R.taken = R.n_pdu;
	unsigned seen = 0;
	while (g_now - from < 400 * SEC && !seen) {
		SIG(CH, CONF_REQ, 1, W(ours), W(1));
		CHECK(expect(CH, CONF_RSP).ok);
		g_now += 10 * SEC;
		rig_tick(0);
		struct pdu *p = pdu();
		seen = p->len && p->data[0] == DISC_REQ;
	}
	CHECK(seen && g_now - from == 120 * SEC);
	CHECK(count(CLOSED) == 0 && count(OPEN) == 0);

	// an open channel has no clock
	with_open();
	rig_tick(1000 * SEC);
	CHECK(count(CLOSED) == 0 && bh_l2cap_next(&C) == UINT64_MAX);
	// no answer to a disconnect
	bh_l2cap_close(&C, open_ch);
	rig_run();
	rig_tick(30 * SEC - 1);
	CHECK(count(CLOSED) == 0);
	rig_tick(1);
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_LOCAL);
	CHECK(bh_l2cap_next(&C) == UINT64_MAX);
}

// ---- identifiers (4) ----
static void t_identifiers(void)
{
	with_classic();
	int first = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	struct cmd kept = expect(CH, CONN_REQ);
	CHECK(first > 0 && kept.ident != 0);
	bool seen[256] = { false };
	for (int i = 0; i < 600; i++) {
		int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
		struct cmd req = expect(CH, CONN_REQ);
		// never 0, never one still waiting for its answer
		CHECK(ch > 0 && ch != first && req.ident != 0 && req.ident != kept.ident);
		seen[req.ident] = true;
		SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(2), W(0));
		R.n_pdu = R.taken = 0;
		n_ev = 0;
	}
	int n = 0;
	for (int i = 0; i < 256; i++)
		n += seen[i];
	CHECK(n == 254); // all the others were used
}

// ---- link down ----
static void t_link_down(void)
{
	with_open();
	int waiting = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	int closing = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	bh_l2cap_close(&C, closing);
	CHECK(peer_connects(CH, BH_PSM_SDP, 0x60) != 0); // not open: never told of it
	forget();
	rig_unlink(CH);
	CHECK(count(CLOSED) == 3);
	CHECK(count_closed(open_ch) == 1 && count_closed(waiting) == 1 && count_closed(closing) == 1);
	forget();
	rig_tick(1000 * SEC);
	CHECK(count(CLOSED) == 0 && quiet() && bh_l2cap_next(&C) == UINT64_MAX);
	bh_l2cap_link_down(&C, CH, g_now); // again, and an unknown one
	bh_l2cap_link_down(&C, 0x123, g_now);
	CHECK(count(CLOSED) == 0);
	// data for a link we never heard of
	bh_l2cap_acl(&C, 0x123, true, (const uint8_t *)"abcd", 4, g_now);
	// and the handle is used again
	rig_classic(CH);
	forget();
	CHECK(peer_connects(CH, BH_PSM_SDP, 0x50) != 0);
}

// ---- close before anything is answered ----
static void t_close_early(void)
{
	with_classic();
	int ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	struct cmd req = expect(CH, CONN_REQ);
	uint16_t ours = le16(req.d + 2);
	bh_l2cap_close(&C, ch);
	rig_run();
	CHECK(quiet() && count(CLOSED) == 0);
	SIG(CH, CONN_RSP, req.ident, W(0x90), W(ours), W(0), W(0));
	struct cmd d = expect(CH, DISC_REQ);
	CHECK(IS(d, W(0x90), W(ours)) && quiet());
	SIG(CH, DISC_RSP, d.ident, W(0x90), W(ours));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_LOCAL && count(OPEN) == 0);
	// refused after all
	with_classic();
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	req = expect(CH, CONN_REQ);
	bh_l2cap_close(&C, ch);
	SIG(CH, CONN_RSP, req.ident, W(0), W(0), W(2), W(0));
	CHECK(count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_LOCAL && quiet());
	// closed before the request could even be sent
	with_classic();
	R.stall = true;
	while (bh_hci_acl_send(&H, CH, fill, 4) == 0) {
	}
	R.n_pdu = R.taken = 0;
	ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
	bh_l2cap_close(&C, ch);
	CHECK(count(CLOSED) == 0);
	rig_run();
	CHECK(count(CLOSED) == 1 && last(CLOSED)->ch == ch && last(CLOSED)->reason == BH_L2CAP_LOCAL);
	R.stall = false;
	rig_run();
	for (unsigned i = 0; i < R.n_pdu; i++)
		CHECK(R.pdu[i].cid != 1);
}

// ---- callbacks that call back ----
static int hook_ch, hook_done;
static void close_on_open(int what, int ch)
{
	if (what == OPEN)
		bh_l2cap_close(&C, ch);
}
static void close_on_rx(int what, int ch)
{
	if (what == RX)
		bh_l2cap_close(&C, ch);
}
static void send_on_open(int what, int ch)
{
	if (what == OPEN)
		CHECK(bh_l2cap_send(&C, ch, "first", 5) == 0);
}
static void down_on_rx(int what, int ch)
{
	(void)ch;
	if (what == RX || what == OPEN)
		bh_l2cap_link_down(&C, CH, g_now);
}
static void down_on_closed(int what, int ch)
{
	(void)ch;
	if (what == CLOSED)
		bh_l2cap_link_down(&C, CH, g_now);
}
static void connect_on_closed(int what, int ch)
{
	(void)ch;
	if (what == CLOSED && !hook_done++)
		hook_ch = bh_l2cap_connect(&C, CH, BH_PSM_SDP, &OPS, NULL);
}
static void new_link_on_closed(int what, int ch)
{
	(void)ch;
	if (what == CLOSED && !hook_done++) {
		struct bh_link l = { .used = true, .kind = BH_LE, .handle = LEH };
		bh_l2cap_link_up(&C, &l, g_now); // a link while another is being taken down
	}
}
static void t_reentrant(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	hook = close_on_open;
	uint16_t ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	configure(CH, ours, 100);
	struct cmd d = expect(CH, DISC_REQ);
	CHECK(count(OPEN) == 1 && IS(d, W(0x50), W(ours)) && count(CLOSED) == 0);
	SIG(CH, DISC_RSP, d.ident, W(0x50), W(ours));
	CHECK(count(CLOSED) == 1);

	with_open();
	hook = close_on_rx;
	rig_frame(CH, open_ours, (const uint8_t *)"a", 1, 0);
	rig_frame(CH, open_ours, (const uint8_t *)"b", 1, 0);
	CHECK(count(RX) == 1 && expect(CH, DISC_REQ).ok);

	// our response is sent before open() can send
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	hook = send_on_open;
	ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	struct cmd req = expect(CH, CONF_REQ);
	SIG(CH, CONF_RSP, req.ident, W(ours), W(0), W(0));
	SIG(CH, CONF_REQ, 2, W(ours), W(0));
	CHECK(expect(CH, CONF_RSP).ok);
	struct pdu *p = pdu();
	CHECK(p->cid == 0x50 && p->len == 5);

	with_open();
	hook = down_on_rx;
	rig_frame(CH, open_ours, (const uint8_t *)"a", 1, 0);
	CHECK(count(RX) == 1 && count(CLOSED) == 1 && last(CLOSED)->reason == BH_L2CAP_LINK);
	// link down from inside a callback, with more commands left in the frame
	with_open();
	hook = down_on_closed;
	{
		uint8_t f[] = { DISC_REQ, 5, 4, 0, W(open_ours), W(0x50), ECHO_REQ, 6, 0, 0 };
		rig_frame(CH, 1, f, sizeof f, 0);
	}
	CHECK(count(CLOSED) == 1 && expect(CH, DISC_RSP).ok && quiet());

	// a channel asked for while the link goes: refused
	with_open();
	hook = connect_on_closed;
	hook_ch = hook_done = 0;
	rig_unlink(CH);
	CHECK(count(CLOSED) == 1 && hook_ch == -BH_E_NOENT);
	// asked for when a channel, not the link, goes: granted
	with_open();
	hook = connect_on_closed;
	hook_ch = hook_done = 0;
	SIG(CH, DISC_REQ, 5, W(open_ours), W(0x50));
	CHECK(hook_ch > 0 && hook_ch != open_ch && count(CLOSED) == 1);

	boot();
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL) == 0);
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	rig_classic(CH);
	forget();
	ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	configure(CH, ours, 100);
	hook = new_link_on_closed;
	hook_done = 0;
	rig_unlink(CH);
	CHECK(count(CLOSED) == 1 && count(OPEN) == 2 && bh_l2cap_handle(&C, last(OPEN)->ch) == LEH);
}

static void down_on_open(int what, int ch)
{
	(void)ch;
	if (what == OPEN)
		bh_l2cap_link_down(&C, LEH, g_now);
}

// A link taken down from the first open(): a channel not yet reported open is not
// reported closed either.
static void t_down_while_opening(void)
{
	boot();
	CHECK(bh_l2cap_fixed(&C, BH_CID_ATT, &OPS, NULL) == 0);
	CHECK(bh_l2cap_fixed(&C, BH_CID_SMP, &OPS, NULL) == 0);
	forget();
	hook = down_on_open;
	rig_le(LEH, true);
	CHECK(count(OPEN) == 1 && count(CLOSED) == 1 && count_closed(last(OPEN)->ch) == 1);
}

// ---- when there is no room to send ----
static int to_send, sent_n, send_ch;
static void send_more(void)
{
	while (sent_n < to_send) {
		uint8_t d[300];
		memset(d, sent_n, sizeof d);
		int rc = bh_l2cap_send(&C, send_ch, d, sizeof d);
		if (rc) {
			CHECK(rc == -BH_E_AGAIN);
			return;
		}
		sent_n++;
	}
}
static void send_on_writable(int what, int ch)
{
	(void)ch;
	if (what == WRITABLE)
		send_more();
}
// Answers that fit no request of ours change nothing, whatever identifier they carry.
static void t_stray_answers(void)
{
	// our configuration request is out: a connection answer with its identifier
	uint8_t ident;
	uint16_t ours = with_config(&ident);
	SIG(CH, CONN_RSP, ident, W(0x60), W(ours), W(2), W(0));
	CHECK(quiet());
	SIG(CH, CONF_REQ, 1, W(ours), W(0));
	CHECK(expect(CH, CONF_RSP).ok);
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(0));
	CHECK(count(OPEN) == 1 && count(CLOSED) == 0);
	// open, and the same identifiers again
	int ch = last(OPEN)->ch;
	forget();
	SIG(CH, CONF_RSP, ident, W(ours), W(0), W(2));
	SIG(CH, DISC_RSP, ident, W(0x50), W(ours));
	SIG(CH, CONN_RSP, ident, W(0x60), W(ours), W(2), W(0));
	CHECK(quiet() && count(CLOSED) == 0 && bh_l2cap_send(&C, ch, "x", 1) == 0);
}

static void t_full_queue(void)
{
	with_classic();
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	uint16_t ours = peer_connects(CH, BH_PSM_SDP, 0x50);
	configure(CH, ours, 900);
	send_ch = last(OPEN)->ch;
	forget();
	R.stall = true;
	hook = send_on_writable;
	to_send = 60;
	sent_n = 0;
	send_more();
	CHECK(sent_n > 0 && sent_n < to_send);
	int stuck = sent_n;
	rig_run();
	CHECK(sent_n == stuck && count(WRITABLE) == 0 && bh_l2cap_next(&C) > g_now);
	rig_tick(3600 * SEC); // no clock runs on an open channel
	CHECK(count(CLOSED) == 0 && count(WRITABLE) == 0);
	for (int turns = 0; turns < 2000 && sent_n < to_send; turns++) {
		rig_credit(CH);
		rig_run();
	}
	R.stall = false;
	rig_run();
	CHECK(sent_n == to_send && count(WRITABLE) > 0);
	CHECK((int)R.n_pdu == to_send && !R.broken);
	for (int i = 0; i < to_send; i++) {
		struct pdu *p = pdu();
		CHECK(p->cid == 0x50 && p->len == 300 && p->data[0] == i && p->data[299] == i);
	}

	// answers that cannot be sent wait, in order, and data waits behind them
	forget();
	hook = NULL;
	R.stall = true;
	while (bh_l2cap_send(&C, send_ch, "fill-fill-fill-fill", 19) == 0) {
	}
	for (uint8_t i = 1; i <= 5; i++)
		SIG(CH, ECHO_REQ, i, i);
	CHECK(bh_l2cap_send(&C, send_ch, "late", 4) == -BH_E_AGAIN);
	R.stall = false;
	rig_credit(CH); // room, but the answers are not out yet
	CHECK(bh_l2cap_send(&C, send_ch, "late", 4) == -BH_E_AGAIN);
	rig_run();
	int echo = 0, late_before_echo = 0;
	while (!quiet()) {
		struct pdu *p = pdu();
		if (p->cid == 1) {
			CHECK(p->data[0] == ECHO_RSP && p->data[1] == ++echo);
		} else if (p->len == 4 && echo < 5) {
			late_before_echo++;
		}
	}
	CHECK(echo == 5 && late_before_echo == 0);
	CHECK(count(WRITABLE) == 1);
	CHECK(bh_l2cap_send(&C, send_ch, "late", 4) == 0);

	// our own requests are not lost either
	forget();
	R.stall = true;
	while (bh_l2cap_send(&C, send_ch, "fill-fill-fill-fill", 19) == 0) {
	}
	bh_l2cap_close(&C, send_ch);
	R.stall = false;
	rig_run();
	int disc = 0;
	while (!quiet()) {
		struct pdu *p = pdu();
		disc += p->cid == 1 && p->data[0] == DISC_REQ;
	}
	CHECK(disc == 1);

	// more answers owed than can be kept: the request is ignored, and counted
	with_classic();
	R.stall = true;
	while (bh_hci_acl_send(&H, CH, fill, 4) == 0) {
	}
	for (unsigned i = 0; i < BH_L2CAP_SIG_QUEUE + 3; i++)
		SIG(CH, ECHO_REQ, (uint8_t)(1 + i), 0);
	CHECK(C.st.sig_full == 3);
	// nor is a channel made for a request that could not be answered
	CHECK(bh_l2cap_listen(&C, BH_PSM_SDP, false, &OPS, NULL) == 0);
	SIG(CH, CONN_REQ, 90, W(BH_PSM_SDP), W(0x0050));
	CHECK(C.st.sig_full == 4);
	SIG(CH, 0x30, 91, 0); // and an unknown code's rejection is dropped like any answer
	CHECK(C.st.sig_full == 5);
	R.stall = false;
	forget();
	rig_run();
	while (!quiet()) {
		struct pdu *p = pdu();
		CHECK(p->cid != 1 || p->data[0] == ECHO_RSP); // no request of ours for that channel
	}
	with_classic();
	R.stall = true;
	while (bh_hci_acl_send(&H, CH, fill, 4) == 0) {
	}
	for (unsigned i = 0; i < BH_L2CAP_SIG_QUEUE; i++)
		SIG(CH, ECHO_REQ, (uint8_t)(1 + i), 0);
	R.stall = false;
	forget();
	rig_run();
	unsigned rsp = 0;
	while (!quiet()) {
		struct pdu *p = pdu();
		rsp += p->cid == 1 && p->data[0] == ECHO_RSP;
	}
	CHECK(rsp == BH_L2CAP_SIG_QUEUE);
	// one link that cannot send does not stop another
	with_open();
	rig_classic(CH2);
	forget();
	R.stall = true;
	while (bh_l2cap_send(&C, open_ch, "fill-fill-fill-fill", 19) == 0) {
	}
	SIG(CH, ECHO_REQ, 1, 1);
	R.taken = R.n_pdu;
	SIG(CH2, CONN_REQ, 7, W(BH_PSM_SDP), W(0x50));
	rig_credit(CH); // one buffer comes back, and the other link gets its turn
	bool answered = false;
	while (!quiet()) {
		struct pdu *p = pdu();
		answered |= p->handle == CH2 && p->cid == 1 && p->data[0] == CONN_RSP;
	}
	CHECK(answered);
}

// ---- LE connection parameters (4.20, 4.21) ----
static void t_parameters(void)
{
	boot();
	rig_le(LEH, true);
	forget();
	static const struct {
		uint16_t min, max, latency, timeout;
		bool ok;
	} t[] = {
		{ 24, 40, 0, 500, true },
		{ 6, 6, 0, 10, true },         // the smallest
		{ 3200, 3200, 0, 3200, true }, // 4 s intervals with a 32 s timeout
		{ 3200, 3200, 0, 801, true },
		{ 3200, 3200, 0, 800, false }, // Vol 6 Part B 4.5.2: less than half the timeout
		{ 5, 40, 0, 500, false },
		{ 24, 3201, 0, 3200, false },
		{ 40, 24, 0, 500, false },
		{ 6, 6, 499, 3200, true },
		{ 6, 6, 500, 3200, false },
		{ 6, 6, 0, 9, false },
		{ 6, 6, 0, 3201, false },
		{ 40, 40, 4, 50, false }, // 40 * 5 = 200 = 50 * 4
		{ 40, 40, 4, 51, true },
	};
	for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
		int before = R.updates;
		SIG(LEH, PARAM_REQ, 12, W(t[i].min), W(t[i].max), W(t[i].latency), W(t[i].timeout));
		struct cmd c = expect(LEH, PARAM_RSP);
		bool ok = t[i].ok;
		CHECK(c.ident == 12 && IS(c, W(ok ? 0 : 1)));
		CHECK(R.updates == before + ok);
		if (ok) { // 7.8.18: handle, min, max, latency, timeout, CE lengths
			const uint8_t want[14] = { W(LEH), W(t[i].min), W(t[i].max), W(t[i].latency), W(t[i].timeout) };
			CHECK(!memcmp(R.last_update, want, 14));
		}
	}
	SIG(LEH, PARAM_REQ, 13, W(24), W(40), W(0));
	struct cmd c = expect(LEH, REJECT);
	CHECK(IS(c, W(0)));

	// only a central takes them
	rig_le(LEP, false);
	forget();
	int before = R.updates;
	SIG(LEP, PARAM_REQ, 14, W(24), W(40), W(0), W(500));
	c = expect(LEP, REJECT);
	CHECK(c.ident == 14 && IS(c, W(0)) && R.updates == before);

	// the controller cannot be asked: rejected
	while (bh_hci_cmd(&H, BH_OP_LE_CONNECTION_UPDATE, "", 0, 0) == 0) {
	}
	uint8_t f[12] = { PARAM_REQ, 15, 8, 0, W(24), W(40), W(0), W(500) };
	uint8_t frame[16] = { 12, 0, 5, 0 };
	memcpy(frame + 4, f, 12);
	rig_acl_in(LEH, true, frame, sizeof frame);
	c = expect(LEH, PARAM_RSP);
	CHECK(IS(c, W(1)));
}

int main(void)
{
	t_register();
	t_fixed();
	t_recombination();
	t_incoming();
	t_outgoing();
	t_refused();
	t_security();
	t_unencrypted_told();
	t_channel_numbers();
	t_config_options();
	t_config_pieces();
	t_config_response();
	t_reconfigure();
	t_signals();
	t_not_theirs();
	t_limits();
	t_timeouts();
	t_identifiers();
	t_link_down();
	t_close_early();
	t_reentrant();
	t_down_while_opening();
	t_stray_answers();
	t_full_queue();
	t_parameters();
	CHECK(!R.broken);
	return check_done();
}
