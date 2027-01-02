// Our stack up to L2CAP on a controller, for the tests against another one (run.sh).
//
//   l2cap_host SPEC serve              echo what arrives on PSM 1, until SIGTERM
//   l2cap_host SPEC client ADDR        open PSM 1 there, send, compare what comes back,
//                                      close, disconnect
//   l2cap_host SPEC le ADDR            connect over LE (random address), ask for the ATT
//                                      MTU on its fixed channel, and wait for the
//                                      connection update the other side asks for
//
// One line per event on standard output. Exit status 0: the script ran to its end.
#include "bluehen/link.h"
#include "bluehen/transport.h"
#include "core/hci_wire.h"
#include "proto/l2cap.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEADLINE_NS (60 * BH_SEC) // a run that hangs ends

static struct bh_loop *loop;
static struct bh_transport *transport;
static struct bh_hci hci;
static struct bh_links links;
static struct bh_l2cap l2cap;
static enum { SERVE, CLIENT, LE } mode;
static uint8_t peer[6];
static int timer, status = 1;
static bool called;
static uint16_t handle, mtu;
static bool mtu_answered, updated;

static const size_t sizes[] = { 1, 20, 48, 300, 672, BH_L2CAP_MTU, 0, 5 };
#define N_SIZES (sizeof sizes / sizeof *sizes)
static unsigned sent, got;
static int chan;

static void settle(void);
static void on_timer(void *arg)
{
	(void)arg;
	timer = 0;
	uint64_t now = bh_now_ns();
	bh_hci_tick(&hci, now);
	bh_links_tick(&links, now);
	bh_l2cap_tick(&l2cap, now);
	settle();
}
static void settle(void)
{
	// once the controller is up, what the script starts with
	if (!called && hci.state == BH_HCI_READY) {
		called = true;
		if (mode == SERVE) {
			bh_link_connectable(&links, true, true);
			printf("ready\n");
		} else if (bh_link_connect(&links, mode == LE ? BH_LE : BH_CLASSIC, peer, mode == LE, bh_now_ns())) {
			printf("connect refused\n");
			bh_loop_quit(loop);
		}
	}
	uint64_t a = bh_hci_next(&hci), b = bh_links_next(&links), c = bh_l2cap_next(&l2cap);
	uint64_t next = a < b ? a : b;
	if (c < next)
		next = c;
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	timer = next == UINT64_MAX ? 0 : bh_loop_timer(loop, next, on_timer, NULL);
}

// ---- the channel ----
static void fill(uint8_t *d, size_t n, unsigned round)
{
	for (size_t i = 0; i < n; i++)
		d[i] = (uint8_t)(i * 11 + round);
}

static void send_next(void)
{
	uint8_t d[BH_L2CAP_MTU];
	while (sent == got && sent < N_SIZES) {
		size_t n = sizes[sent] < mtu ? sizes[sent] : mtu;
		fill(d, n, sent);
		if (bh_l2cap_send(&l2cap, chan, d, n) != 0)
			return; // writable() follows
		sent++;
	}
}

static void on_open(void *arg, int ch, uint16_t m)
{
	(void)arg;
	chan = ch;
	mtu = m;
	printf("open mtu=%u\n", m);
	if (mode == CLIENT)
		send_next();
	else if (mode == LE && bh_l2cap_send(&l2cap, ch, "\x02\x00\x04", 3) != 0) // ATT Exchange MTU, 1024
		printf("send failed\n");
}

static void on_rx(void *arg, int ch, const uint8_t *d, size_t n)
{
	(void)arg;
	printf("rx %zu\n", n);
	if (mode == SERVE) {
		if (bh_l2cap_send(&l2cap, ch, d, n) != 0)
			printf("echo failed\n");
	} else if (mode == CLIENT) {
		uint8_t want[BH_L2CAP_MTU];
		size_t w = got < N_SIZES ? (sizes[got] < mtu ? sizes[got] : mtu) : 0;
		fill(want, w, got);
		if (got >= sent || n != w || memcmp(d, want, w)) {
			printf("echo differs\n");
			bh_loop_quit(loop);
			return;
		}
		if (++got == N_SIZES)
			bh_l2cap_close(&l2cap, ch);
		else
			send_next();
	} else if (n == 3 && d[0] == 0x03) { // Exchange MTU Response
		printf("att mtu=%u\n", d[1] | d[2] << 8);
		mtu_answered = true;
		if (updated)
			bh_link_disconnect(&links, handle, 0x13, bh_now_ns());
	}
}

static void on_closed(void *arg, int ch, int reason)
{
	(void)arg, (void)ch;
	printf("closed %d\n", reason);
	if (mode == CLIENT) {
		if (got == N_SIZES && reason == BH_L2CAP_LOCAL)
			bh_link_disconnect(&links, handle, 0x13, bh_now_ns());
		else
			bh_loop_quit(loop);
	}
}

static void on_writable(void *arg, int ch)
{
	(void)arg, (void)ch;
	if (mode == CLIENT)
		send_next();
}

static const struct bh_chan_ops ops = { on_open, on_rx, on_closed, on_writable };

// ---- the links ----
static void up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	handle = l->handle;
	printf("up\n");
	bh_l2cap_link_up(&l2cap, l, bh_now_ns());
	if (mode == CLIENT && bh_l2cap_connect(&l2cap, handle, BH_PSM_SDP, &ops, NULL) < 0) {
		printf("open refused\n");
		bh_loop_quit(loop);
	}
}

static void failed(void *ctx, enum bh_link_kind kind, const uint8_t addr[6], int s)
{
	(void)ctx, (void)kind, (void)addr;
	printf("connect failed %d\n", s);
	bh_loop_quit(loop);
}

static void down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	(void)ctx;
	bh_l2cap_link_down(&l2cap, l->handle, bh_now_ns());
	printf("down %u\n", reason);
	if (mode != SERVE) {
		if ((mode == CLIENT && got == N_SIZES) || (mode == LE && mtu_answered && updated))
			status = 0;
		bh_loop_quit(loop);
	}
}

static bool accept_call(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx, (void)addr, (void)cod;
	return true;
}

static void acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_l2cap_acl(&l2cap, l->handle, first, d, n, bh_now_ns());
}

static const struct bh_link_io lio = { .up = up, .failed = failed, .down = down, .accept = accept_call, .acl = acl };

// ---- the controller ----
static int send_packet(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	return bh_transport_send(transport, h4, len) ? -1 : 0;
}
static void cmd_done(void *ctx, uint32_t cookie, uint16_t op, int s, const uint8_t *ret, size_t len)
{
	(void)ctx;
	bh_links_cmd_done(&links, cookie, op, s, ret, len, bh_now_ns());
}
static void event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	bh_links_event(&links, code, p, len, bh_now_ns());
	// LE Connection Update Complete (7.7.65.3)
	if (mode == LE && code == BH_EV_LE_META && len >= 10 && p[0] == 0x03 && p[1] == 0) {
		printf("updated interval=%u\n", p[4] | p[5] << 8);
		updated = true;
		if (mtu_answered)
			bh_link_disconnect(&links, handle, 0x13, bh_now_ns());
	}
}
static void state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	bh_links_hci_state(&links, s, bh_now_ns());
}
static void acl_rx(void *ctx, uint16_t h, uint16_t flags, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_links_acl(&links, h, flags, d, n, bh_now_ns());
}
static const struct bh_hci_io hio = { .send = send_packet, .cmd_done = cmd_done, .event = event, .state = state,
				      .acl_rx = acl_rx };

static void t_rx(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	bh_hci_rx(&hci, h4, len, bh_now_ns());
	settle();
}
static void t_link(void *ctx, bool on)
{
	(void)ctx;
	bh_hci_link(&hci, on, bh_now_ns());
	settle();
}
static void t_gone(void *ctx)
{
	(void)ctx;
	printf("controller gone\n");
	bh_loop_quit(loop);
}
static void deadline(void *arg)
{
	(void)arg;
	printf("deadline\n");
	bh_loop_quit(loop);
}

int main(int argc, char **argv)
{
	unsigned a[6];
	if (argc == 3 && !strcmp(argv[2], "serve")) {
		mode = SERVE;
	} else if (argc == 4 && (!strcmp(argv[2], "client") || !strcmp(argv[2], "le")) &&
		   sscanf(argv[3], "%x:%x:%x:%x:%x:%x", &a[5], &a[4], &a[3], &a[2], &a[1], &a[0]) == 6) {
		mode = strcmp(argv[2], "le") ? CLIENT : LE;
		for (unsigned i = 0; i < 6; i++)
			peer[i] = (uint8_t)a[i];
	} else {
		fprintf(stderr, "usage: l2cap_host SPEC serve|client ADDR|le ADDR\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	bh_port_init();
	loop = bh_loop_new(NULL);
	if (!loop)
		return 1;
	bh_hci_init(&hci, &hio);
	bh_links_init(&links, &hci, &lio);
	bh_l2cap_init(&l2cap, &hci, &links);
	if (mode == SERVE)
		bh_l2cap_listen(&l2cap, BH_PSM_SDP, false, &ops, NULL);
	if (mode == LE)
		bh_l2cap_fixed(&l2cap, BH_CID_ATT, &ops, NULL);
	const struct bh_transport_cb cb = { .rx = t_rx, .link = t_link, .gone = t_gone };
	int err = 0;
	transport = bh_transport_open(loop, argv[1], &cb, &err);
	if (!transport) {
		printf("no controller: %s\n", strerror(-err));
		return 1;
	}
	if (mode != SERVE)
		bh_loop_timer(loop, bh_now_ns() + DEADLINE_NS, deadline, NULL);
	bh_loop_run(loop);
	bh_transport_close(transport);
	bh_loop_free(loop);
	return status;
}
