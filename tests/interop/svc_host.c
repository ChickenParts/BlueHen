// Our stack up to SDP and GATT on a controller, for the tests against another one (run.sh).
//
//   svc_host SPEC sdp ADDR      browse it over SDP, print what it offers, disconnect
//   svc_host SPEC gatt ADDR     connect over LE (random address), browse it over GATT,
//                               print, disconnect
//   svc_host SPEC serve sdp|le  be found and browsed, until the other side disconnects
//
// One line per event on standard output. Exit status 0: the script ran to its end.
#include "bluehen/link.h"
#include "bluehen/transport.h"
#include "core/adv.h"
#include "core/hci_wire.h"
#include "proto/att.h"
#include "proto/sdp.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include <stdio.h>
#include <string.h>

#define DEADLINE_NS (60 * BH_SEC) // a run that hangs ends
#define OUR_NAME "BlueHen interop host, with a name too long for one response"
#define OUR_APPEARANCE 0x0080 // Computer

static const struct bh_device_id our_id = { .source = 2, .vendor = 0x1D6B, .product = 0x0246, .version = 0x0103 };

static struct bh_loop *loop;
static struct bh_transport *transport;
static struct bh_hci hci;
static struct bh_links links;
static struct bh_l2cap l2cap;
static struct bh_sdp sdp;
static struct bh_att att;
static enum { SDP, GATT, SERVE_SDP, SERVE_LE } mode;
static uint8_t peer[6];
static int timer, status = 1;
static bool called;
static uint16_t handle;

// As LE peripheral, to be found: connectable undirected advertising.
static void advertise(void)
{
	const uint8_t params[15] = { 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 }, on = 1;
	const uint8_t data[32] = { 3, 2, 0x01, 0x06 };
	if (bh_hci_cmd(&hci, 0x2006, params, sizeof params, 0x100) || bh_hci_cmd(&hci, 0x2008, data, sizeof data, 0x100) ||
	    bh_hci_cmd(&hci, 0x200A, &on, 1, 0x100))
		printf("not advertising\n");
}

static void settle(void);
static void on_timer(void *arg)
{
	(void)arg;
	timer = 0;
	uint64_t now = bh_now_ns();
	bh_hci_tick(&hci, now);
	bh_links_tick(&links, now);
	bh_l2cap_tick(&l2cap, now);
	bh_sdp_tick(&sdp, now);
	bh_att_tick(&att, now);
	settle();
}
static void settle(void)
{
	// once the controller is up, what the script starts with
	if (!called && hci.state == BH_HCI_READY) {
		called = true;
		if (mode == SERVE_SDP) {
			bh_link_connectable(&links, true, true);
			printf("ready\n");
		} else if (mode == SERVE_LE) {
			bh_link_connectable(&links, true, false);
			advertise();
			printf("ready\n");
		} else if (bh_link_connect(&links, mode == GATT ? BH_LE : BH_CLASSIC, peer, mode == GATT, bh_now_ns())) {
			printf("connect refused\n");
			bh_loop_quit(loop);
		}
	}
	uint64_t next = bh_hci_next(&hci);
	const uint64_t others[] = { bh_links_next(&links), bh_l2cap_next(&l2cap), bh_sdp_next(&sdp), bh_att_next(&att) };
	for (unsigned i = 0; i < sizeof others / sizeof *others; i++)
		if (others[i] < next)
			next = others[i];
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	timer = next == UINT64_MAX ? 0 : bh_loop_timer(loop, next, on_timer, NULL);
}

// ---- what the other device offers ----
static void browsed(void *arg, int err, const struct bh_services *r)
{
	(void)arg;
	for (unsigned i = 0; i < r->n_uuids; i++) {
		char s[37];
		bh_uuid_str(s, r->uuids[i]);
		printf("uuid %s\n", s);
	}
	printf("count %u%s\n", r->n_uuids, r->cut ? " cut" : "");
	if (r->has_id)
		printf("id %u %04x %04x %04x\n", r->id.source, r->id.vendor, r->id.product, r->id.version);
	if (r->name[0])
		printf("name %s\n", r->name);
	if (r->has_appearance)
		printf("appearance %04x\n", r->appearance);
	printf("result %d\n", err);
	status = err ? 1 : 0;
	bh_link_disconnect(&links, handle, 0x13, bh_now_ns());
}

// ---- the links ----
static void up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	handle = l->handle;
	printf("up\n");
	bh_l2cap_link_up(&l2cap, l, bh_now_ns());
	int err = mode == SDP    ? bh_sdp_browse(&sdp, handle, browsed, NULL, bh_now_ns())
		  : mode == GATT ? bh_gatt_browse(&att, handle, browsed, NULL, bh_now_ns())
				 : 0;
	if (err) {
		printf("browse refused %d\n", err);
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
	if (mode == SERVE_SDP || mode == SERVE_LE)
		status = 0;
	bh_loop_quit(loop);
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
	if (argc == 4 && !strcmp(argv[2], "serve") && (!strcmp(argv[3], "sdp") || !strcmp(argv[3], "le"))) {
		mode = strcmp(argv[3], "le") ? SERVE_SDP : SERVE_LE;
	} else if (argc == 4 && (!strcmp(argv[2], "sdp") || !strcmp(argv[2], "gatt")) &&
		   sscanf(argv[3], "%x:%x:%x:%x:%x:%x", &a[5], &a[4], &a[3], &a[2], &a[1], &a[0]) == 6) {
		mode = strcmp(argv[2], "gatt") ? SDP : GATT;
		for (unsigned i = 0; i < 6; i++)
			peer[i] = (uint8_t)a[i];
	} else {
		fprintf(stderr, "usage: svc_host SPEC sdp ADDR|gatt ADDR|serve sdp|serve le\n");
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
	bh_sdp_init(&sdp, &l2cap, &our_id);
	bh_att_init(&att, &l2cap, &links, OUR_NAME, OUR_APPEARANCE);
	const struct bh_transport_cb cb = { .rx = t_rx, .link = t_link, .gone = t_gone };
	int err = 0;
	transport = bh_transport_open(loop, argv[1], &cb, &err);
	if (!transport) {
		printf("no controller: %s\n", strerror(-err));
		return 1;
	}
	bh_loop_timer(loop, bh_now_ns() + DEADLINE_NS, deadline, NULL);
	bh_loop_run(loop);
	bh_transport_close(transport);
	bh_loop_free(loop);
	return status;
}
