// Our stack up to LE pairing on a controller, for the tests against another one (run.sh).
// It plays the person too: it says yes, compares numbers with what the other side shows
// and types what the other side shows, by reading the peer's output.
//
//   smp_host SPEC pair ADDR [options]   connect to the random address and pair; if that
//                                       works, disconnect, connect again and encrypt
//                                       with the bond
//   smp_host SPEC serve [options]       advertise and be paired with; if that works,
//                                       disconnect, advertise again and have the peer
//                                       come back and encrypt
//
//   --io display|yesno|keyboard|none|keyboard-display   (default yesno)
//   --sc 0             do not offer Secure Connections
//   --passkey N        what to type when the other side shows nothing either
//   --peer-log FILE    the peer's output, for the numbers it shows
//   --peer-input FILE  the peer's input: the passkey it has to type, and "reconnect ADDR"
//   --static ADDR      for a controller without a public address: our static random one
//   --key FILE         where the keys go, each as the peer should print it
//
// One line per event on standard output, never a key or passkey. Exit status 0: the
// script ran to its end, whatever the results.
#include "bluehen/transport.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include "proto/l2cap.h"
#include "proto/smp.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEADLINE_NS (60 * BH_SEC) // a run that hangs ends
#define POLL_NS (BH_SEC / 20)     // how often the peer's output is looked at
#define SETTLE_NS (BH_SEC / 2)    // let the peer hear the end before the link goes

static struct bh_loop *loop;
static struct bh_transport *transport;
static struct bh_hci hci;
static struct bh_links links;
static struct bh_l2cap l2cap;
static struct bh_smp smp;
static bool serving, called, securing, offer_sc = true;
static uint8_t peer[6], own_static[6];
static bool has_static;
static int timer, status = 1;
static uint16_t handle;
static enum bh_io_cap cap = BH_IO_DISPLAY_YESNO;
static const char *peer_log, *peer_input, *passkey, *key_file;
static struct bh_bond bond;
static bool bonded;
static enum bh_ask waiting; // the question the peer's output is needed for
static uint32_t shown;

static void settle(void);
static void on_timer(void *arg)
{
	(void)arg;
	timer = 0;
	uint64_t now = bh_now_ns();
	bh_hci_tick(&hci, now);
	bh_links_tick(&links, now);
	bh_l2cap_tick(&l2cap, now);
	bh_smp_tick(&smp, now);
	settle();
}
// What the peer is told to do.
static void tell_peer(const char *fmt, ...)
{
	FILE *f = peer_input ? fopen(peer_input, "w") : NULL;
	if (!f)
		return;
	va_list ap;
	va_start(ap, fmt);
	vfprintf(f, fmt, ap);
	va_end(ap);
	fclose(f);
}
// As LE peripheral, to be found: connectable undirected advertising.
static void advertise(void)
{
	const uint8_t params[15] = { 0x20, 0, 0x30, 0, 0, has_static, 0, 0, 0, 0, 0, 0, 0, 7 }, on = 1;
	const uint8_t data[32] = { 3, 2, 0x01, 0x06 };
	if ((has_static && bh_hci_cmd(&hci, BH_OP_LE_SET_RANDOM_ADDRESS, own_static, 6, 0x100)) ||
	    bh_hci_cmd(&hci, 0x2006, params, sizeof params, 0x100) || bh_hci_cmd(&hci, 0x2008, data, sizeof data, 0x100) ||
	    bh_hci_cmd(&hci, 0x200A, &on, 1, 0x100))
		printf("not advertising\n");
}
static void settle(void)
{
	// once the controller is up, what the script starts with
	if (!called && hci.state == BH_HCI_READY) {
		called = true;
		if (serving) {
			bh_link_connectable(&links, true, false);
			bh_smp_pairable(&smp, true, cap);
			advertise();
			printf("ready\n");
		} else if (bh_link_connect(&links, BH_LE, peer, true, bh_now_ns())) {
			printf("connect refused\n");
			bh_loop_quit(loop);
		}
	}
	uint64_t next = bh_hci_next(&hci);
	const uint64_t others[] = { bh_links_next(&links), bh_l2cap_next(&l2cap), bh_smp_next(&smp) };
	for (unsigned i = 0; i < sizeof others / sizeof *others; i++)
		if (others[i] < next)
			next = others[i];
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	timer = next == UINT64_MAX ? 0 : bh_loop_timer(loop, next, on_timer, NULL);
}

// ---- the person ----
// The number the peer's output has for `event`, if it is there yet.
static bool peer_number(const char *event, uint32_t *value)
{
	char want[64], line[512];
	snprintf(want, sizeof want, "\"event\": \"%s\", \"value\": ", event);
	FILE *f = peer_log ? fopen(peer_log, "r") : NULL;
	if (!f)
		return false;
	bool found = false;
	while (!found && fgets(line, sizeof line, f)) {
		const char *at = strstr(line, want);
		if (at && strchr(line, '\n')) {
			*value = (uint32_t)strtoul(at + strlen(want), NULL, 10);
			found = true;
		}
	}
	fclose(f);
	return found;
}

static void look(void *arg)
{
	(void)arg;
	uint32_t v;
	if (peer_number(waiting == BH_ASK_COMPARE ? "compare" : "passkey", &v)) {
		int rc;
		if (waiting == BH_ASK_COMPARE) {
			printf("numbers %s\n", v == shown ? "equal" : "differ");
			rc = bh_smp_answer(&smp, handle, v == shown, 0, bh_now_ns());
		} else {
			rc = bh_smp_answer(&smp, handle, true, v, bh_now_ns());
		}
		printf("answered %d\n", rc);
		settle();
	} else {
		bh_loop_timer(loop, bh_now_ns() + POLL_NS, look, NULL);
	}
}

static const char *const ASKS[] = { "compare", "type-passkey", "type-pin", "show-pin", "allow", "show-passkey", "progress" };

static void ask(void *ctx, uint16_t h, enum bh_ask what, uint32_t value)
{
	(void)ctx, (void)h;
	printf("ask %s\n", ASKS[what]);
	switch (what) {
	case BH_ASK_COMPARE:
	case BH_ASK_TYPE_PASSKEY:
		if (what == BH_ASK_TYPE_PASSKEY && passkey) {
			printf("answered %d\n", bh_smp_answer(&smp, handle, true, (uint32_t)strtoul(passkey, NULL, 10),
							       bh_now_ns()));
			break;
		}
		waiting = what;
		shown = value;
		bh_loop_timer(loop, bh_now_ns() + POLL_NS, look, NULL);
		break;
	case BH_ASK_ALLOW:
		printf("answered %d\n", bh_smp_answer(&smp, handle, true, 0, bh_now_ns()));
		break;
	case BH_SHOW_PASSKEY: // the person at the other side types it
		tell_peer("passkey %06u\n", (unsigned)value);
		break;
	default:
		break;
	}
}

static const char *const RESULTS[] = { "ok",	  "refused-here", "refused-there", "timeout", "lost",
				       "no-key-there", "pin-off",      "weak",		"failed" };

static void go_down(void *arg)
{
	(void)arg;
	bh_link_disconnect(&links, handle, 0x13, bh_now_ns());
	settle();
}

// A key as the peer prints it: `"name": "hex"`.
static void key_line(int fd, const char *name, const uint8_t key[16])
{
	char s[80];
	size_t n = (size_t)snprintf(s, sizeof s, "\"%s\": \"", name);
	for (int i = 0; i < 16; i++)
		n += (size_t)snprintf(s + n, sizeof s - n, "%02x", key[i]);
	n += (size_t)snprintf(s + n, sizeof s - n, "\"\n");
	if (write(fd, s, n) != (ssize_t)n)
		printf("key not written\n");
	bh_wipe(s, sizeof s);
}
// Bumble names a key by the role of the device that made it, at the time of pairing.
static void write_keys(const struct bh_bond *b)
{
	int fd = key_file ? open(key_file, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
	if (fd < 0)
		return;
	if (b->sc) {
		key_line(fd, "ltk", b->ltk);
	} else {
		if (b->has_ltk)
			key_line(fd, serving ? "ltk_peripheral" : "ltk_central", b->ltk);
		if (b->has_local_ltk)
			key_line(fd, serving ? "ltk_central" : "ltk_peripheral", b->local_ltk);
	}
	if (b->has_irk)
		key_line(fd, "irk", b->irk);
	close(fd);
}

static void done(void *ctx, uint16_t h, enum bh_pair_result r, const struct bh_bond *b)
{
	(void)ctx, (void)h;
	const struct bh_link *l = bh_link_find(&links, handle);
	printf("%s %s encrypted=%d", securing ? "secure" : "pair", RESULTS[r], l && l->encrypted);
	if (b)
		printf(" authenticated=%d sc=%d key_size=%u", b->authenticated, b->sc, l ? l->key_size : 0);
	printf("\n");
	if (b && !securing) {
		bond = *b;
		bonded = true;
		write_keys(b);
	}
	bh_loop_timer(loop, bh_now_ns() + SETTLE_NS, go_down, NULL);
}

static const struct bh_bond *stored(void *ctx, const uint8_t addr[6], bool random)
{
	(void)ctx, (void)random;
	return bonded && !memcmp(addr, bond.addr, 6) ? &bond : NULL;
}

static const struct bh_pair_io pio = { .ask = ask, .done = done, .bond = stored };

// ---- the links ----
static void up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	handle = l->handle;
	printf("up\n");
	bh_l2cap_link_up(&l2cap, l, bh_now_ns());
	if (serving)
		return;
	int rc = securing ? bh_smp_secure(&smp, handle, bh_now_ns()) : bh_smp_pair(&smp, handle, cap, bh_now_ns());
	if (rc) {
		printf("not started %d\n", rc);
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
	printf("down %u\n", reason);
	bh_l2cap_link_down(&l2cap, l->handle, bh_now_ns());
	if (bonded && !securing) { // once more, with what we kept
		securing = true;
		if (serving) {
			advertise();
			// our address as btsim gives it to the first controller
			const uint8_t *us = has_static ? own_static : hci.bdaddr;
			tell_peer("reconnect %02X:%02X:%02X:%02X:%02X:%02X%s\n", us[5], us[4], us[3], us[2], us[1], us[0],
				  has_static ? "/random" : "");
			return;
		}
		if (bh_link_connect(&links, BH_LE, peer, true, bh_now_ns()) == 0)
			return;
		printf("connect refused\n");
	}
	status = 0;
	bh_loop_quit(loop);
}
static bool accept_call(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx, (void)addr, (void)cod;
	return true;
}
static void encrypted(void *ctx, const struct bh_link *l, int s)
{
	(void)ctx;
	bh_smp_encrypted(&smp, l, s, bh_now_ns());
	if (serving && securing) { // the peer's doing: no done() for it
		const struct bh_link *now = bh_link_find(&links, handle);
		printf("reconnected status=%d encrypted=%d key_size=%u\n", s, now && now->encrypted,
		       now ? now->key_size : 0);
		bh_loop_timer(loop, bh_now_ns() + SETTLE_NS, go_down, NULL);
	}
}
static void ltk_wanted(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	(void)ctx;
	bh_smp_ltk_wanted(&smp, l, rand, ediv, bh_now_ns());
}
static void acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_l2cap_acl(&l2cap, l->handle, first, d, n, bh_now_ns());
}
static const struct bh_link_io lio = { .up = up, .failed = failed, .down = down, .accept = accept_call,
				       .encrypted = encrypted, .ltk_wanted = ltk_wanted, .acl = acl };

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

static int usage(void)
{
	fprintf(stderr, "usage: smp_host SPEC serve|pair ADDR [--io IO] [--sc 0] [--passkey N] [--peer-log F] "
			"[--peer-input F] [--key F] [--static ADDR]\n");
	return 2;
}

int main(int argc, char **argv)
{
	unsigned a[6];
	int at;
	if (argc >= 3 && !strcmp(argv[2], "serve")) {
		serving = true;
		at = 3;
	} else if (argc >= 4 && !strcmp(argv[2], "pair") &&
		   sscanf(argv[3], "%x:%x:%x:%x:%x:%x", &a[5], &a[4], &a[3], &a[2], &a[1], &a[0]) == 6) {
		for (unsigned i = 0; i < 6; i++)
			peer[i] = (uint8_t)a[i];
		at = 4;
	} else {
		return usage();
	}
	for (; at + 1 < argc; at += 2) {
		const char *o = argv[at], *v = argv[at + 1];
		if (!strcmp(o, "--io"))
			cap = !strcmp(v, "display")    ? BH_IO_DISPLAY_ONLY
			      : !strcmp(v, "keyboard") ? BH_IO_KEYBOARD_ONLY
			      : !strcmp(v, "none")     ? BH_IO_NONE
			      : !strcmp(v, "keyboard-display") ? BH_IO_KEYBOARD_DISPLAY
						       : BH_IO_DISPLAY_YESNO;
		else if (!strcmp(o, "--peer-log"))
			peer_log = v;
		else if (!strcmp(o, "--peer-input"))
			peer_input = v;
		else if (!strcmp(o, "--static") &&
			 sscanf(v, "%x:%x:%x:%x:%x:%x", &a[5], &a[4], &a[3], &a[2], &a[1], &a[0]) == 6) {
			for (unsigned i = 0; i < 6; i++)
				own_static[i] = (uint8_t)a[i];
			has_static = true;
		}
		else if (!strcmp(o, "--sc"))
			offer_sc = strcmp(v, "0") != 0;
		else if (!strcmp(o, "--passkey"))
			passkey = v;
		else if (!strcmp(o, "--key"))
			key_file = v;
		else
			return usage();
	}
	if (at != argc)
		return usage();
	setvbuf(stdout, NULL, _IOLBF, 0);
	bh_port_init();
	loop = bh_loop_new(NULL);
	if (!loop)
		return 1;
	bh_hci_init(&hci, &hio);
	bh_links_init(&links, &hci, &lio);
	if (has_static && bh_link_own_address(&links, own_static))
		return usage();
	bh_l2cap_init(&l2cap, &hci, &links);
	bh_smp_init(&smp, &l2cap, &links, bh_crypto_openssl(), &pio);
	bh_smp_secure_connections(&smp, offer_sc);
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
	bh_wipe(&bond, sizeof bond);
	return status;
}
