// dev_host CONTROLLER STATE_DIR STEP...
//
// The daemon's service, device manager and all, without its front ends: each step is a
// request to it, and what comes of it is one line on standard output. It says yes to every
// question of a pairing. No key, PIN or passkey is printed.
//
//   pair NAME    discover until a device of this name is there, and pair with it
//   connect ADDR connect to the bonded device with this address
//   wait ADDR    until the device has connected to us
//
// Exit 0: every step ended well.
#include "bluehen/transport.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "service.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATIENCE_NS (90 * BH_SEC) // more than the daemon gives a pairing

static struct bh_loop *loop;
static struct bh_service *service;
static char **steps;
static int n_steps, at, failures, asked;
static bool under_way;
static uint64_t step_by;
static struct bh_device target;
static struct bh_asker asker;

static struct {
	const char *name; // or NULL: by address
	char addr[18];
	bool found;
} want;
static void match(void *ctx, const struct bh_device *d)
{
	(void)ctx;
	char a[18];
	bh_addr_str(a, d->addr);
	if (!want.found && (want.name ? !strcmp(d->name, want.name) : !strcmp(a, want.addr))) {
		target = *d;
		want.found = true;
	}
}
static bool look_up(const char *name, const char *addr)
{
	want.name = name;
	snprintf(want.addr, sizeof want.addr, "%s", addr ? addr : "");
	want.found = false;
	bh_service_each(service, match, NULL);
	return want.found;
}

static void end_step(const char *what, int err, int result)
{
	struct bh_dev_info info = { 0 };
	bh_dev_info(service, &target, &info);
	char a[18];
	bh_addr_str(a, target.addr);
	printf("%s err=%d result=%d asked=%d address=%s bonded=%d connected=%d\n", what, err, result, asked, a,
	       info.bonded, info.connected);
	failures += err != 0;
	under_way = false;
	at += 2;
}
static void on_result(void *arg, int err, enum bh_pair_result result) { end_step(arg, err, result); }

static void on_ask(void *ctx, const struct bh_record *r, enum bh_ask what, uint32_t value)
{
	(void)ctx, (void)r, (void)value;
	asked++;
	if (what == BH_ASK_COMPARE || what == BH_ASK_ALLOW)
		bh_dev_answer(service, &target, true, 0);
}

// The device said who it is: it is asked after under that from now on.
static void on_identified(void *ctx, const struct bh_device *was, const struct bh_device *is)
{
	(void)ctx, (void)was;
	target = *is;
	printf("identified\n");
}

static void finish(void)
{
	bh_service_shutdown(service);
	at = n_steps + 2;
}

static void turn(void *arg)
{
	(void)arg;
	if (at > n_steps)
		return; // shutting down
	bh_loop_timer(loop, bh_now_ns() + 50 * BH_MS, turn, NULL);
	if (!step_by)
		step_by = bh_now_ns() + PATIENCE_NS;
	if (at >= n_steps) {
		finish();
		return;
	}
	const struct bh_adapter *a = bh_service_adapter(service);
	const char *what = steps[at], *who = steps[at + 1];
	if (bh_now_ns() > step_by) {
		printf("%s timed out\n", what);
		failures++;
		finish();
		return;
	}
	if (under_way || !a || !a->powered)
		return;
	static int step_seen = -1;
	if (step_seen != at) {
		step_seen = at;
		step_by = bh_now_ns() + PATIENCE_NS;
		asked = 0;
	}
	int rc;
	if (!strcmp(what, "pair")) {
		if (!look_up(who, NULL)) {
			bh_service_discover(service, steps, true, true);
			return;
		}
		bh_service_undiscover(service, steps);
		rc = bh_dev_pair(service, &target, &asker, on_result, "pair");
	} else if (!strcmp(what, "connect")) {
		if (!look_up(NULL, who)) {
			printf("connect: no such device\n");
			failures++;
			finish();
			return;
		}
		rc = bh_dev_connect(service, &target, on_result, "connect");
	} else {
		struct bh_dev_info info = { 0 };
		if (look_up(NULL, who) && !bh_dev_info(service, &target, &info) && info.connected)
			end_step("wait", 0, 0);
		return;
	}
	if (rc) {
		printf("%s refused %d\n", what, rc);
		failures++;
		finish();
		return;
	}
	under_way = true;
}

int main(int argc, char **argv)
{
	if (argc < 5 || (argc - 3) % 2) {
		fprintf(stderr, "usage: dev_host CONTROLLER STATE_DIR {pair NAME|connect ADDR|wait ADDR}...\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	steps = argv + 3;
	n_steps = argc - 3;
	loop = bh_loop_new(NULL);
	service = loop ? bh_service_new(loop, argv[1], false) : NULL;
	if (!service)
		return 1;
	const struct bh_service_config config = { .state_dir = argv[2] };
	if (bh_service_setup(service, &config))
		return 1;
	asker = (struct bh_asker){ .cap = BH_IO_DISPLAY_YESNO, .ask = on_ask };
	const struct bh_service_cb cb = { .identified = on_identified };
	bh_service_listen(service, &cb);
	bh_service_start(service);
	bh_service_asker(service, &asker);
	bh_loop_timer(loop, bh_now_ns(), turn, NULL);
	int rc = bh_loop_run(loop);
	bh_service_free(service);
	bh_loop_free(loop);
	return rc || failures ? 1 : 0;
}
