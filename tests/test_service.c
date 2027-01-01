// The daemon's service on a transport made of this test: what a controller that goes away
// leaves behind for the next one.
#include "bluehen/transport.h"
#include "check.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "service.h"

static struct bh_loop *loop;
static struct bh_transport *port;
static unsigned opened, sent; // sent: packets to the controller that is there now

static int fake_open(struct bh_transport *t, struct bh_loop *l, const char *arg);
static int fake_send(struct bh_transport *t, const uint8_t *p, size_t n)
{
	(void)t, (void)p, (void)n;
	sent++;
	return 0;
}
static void fake_close(struct bh_transport *t) { (void)t; }
static const struct bh_transport_ops fake = { "fake", fake_open, fake_send, fake_close };

static void second_up(void *arg)
{
	(void)arg;
	port->cb.link(port->cb.ctx, true);
	CHECK(sent == 1); // the reset that starts initialization
	bh_loop_quit(loop);
}

static int fake_open(struct bh_transport *t, struct bh_loop *l, const char *arg)
{
	(void)arg;
	port = t;
	sent = 0;
	if (++opened == 2)
		bh_loop_timer(l, bh_now_ns(), second_up, NULL);
	return 0;
}

static void too_long(void *arg)
{
	(void)arg;
	CHECK(!"the controller was not opened again");
	bh_loop_quit(loop);
}

int main(void)
{
	loop = bh_loop_new(NULL);
	bh_transport_register(&fake);
	struct bh_service *s = bh_service_new(loop, "fake:", false);
	CHECK(loop && s);
	bh_service_start(s);
	CHECK(opened == 1);
	// blocked by rfkill, then pulled out; nobody blocks the next one
	port->cb.blocked(port->cb.ctx, true);
	port->cb.link(port->cb.ctx, true);
	CHECK(bh_service_adapter(s) == NULL);
	port->cb.gone(port->cb.ctx);
	bh_loop_timer(loop, bh_now_ns() + 20 * BH_SEC, too_long, NULL);
	bh_loop_run(loop);
	CHECK(opened == 2);
	bh_service_free(s);
	bh_loop_free(loop);
	return check_done();
}
