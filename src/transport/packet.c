// A socket on which every read and write is one H4 packet: Linux's HCI user channel, and
// whatever of that kind another program hands over.
#include "bluehen/limits.h"
#include "core/secret.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "transport/h4frame.h"
#include "transport/port.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

struct port {
	struct bh_loop *loop;
	int fd, timer;
	bool dead, raw;
	uint8_t in[BH_H4_MAX];
};

static void report_gone(void *arg)
{
	struct bh_transport *t = arg;
	struct port *p = t->impl;
	p->timer = 0;
	if (t->cb.gone)
		t->cb.gone(t->cb.ctx);
}

static void die(struct bh_transport *t)
{
	struct port *p = t->impl;
	if (p->dead)
		return;
	p->dead = true;
	bh_loop_fd(p->loop, p->fd, 0, NULL, NULL);
	if (p->timer)
		bh_loop_cancel(p->loop, p->timer);
	p->timer = bh_loop_timer(p->loop, bh_now_ns(), report_gone, t);
}

static void ready(void *arg, unsigned events)
{
	struct bh_transport *t = arg;
	struct port *p = t->impl;
	(void)events;
	ssize_t n = read(p->fd, p->in, sizeof p->in); // one packet a read
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	if (n <= 0) {
		die(t);
		return;
	}
	bh_transport_hold(t); // closing inside the callback must not take the buffer away
	if (t->cb.rx)
		t->cb.rx(t->cb.ctx, p->in, (size_t)n);
	bh_wipe(p->in, (size_t)n); // it may have held a key
	bh_transport_release(t);
}

int bh_packet_send(struct bh_transport *t, const uint8_t *data, size_t len)
{
	struct port *p = t->impl;
	if (p->dead)
		return -EPIPE;
	// a packet goes whole or not at all
	ssize_t w = p->raw ? write(p->fd, data, len) : send(p->fd, data, len, MSG_NOSIGNAL);
	if (w == (ssize_t)len)
		return 0;
	if (w < 0 && (errno == EAGAIN || errno == EINTR))
		return -EAGAIN;
	die(t);
	return -EPIPE;
}

static void link_up(void *arg)
{
	struct bh_transport *t = arg;
	struct port *p = t->impl;
	p->timer = 0;
	if (t->cb.link)
		t->cb.link(t->cb.ctx, true);
}

int bh_packet_attach(struct bh_transport *t, struct bh_loop *loop, int fd, bool raw)
{
	struct port *p = calloc(1, sizeof *p);
	if (!p)
		return -ENOMEM;
	p->loop = loop;
	p->fd = fd;
	p->raw = raw;
	t->impl = p;
	int rc = bh_loop_fd(loop, fd, BH_IN, ready, t);
	if (rc == 0)
		rc = p->timer = bh_loop_timer(loop, bh_now_ns(), link_up, t);
	if (rc < 0) {
		bh_loop_fd(loop, fd, 0, NULL, NULL);
		free(p);
		return rc;
	}
	return 0;
}

void bh_packet_close(struct bh_transport *t)
{
	struct port *p = t->impl;
	if (!p->dead)
		bh_loop_fd(p->loop, p->fd, 0, NULL, NULL);
	if (p->timer)
		bh_loop_cancel(p->loop, p->timer);
	close(p->fd);
	bh_wipe(p->in, sizeof p->in);
	free(p);
}
