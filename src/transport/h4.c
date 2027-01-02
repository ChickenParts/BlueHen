// "h4:PATH": H4 packets over a Unix stream socket.
#include "bluehen/limits.h"
#include "bluehen/transport.h"
#include "core/bound.h"
#include "core/secret.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "transport/h4frame.h"
#include "transport/port.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct packet {
	size_t len, off;
	uint8_t b[];
};
struct h4 {
	struct bh_loop *loop;
	int fd, timer;
	bool dead; // nothing more is read or written
	bool socket;
	struct packet *tx[BH_TX_QUEUE];
	unsigned tx_head, tx_n;
	uint8_t in[BH_H4_MAX];
	size_t in_n;
};

static void ready(void *arg, unsigned events);

static void watch(struct bh_transport *t)
{
	struct h4 *h = t->impl;
	bh_loop_fd(h->loop, h->fd, h->tx_n ? BH_IN | BH_OUT : BH_IN, ready, t);
}

// A packet may hold a key: nothing of it stays in memory given back.
static void packet_free(struct packet *p)
{
	bh_wipe(p->b, p->len);
	free(p);
}

// Reports that the channel is gone, once.
static void report_gone(void *arg)
{
	struct bh_transport *t = arg;
	struct h4 *h = t->impl;
	h->timer = 0;
	if (t->cb.gone)
		t->cb.gone(t->cb.ctx); // may close: nothing of t is touched after
}

static void die(struct bh_transport *t)
{
	struct h4 *h = t->impl;
	if (h->dead)
		return;
	h->dead = true;
	bh_loop_fd(h->loop, h->fd, 0, NULL, NULL);
	if (h->timer)
		bh_loop_cancel(h->loop, h->timer);
	// Not from here: we may be inside a send.
	h->timer = bh_loop_timer(h->loop, bh_now_ns(), report_gone, t);
}

// Writes as much as the socket takes. The number of bytes, or -1.
static ssize_t put(struct h4 *h, const uint8_t *p, size_t n)
{
	ssize_t w = h->socket ? send(h->fd, p, n, MSG_NOSIGNAL) : write(h->fd, p, n);
	if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return 0;
	return w;
}

static void flush(struct bh_transport *t)
{
	struct h4 *h = t->impl;
	while (h->tx_n) {
		struct packet *p = h->tx[h->tx_head];
		ssize_t w = put(h, p->b + p->off, p->len - p->off);
		if (w < 0) {
			die(t);
			return;
		}
		p->off += (size_t)w;
		if (p->off < p->len)
			break;
		packet_free(p);
		h->tx_head = (h->tx_head + 1) % BH_TX_QUEUE;
		h->tx_n--;
	}
	watch(t);
}

static int h4_send(struct bh_transport *t, const uint8_t *data, size_t len)
{
	struct h4 *h = t->impl;
	if (h->dead)
		return -EPIPE;
	if (BH_BOUND(BH_B_TR_SEND_LEN, len == 0 || len > BH_H4_MAX))
		return -EINVAL;
	size_t off = 0;
	if (!h->tx_n) {
		ssize_t w = put(h, data, len);
		if (w < 0) {
			die(t);
			return -EPIPE;
		}
		off = (size_t)w;
		if (off == len)
			return 0;
	}
	if (BH_BOUND(BH_B_TR_QUEUE, h->tx_n >= BH_TX_QUEUE))
		return -EAGAIN;
	struct packet *p = malloc(sizeof *p + len);
	if (!p)
		return -ENOMEM;
	p->len = len;
	p->off = off;
	memcpy(p->b, data, len);
	h->tx[(h->tx_head + h->tx_n++) % BH_TX_QUEUE] = p;
	watch(t);
	return 0;
}

static void receive(struct bh_transport *t)
{
	struct h4 *h = t->impl;
	ssize_t n = read(h->fd, h->in + h->in_n, sizeof h->in - h->in_n);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	if (n <= 0) {
		die(t);
		return;
	}
	h->in_n += (size_t)n;
	size_t at = 0;
	bh_transport_hold(t);
	while (!t->closed && !h->dead) {
		int len = bh_h4_frame(h->in + at, h->in_n - at, false);
		if (len < 0) {
			die(t);
			break;
		}
		if (len == 0 || (size_t)len > h->in_n - at)
			break;
		if (t->cb.rx)
			t->cb.rx(t->cb.ctx, h->in + at, (size_t)len);
		at += (size_t)len;
	}
	if (!t->closed) {
		h->in_n -= at;
		memmove(h->in, h->in + at, h->in_n);
		bh_wipe(h->in + h->in_n, at); // what was handed over
	}
	bh_transport_release(t);
}

static void ready(void *arg, unsigned events)
{
	struct bh_transport *t = arg;
	struct h4 *h = t->impl;
	bh_transport_hold(t);
	if ((events & BH_OUT) && !h->dead)
		flush(t);
	if ((events & (BH_IN | BH_HUP)) && !h->dead && !t->closed)
		receive(t);
	bh_transport_release(t);
}

static void link_up(void *arg)
{
	struct bh_transport *t = arg;
	struct h4 *h = t->impl;
	h->timer = 0;
	if (t->cb.link)
		t->cb.link(t->cb.ctx, true);
}

static int h4_open(struct bh_transport *t, struct bh_loop *loop, const char *path)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof a.sun_path)
		return -ENAMETOOLONG;
	strcpy(a.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -errno;
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
		int err = errno;
		close(fd);
		return -err;
	}
	int rc = bh_h4_attach(t, loop, fd, true);
	if (rc < 0)
		close(fd);
	return rc;
}

int bh_h4_attach(struct bh_transport *t, struct bh_loop *loop, int fd, bool socket)
{
	struct h4 *h = calloc(1, sizeof *h);
	if (!h)
		return -ENOMEM;
	h->loop = loop;
	h->fd = fd;
	h->socket = socket;
	t->impl = h;
	int rc = bh_loop_fd(loop, fd, BH_IN, ready, t);
	if (rc == 0)
		rc = h->timer = bh_loop_timer(loop, bh_now_ns(), link_up, t);
	if (rc < 0) {
		bh_loop_fd(loop, fd, 0, NULL, NULL);
		free(h);
		return rc;
	}
	return 0;
}

static void h4_close(struct bh_transport *t)
{
	struct h4 *h = t->impl;
	if (!h->dead)
		bh_loop_fd(h->loop, h->fd, 0, NULL, NULL);
	if (h->timer)
		bh_loop_cancel(h->loop, h->timer);
	close(h->fd);
	while (h->tx_n) {
		packet_free(h->tx[h->tx_head]);
		h->tx_head = (h->tx_head + 1) % BH_TX_QUEUE;
		h->tx_n--;
	}
	bh_wipe(h->in, sizeof h->in);
	free(h);
}

const struct bh_transport_ops bh_transport_h4 = { "h4", h4_open, h4_send, h4_close };
