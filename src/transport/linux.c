// "linux:hciN": the whole controller through an HCI "user channel" socket of Linux. The
// controller has to be down and the program needs CAP_NET_ADMIN. The socket address and
// the numbers are the system call interface, declared here to need no library headers.
#include "bluehen/transport.h"
#include "core/bound.h"
#include "core/secret.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "transport/h4frame.h"
#include "transport/linux.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#define FAMILY_BLUETOOTH 31 // AF_BLUETOOTH
#define PROTO_HCI 1         // BTPROTO_HCI
#define CHANNEL_USER 1      // HCI_CHANNEL_USER

struct hci_address {
	sa_family_t family;
	unsigned short dev, channel;
};

struct port {
	struct bh_loop *loop;
	int fd, timer;
	bool dead;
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

static int linux_send(struct bh_transport *t, const uint8_t *data, size_t len)
{
	struct port *p = t->impl;
	if (p->dead)
		return -EPIPE;
	ssize_t w = write(p->fd, data, len); // a packet goes whole or not at all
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

// "hci" and a number below 0xFFFF (which means "none"), nothing else.
int bh_linux_index(const char *s)
{
	if (BH_BOUND(BH_B_TR_LINUX_NAME, strncmp(s, "hci", 3) != 0))
		return -1;
	s += 3;
	long v = 0;
	if (BH_BOUND(BH_B_TR_LINUX_EMPTY, !*s))
		return -1;
	for (; *s; s++) {
		if (BH_BOUND(BH_B_TR_LINUX_DIGIT, *s < '0' || *s > '9'))
			return -1;
		v = v * 10 + (*s - '0');
		if (BH_BOUND(BH_B_TR_LINUX_RANGE, v >= 0xFFFF))
			return -1;
	}
	return (int)v;
}

// Says what to do about an error, once until another one comes.
static void advise(const char *name, int err)
{
	static int last;
	if (err == last)
		return;
	last = err;
	if (err == EBUSY)
		fprintf(stderr, "%s is up: take it down first (btmgmt power off, or hciconfig %s down)\n", name, name);
	else if (err == EPERM || err == EACCES)
		fprintf(stderr, "%s: opening it needs CAP_NET_ADMIN\n", name);
	else if (err == ERFKILL)
		fprintf(stderr, "%s is blocked (rfkill unblock bluetooth)\n", name);
}

static int linux_open(struct bh_transport *t, struct bh_loop *loop, const char *arg)
{
	int index = bh_linux_index(arg);
	if (index < 0)
		return -EINVAL;
	int fd = socket(FAMILY_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, PROTO_HCI);
	if (fd < 0)
		return -errno;
	struct hci_address a = { .family = FAMILY_BLUETOOTH, .dev = (unsigned short)index, .channel = CHANNEL_USER };
	if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
		int err = errno;
		close(fd);
		advise(arg, err);
		return -err;
	}
	struct port *p = calloc(1, sizeof *p);
	if (!p) {
		close(fd);
		return -ENOMEM;
	}
	p->loop = loop;
	p->fd = fd;
	t->impl = p;
	int rc = bh_loop_fd(loop, fd, BH_IN, ready, t);
	if (rc == 0)
		rc = p->timer = bh_loop_timer(loop, bh_now_ns(), link_up, t);
	if (rc < 0) {
		bh_loop_fd(loop, fd, 0, NULL, NULL);
		close(fd);
		free(p);
		return rc;
	}
	return 0;
}

static void linux_close(struct bh_transport *t)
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

const struct bh_transport_ops bh_transport_linux = { "linux", linux_open, linux_send, linux_close };
#endif
