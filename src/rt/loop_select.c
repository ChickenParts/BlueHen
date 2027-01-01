// Systems without a usable poll: select, woken through a pipe.
#include "rt/loop.h"
#include "rt/wake_pipe.h"
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>

struct be {
	int wake[2], max;
	fd_set in, out;
};

static void *be_open(void)
{
	struct be *b = calloc(1, sizeof *b);
	if (!b)
		return NULL;
	if (bh_wake_open(b->wake)) {
		free(b);
		return NULL;
	}
	if (b->wake[0] >= FD_SETSIZE) {
		close(b->wake[0]);
		close(b->wake[1]);
		free(b);
		return NULL;
	}
	FD_ZERO(&b->in);
	FD_ZERO(&b->out);
	FD_SET(b->wake[0], &b->in);
	b->max = b->wake[0];
	return b;
}

static void be_close(void *v)
{
	struct be *b = v;
	close(b->wake[0]);
	close(b->wake[1]);
	free(b);
}

static int be_set_fd(void *v, int fd, unsigned old, unsigned events)
{
	struct be *b = v;
	(void)old;
	if (fd >= FD_SETSIZE)
		return -EBADF;
	FD_CLR(fd, &b->in);
	FD_CLR(fd, &b->out);
	if (events & BH_IN)
		FD_SET(fd, &b->in);
	if (events & BH_OUT)
		FD_SET(fd, &b->out);
	if (events && fd > b->max)
		b->max = fd;
	return 0;
}

// select has no hang-up report: readable with nothing to read is one.
static bool at_end(int fd)
{
	char c;
	ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
	if (n == 0)
		return true;
	if (n > 0)
		return false;
	int avail = 1;
	return errno == ENOTSOCK && !ioctl(fd, FIONREAD, &avail) && avail == 0;
}

static int be_wait(void *v, uint64_t timeout_ns, void (*ready)(void *, int, unsigned), void *ctx)
{
	struct be *b = v;
	fd_set in = b->in, out = b->out;
	struct timeval t = { (time_t)(timeout_ns / 1000000000), (suseconds_t)((timeout_ns % 1000000000 + 999) / 1000) };
	if (t.tv_usec >= 1000000) {
		t.tv_sec++;
		t.tv_usec -= 1000000;
	}
	int n = select(b->max + 1, &in, &out, NULL, timeout_ns == UINT64_MAX ? NULL : &t);
	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	if (FD_ISSET(b->wake[0], &in))
		bh_wake_drain(b->wake[0]);
	for (int fd = 0; fd <= b->max; fd++) {
		if (fd == b->wake[0])
			continue;
		unsigned ev = (FD_ISSET(fd, &in) ? BH_IN : 0) | (FD_ISSET(fd, &out) ? BH_OUT : 0);
		if (ev & BH_IN && at_end(fd))
			ev |= BH_HUP;
		if (ev)
			ready(ctx, fd, ev);
	}
	return 0;
}

static void be_wake(void *v) { bh_wake_write(((struct be *)v)->wake[1]); }

const struct bh_loop_ops bh_loop_select = { "select", be_open, be_close, be_set_fd, be_wait, be_wake };
