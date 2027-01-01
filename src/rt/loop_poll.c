// Any POSIX system: poll, woken through a pipe.
#include "rt/loop.h"
#include "rt/wake_pipe.h"
#include <poll.h>
#include <stdlib.h>

struct be {
	int wake[2];
	struct pollfd *p; // p[0] is the wake-up pipe
	size_t n, cap;
};

static void *be_open(void)
{
	struct be *b = calloc(1, sizeof *b);
	if (!b)
		return NULL;
	b->cap = 8;
	b->p = malloc(b->cap * sizeof *b->p);
	if (!b->p || bh_wake_open(b->wake)) {
		free(b->p);
		free(b);
		return NULL;
	}
	b->p[0] = (struct pollfd){ b->wake[0], POLLIN, 0 };
	b->n = 1;
	return b;
}

static void be_close(void *v)
{
	struct be *b = v;
	close(b->wake[0]);
	close(b->wake[1]);
	free(b->p);
	free(b);
}

static int be_set_fd(void *v, int fd, unsigned old, unsigned events)
{
	struct be *b = v;
	size_t i = 1;
	while (i < b->n && b->p[i].fd != fd)
		i++;
	if (!events) {
		if (i < b->n)
			b->p[i] = b->p[--b->n];
		return 0;
	}
	(void)old;
	if (i == b->n) {
		if (b->n == b->cap) {
			struct pollfd *p = realloc(b->p, 2 * b->cap * sizeof *p);
			if (!p)
				return -ENOMEM;
			b->p = p;
			b->cap *= 2;
		}
		b->n++;
	}
	short want = (short)((events & BH_IN ? POLLIN : 0) | (events & BH_OUT ? POLLOUT : 0));
	b->p[i] = (struct pollfd){ fd, want, 0 };
	return 0;
}

static int be_wait(void *v, uint64_t timeout_ns, void (*ready)(void *, int, unsigned), void *ctx)
{
	struct be *b = v;
	int n = poll(b->p, (nfds_t)b->n, bh_timeout_ms(timeout_ns));
	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	if (b->p[0].revents)
		bh_wake_drain(b->wake[0]);
	for (size_t i = 1; i < b->n; i++) {
		short r = b->p[i].revents;
		unsigned ev = (r & POLLIN ? BH_IN : 0) | (r & POLLOUT ? BH_OUT : 0) |
			      (r & (POLLHUP | POLLERR | POLLNVAL) ? BH_HUP : 0);
		if (ev)
			ready(ctx, b->p[i].fd, ev);
	}
	return 0;
}

static void be_wake(void *v) { bh_wake_write(((struct be *)v)->wake[1]); }

const struct bh_loop_ops bh_loop_poll = { "poll", be_open, be_close, be_set_fd, be_wait, be_wake };
