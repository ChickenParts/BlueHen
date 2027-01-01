// Linux: epoll, woken through an eventfd.
#include "rt/loop.h"
#include "rt/wake_pipe.h"
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>

struct be {
	int ep, ev;
};

static void be_close(void *p)
{
	struct be *b = p;
	if (b->ev >= 0)
		close(b->ev);
	if (b->ep >= 0)
		close(b->ep);
	free(b);
}

static void *be_open(void)
{
	struct be *b = malloc(sizeof *b);
	if (!b)
		return NULL;
	b->ep = epoll_create1(EPOLL_CLOEXEC);
	b->ev = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct epoll_event e = { .events = EPOLLIN, .data.fd = b->ev };
	if (b->ep < 0 || b->ev < 0 || epoll_ctl(b->ep, EPOLL_CTL_ADD, b->ev, &e)) {
		be_close(b);
		return NULL;
	}
	return b;
}

static int be_set_fd(void *p, int fd, unsigned old, unsigned events)
{
	struct be *b = p;
	struct epoll_event e = { .data.fd = fd };
	if (events & BH_IN)
		e.events |= EPOLLIN | EPOLLRDHUP;
	if (events & BH_OUT)
		e.events |= EPOLLOUT;
	int op = !events ? EPOLL_CTL_DEL : old ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
	if (!epoll_ctl(b->ep, op, fd, &e))
		return 0;
	// A descriptor closed before it was removed is already gone from the set.
	return !events && (errno == EBADF || errno == ENOENT) ? 0 : -errno;
}

static int be_wait(void *p, uint64_t timeout_ns, void (*ready)(void *, int, unsigned), void *ctx)
{
	struct be *b = p;
	struct epoll_event e[16];
	int n = epoll_wait(b->ep, e, 16, bh_timeout_ms(timeout_ns));
	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		if (e[i].data.fd == b->ev) {
			eventfd_t v;
			eventfd_read(b->ev, &v);
			continue;
		}
		unsigned ev = 0;
		if (e[i].events & EPOLLIN)
			ev |= BH_IN;
		if (e[i].events & EPOLLOUT)
			ev |= BH_OUT;
		if (e[i].events & (EPOLLHUP | EPOLLRDHUP | EPOLLERR))
			ev |= BH_HUP;
		ready(ctx, e[i].data.fd, ev);
	}
	return 0;
}

static void be_wake(void *p)
{
	struct be *b = p;
	int saved = errno;
	eventfd_write(b->ev, 1);
	errno = saved;
}

const struct bh_loop_ops bh_loop_epoll = { "epoll", be_open, be_close, be_set_fd, be_wait, be_wake };
