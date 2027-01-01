// BSD and macOS: kqueue, woken through EVFILT_USER.
// Not compiled or tested yet: the development system has no kqueue.
#include "rt/loop.h"
#include "rt/clock.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/types.h>
#include <unistd.h>

struct be {
	int kq;
};

static void *be_open(void)
{
	struct be *b = malloc(sizeof *b);
	if (!b)
		return NULL;
	b->kq = kqueue();
	struct kevent k;
	EV_SET(&k, 0, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (b->kq < 0 || kevent(b->kq, &k, 1, NULL, 0, NULL)) {
		if (b->kq >= 0)
			close(b->kq);
		free(b);
		return NULL;
	}
	return b;
}

static void be_close(void *p)
{
	struct be *b = p;
	close(b->kq);
	free(b);
}

static int be_set_fd(void *p, int fd, unsigned old, unsigned events)
{
	struct be *b = p;
	static const struct {
		unsigned bit;
		short filter;
	} f[2] = { { BH_IN, EVFILT_READ }, { BH_OUT, EVFILT_WRITE } };
	for (int i = 0; i < 2; i++) {
		if ((old & f[i].bit) == (events & f[i].bit))
			continue;
		struct kevent k;
		EV_SET(&k, fd, f[i].filter, events & f[i].bit ? EV_ADD : EV_DELETE, 0, 0, NULL);
		if (kevent(b->kq, &k, 1, NULL, 0, NULL) && (events || (errno != EBADF && errno != ENOENT)))
			return -errno;
	}
	return 0;
}

static int be_wait(void *p, uint64_t timeout_ns, void (*ready)(void *, int, unsigned), void *ctx)
{
	struct be *b = p;
	struct kevent k[16];
	struct timespec t = { (time_t)(timeout_ns / BH_SEC), (long)(timeout_ns % BH_SEC) };
	int n = kevent(b->kq, NULL, 0, k, 16, timeout_ns == UINT64_MAX ? NULL : &t);
	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		if (k[i].filter == EVFILT_USER)
			continue;
		unsigned ev = k[i].filter == EVFILT_READ ? BH_IN : BH_OUT;
		if (k[i].flags & (EV_EOF | EV_ERROR))
			ev |= BH_HUP;
		ready(ctx, (int)k[i].ident, ev);
	}
	return 0;
}

static void be_wake(void *p)
{
	struct be *b = p;
	struct kevent k;
	int saved = errno;
	EV_SET(&k, 0, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	kevent(b->kq, &k, 1, NULL, 0, NULL);
	errno = saved;
}

const struct bh_loop_ops bh_loop_kqueue = { "kqueue", be_open, be_close, be_set_fd, be_wait, be_wake };
