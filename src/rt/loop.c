// The part of the event loop that every backend shares.
#include "rt/loop.h"
#include "rt/clock.h"
#include "rt/thread.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static const struct bh_loop_ops *const table[] = {
#include "loop_table.h"
};
#define N_BACKENDS (sizeof table / sizeof table[0])

struct fd_ent {
	int fd;
	unsigned events;
	uint64_t serial; // changes when the watch is new, so a stale report is dropped
	bh_fd_fn fn;
	void *arg;
};
struct timer {
	int id;
	uint64_t at, seq;
	bh_fn fn;
	void *arg;
};
struct posted {
	struct posted *next;
	bh_fn fn;
	void *arg;
};
struct ready {
	int fd;
	unsigned events;
	uint64_t serial;
};

struct bh_loop {
	const struct bh_loop_ops *ops;
	void *be;
	struct fd_ent *fds;
	size_t n_fds, cap_fds;
	struct timer *timers;
	size_t n_timers, cap_timers;
	struct ready *ready;
	size_t n_ready, cap_ready;
	uint64_t serial, timer_seq;
	int next_id;
	mtx_t lock; // protects the posted list
	struct posted *head, **tail;
	atomic_bool quit;
};

const char *bh_loop_backend_name(unsigned i) { return i < N_BACKENDS ? table[i]->name : NULL; }

struct bh_loop *bh_loop_new_ops(const struct bh_loop_ops *ops)
{
	struct bh_loop *l = calloc(1, sizeof *l);
	if (!l)
		return NULL;
	l->ops = ops;
	l->tail = &l->head;
	l->next_id = 1;
	atomic_init(&l->quit, false);
	if (mtx_init(&l->lock, mtx_plain) != thrd_success) {
		free(l);
		return NULL;
	}
	l->be = ops->open();
	if (!l->be) {
		mtx_destroy(&l->lock);
		free(l);
		return NULL;
	}
	return l;
}

struct bh_loop *bh_loop_new(const char *backend)
{
	for (size_t i = 0; i < N_BACKENDS; i++)
		if (!backend || !strcmp(backend, table[i]->name))
			return bh_loop_new_ops(table[i]);
	return NULL;
}

const char *bh_loop_backend(const struct bh_loop *l) { return l->ops->name; }

static bool grow(void *arr, size_t *cap, size_t need, size_t size)
{
	if (need <= *cap)
		return true;
	size_t n = *cap ? *cap * 2 : 8;
	while (n < need)
		n *= 2;
	void *p = realloc(*(void **)arr, n * size);
	if (!p)
		return false;
	*(void **)arr = p;
	*cap = n;
	return true;
}

static struct fd_ent *fd_find(struct bh_loop *l, int fd)
{
	for (size_t i = 0; i < l->n_fds; i++)
		if (l->fds[i].fd == fd)
			return &l->fds[i];
	return NULL;
}

int bh_loop_fd(struct bh_loop *l, int fd, unsigned events, bh_fd_fn fn, void *arg)
{
	if (fd < 0)
		return -EBADF;
	struct fd_ent *e = fd_find(l, fd);
	events &= BH_IN | BH_OUT;
	if (!events) {
		if (!e)
			return 0;
		int rc = l->ops->set_fd(l->be, fd, e->events, 0);
		*e = l->fds[--l->n_fds];
		return rc;
	}
	if (!fn)
		return -EINVAL;
	if (!e && (!grow(&l->fds, &l->cap_fds, l->n_fds + 1, sizeof *l->fds) ||
		   !grow(&l->ready, &l->cap_ready, l->n_fds + 1, sizeof *l->ready)))
		return -ENOMEM;
	int rc = l->ops->set_fd(l->be, fd, e ? e->events : 0, events);
	if (rc)
		return rc;
	if (!e) {
		e = &l->fds[l->n_fds++];
		*e = (struct fd_ent){ .fd = fd, .serial = ++l->serial };
	}
	e->events = events;
	e->fn = fn;
	e->arg = arg;
	return 0;
}

int bh_loop_timer(struct bh_loop *l, uint64_t at_ns, bh_fn fn, void *arg)
{
	if (!fn)
		return -EINVAL;
	if (!grow(&l->timers, &l->cap_timers, l->n_timers + 1, sizeof *l->timers))
		return -ENOMEM;
	int id = l->next_id;
	l->next_id = l->next_id == INT32_MAX ? 1 : l->next_id + 1;
	l->timers[l->n_timers++] = (struct timer){ id, at_ns, ++l->timer_seq, fn, arg };
	return id;
}

void bh_loop_cancel(struct bh_loop *l, int id)
{
	for (size_t i = 0; i < l->n_timers; i++) {
		if (l->timers[i].id == id) {
			l->timers[i] = l->timers[--l->n_timers];
			return;
		}
	}
}

int bh_loop_post(struct bh_loop *l, bh_fn fn, void *arg)
{
	if (!fn)
		return -EINVAL;
	struct posted *p = malloc(sizeof *p);
	if (!p)
		return -ENOMEM;
	*p = (struct posted){ NULL, fn, arg };
	mtx_lock(&l->lock);
	bool first = !l->head;
	*l->tail = p;
	l->tail = &p->next;
	mtx_unlock(&l->lock);
	if (first)
		l->ops->wake(l->be);
	return 0;
}

void bh_loop_quit(struct bh_loop *l)
{
	atomic_store(&l->quit, true);
	l->ops->wake(l->be);
}

static void run_posted(struct bh_loop *l)
{
	mtx_lock(&l->lock);
	struct posted *p = l->head;
	l->head = NULL;
	l->tail = &l->head;
	mtx_unlock(&l->lock);
	while (p) {
		struct posted *next = p->next;
		p->fn(p->arg);
		free(p);
		p = next;
	}
}

// Runs due timers in time order. One armed during this pass waits for the next,
// so that descriptors are served in between.
static void run_timers(struct bh_loop *l)
{
	uint64_t now = bh_now_ns(), last = l->timer_seq;
	while (!atomic_load(&l->quit)) {
		struct timer *best = NULL;
		for (size_t i = 0; i < l->n_timers; i++) {
			struct timer *t = &l->timers[i];
			if (t->at <= now && t->seq <= last && (!best || t->at < best->at || (t->at == best->at && t->seq < best->seq)))
				best = t;
		}
		if (!best)
			return;
		struct timer t = *best;
		*best = l->timers[--l->n_timers];
		t.fn(t.arg);
	}
}

static void on_ready(void *ctx, int fd, unsigned events)
{
	struct bh_loop *l = ctx;
	struct fd_ent *e = fd_find(l, fd);
	if (e && l->n_ready < l->cap_ready)
		l->ready[l->n_ready++] = (struct ready){ fd, events, e->serial };
}

int bh_loop_run(struct bh_loop *l)
{
	int rc = 0;
	while (!atomic_load(&l->quit)) {
		run_posted(l);
		run_timers(l);
		if (atomic_load(&l->quit))
			break;
		uint64_t wait = UINT64_MAX, now = bh_now_ns();
		for (size_t i = 0; i < l->n_timers; i++) {
			uint64_t d = l->timers[i].at > now ? l->timers[i].at - now : 0;
			if (d < wait)
				wait = d;
		}
		l->n_ready = 0;
		rc = l->ops->wait(l->be, wait, on_ready, l);
		if (rc)
			break;
		for (size_t i = 0; i < l->n_ready && !atomic_load(&l->quit); i++) {
			struct ready r = l->ready[i];
			struct fd_ent *e = fd_find(l, r.fd);
			unsigned ev = e ? r.events & (e->events | BH_HUP) : 0;
			if (ev && e->serial == r.serial)
				e->fn(e->arg, ev);
		}
	}
	atomic_store(&l->quit, false);
	return rc;
}

void bh_loop_free(struct bh_loop *l)
{
	if (!l)
		return;
	while (l->head) {
		struct posted *next = l->head->next;
		free(l->head);
		l->head = next;
	}
	l->ops->close(l->be);
	mtx_destroy(&l->lock);
	free(l->fds);
	free(l->timers);
	free(l->ready);
	free(l);
}
