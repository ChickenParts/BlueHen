// Every case runs on every backend compiled in.
#include "check.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "rt/thread.h"
#include <errno.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

static void quit(void *l) { bh_loop_quit(l); }

// ---- timers ----
static int order[8], n_order;
static void record(void *arg)
{
	order[n_order++] = *(int *)arg;
}
static int fires_in_order(struct bh_loop *l)
{
	static int ms[] = { 30, 10, 20 };
	uint64_t t = bh_now_ns();
	n_order = 0;
	for (int i = 0; i < 3; i++)
		if (bh_loop_timer(l, t + (uint64_t)ms[i] * BH_MS, record, &ms[i]) <= 0)
			return 0;
	bh_loop_timer(l, t + 40 * BH_MS, quit, l);
	bh_loop_run(l);
	return n_order == 3 && order[0] == 10 && order[1] == 20 && order[2] == 30 && bh_now_ns() >= t + 40 * BH_MS;
}

static int cancelled_timer_never_fires(struct bh_loop *l)
{
	static int one = 1;
	uint64_t t = bh_now_ns();
	n_order = 0;
	int id = bh_loop_timer(l, t + 5 * BH_MS, record, &one);
	int other = bh_loop_timer(l, t + 15 * BH_MS, quit, l);
	bh_loop_cancel(l, id);
	bh_loop_cancel(l, id);
	bh_loop_cancel(l, 12345);
	bh_loop_run(l);
	return id > 0 && other > 0 && id != other && n_order == 0;
}

// A timer that re-arms itself for "now" must not starve descriptors.
static int again_fd_seen, again_count;
static struct bh_loop *again_loop;
static void again(void *arg)
{
	if (++again_count < 100000 && !again_fd_seen)
		bh_loop_timer(again_loop, 0, again, arg);
	else
		bh_loop_quit(again_loop);
}
static void again_fd(void *arg, unsigned ev)
{
	(void)arg, (void)ev;
	again_fd_seen = 1;
}
static int due_timers_do_not_starve(struct bh_loop *l)
{
	int p[2];
	if (pipe(p) || write(p[1], "x", 1) != 1)
		return 0;
	again_loop = l;
	again_fd_seen = again_count = 0;
	bh_loop_fd(l, p[0], BH_IN, again_fd, NULL);
	bh_loop_timer(l, 0, again, NULL);
	bh_loop_run(l);
	bh_loop_fd(l, p[0], 0, NULL, NULL);
	close(p[0]), close(p[1]);
	return again_fd_seen && again_count < 100;
}

// ---- descriptors ----
struct pair {
	struct bh_loop *l;
	int fd, other;
	int *ran;
};
static void remove_other(void *arg, unsigned ev)
{
	struct pair *p = arg;
	(void)ev;
	(*p->ran)++;
	bh_loop_fd(p->l, p->other, 0, NULL, NULL);
	bh_loop_fd(p->l, p->fd, 0, NULL, NULL);
	bh_loop_timer(p->l, bh_now_ns() + 5 * BH_MS, quit, p->l);
}
static int remove_other_fd_inside_callback(struct bh_loop *l)
{
	int a[2], b[2], ran = 0;
	if (pipe(a) || pipe(b) || write(a[1], "x", 1) != 1 || write(b[1], "x", 1) != 1)
		return -1;
	struct pair pa = { l, a[0], b[0], &ran }, pb = { l, b[0], a[0], &ran };
	bh_loop_fd(l, a[0], BH_IN, remove_other, &pa);
	bh_loop_fd(l, b[0], BH_IN, remove_other, &pb);
	bh_loop_run(l);
	close(a[0]), close(a[1]), close(b[0]), close(b[1]);
	return ran;
}

struct seen {
	struct bh_loop *l;
	int fd;
	unsigned events;
};
static void on_seen(void *arg, unsigned ev)
{
	struct seen *s = arg;
	s->events = ev;
	bh_loop_fd(s->l, s->fd, 0, NULL, NULL);
	bh_loop_quit(s->l);
}
static unsigned wait_events(struct bh_loop *l, int fd, unsigned want)
{
	struct seen s = { l, fd, 0 };
	int guard = bh_loop_timer(l, bh_now_ns() + 2 * BH_SEC, quit, l);
	if (bh_loop_fd(l, fd, want, on_seen, &s))
		return 0;
	bh_loop_run(l);
	bh_loop_cancel(l, guard);
	return s.events;
}
static int hup_reported(struct bh_loop *l)
{
	int s[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, s))
		return 0;
	close(s[1]);
	unsigned ev = wait_events(l, s[0], BH_IN);
	close(s[0]);
	return (ev & BH_HUP) != 0;
}
static int data_is_not_hup(struct bh_loop *l)
{
	int s[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) || write(s[1], "x", 1) != 1)
		return 0;
	unsigned in = wait_events(l, s[0], BH_IN);
	unsigned out = wait_events(l, s[1], BH_OUT);
	close(s[0]), close(s[1]);
	return in == BH_IN && out == BH_OUT;
}
static int bad_arguments_refused(struct bh_loop *l)
{
	return bh_loop_fd(l, -1, BH_IN, on_seen, NULL) == -EBADF && bh_loop_fd(l, 0, BH_IN, NULL, NULL) == -EINVAL &&
	       bh_loop_timer(l, 0, NULL, NULL) == -EINVAL && bh_loop_post(l, NULL, NULL) == -EINVAL;
}

// ---- threads ----
static int posted;
static void count_post(void *l)
{
	if (++posted == 80000)
		bh_loop_quit(l);
}
static int poster(void *l)
{
	for (int i = 0; i < 10000; i++)
		while (bh_loop_post(l, count_post, l))
			;
	return 0;
}
static int post_from_8_threads(struct bh_loop *l)
{
	thrd_t t[8];
	posted = 0;
	for (int i = 0; i < 8; i++)
		if (thrd_create(&t[i], poster, l) != thrd_success)
			return -1;
	bh_loop_run(l);
	for (int i = 0; i < 8; i++)
		thrd_join(t[i], NULL);
	return posted;
}
static int quitter(void *l)
{
	usleep(20000);
	bh_loop_quit(l);
	return 0;
}
static int quit_from_thread_wakes(struct bh_loop *l)
{
	thrd_t t;
	uint64_t start = bh_now_ns();
	if (thrd_create(&t, quitter, l) != thrd_success)
		return 0;
	int rc = bh_loop_run(l); // nothing to do: sleeps until woken
	thrd_join(t, NULL);
	return rc == 0 && bh_now_ns() - start < 5 * BH_SEC;
}

int main(void)
{
	int backends = 0;
	for (unsigned i = 0; bh_loop_backend_name(i); i++, backends++) {
		const char *name = bh_loop_backend_name(i);
		printf("-- %s\n", name);
		struct bh_loop *l = bh_loop_new(name);
		CHECK(l != NULL);
		if (!l)
			continue;
		CHECK(!strcmp(bh_loop_backend(l), name));
		CHECK(fires_in_order(l));
		CHECK(cancelled_timer_never_fires(l));
		CHECK(due_timers_do_not_starve(l));
		CHECK(remove_other_fd_inside_callback(l) == 1);
		CHECK(post_from_8_threads(l) == 80000);
		CHECK(quit_from_thread_wakes(l));
		CHECK(hup_reported(l));
		CHECK(data_is_not_hup(l));
		CHECK(bad_arguments_refused(l));
		if (!strcmp(name, "select")) {
			int big = fcntl(0, F_DUPFD, FD_SETSIZE);
			if (big >= 0) {
				CHECK(bh_loop_fd(l, big, BH_IN, on_seen, NULL) == -EBADF);
				close(big);
			} else {
				printf("SKIP: cannot make a descriptor above FD_SETSIZE\n");
			}
		}
		bh_loop_free(l);
	}
	CHECK(backends >= 2);
	struct bh_loop *l = bh_loop_new(NULL);
	CHECK(l && !strcmp(bh_loop_backend(l), bh_loop_backend_name(0)));
	bh_loop_free(l);
	CHECK(bh_loop_new("nonesuch") == NULL);
	return check_done();
}
