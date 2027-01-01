// Event loop: descriptors, one-shot timers, work posted from other threads.
#pragma once
#include <stdint.h>

struct bh_loop;

enum { BH_IN = 1, BH_OUT = 2, BH_HUP = 4 };
typedef void (*bh_fd_fn)(void *arg, unsigned events);
typedef void (*bh_fn)(void *arg);

// What a port fills in. Timers and posted work are shared code above it.
struct bh_loop_ops {
	const char *name;
	void *(*open)(void);
	void (*close)(void *be);
	// `old` is the events watched before (0: not watched); events 0 removes. 0 or -errno.
	int (*set_fd)(void *be, int fd, unsigned old, unsigned events);
	// Waits at most timeout_ns (UINT64_MAX: forever) and reports ready descriptors. 0 or -errno.
	int (*wait)(void *be, uint64_t timeout_ns, void (*ready)(void *ctx, int fd, unsigned events), void *ctx);
	// Ends a wait() from any thread or a signal handler.
	void (*wake)(void *be);
};

extern const struct bh_loop_ops bh_loop_epoll, bh_loop_kqueue, bh_loop_poll, bh_loop_select;

// The backends this build has, best first; NULL ends the list.
const char *bh_loop_backend_name(unsigned i);

struct bh_loop *bh_loop_new(const char *backend); // NULL = best available
struct bh_loop *bh_loop_new_ops(const struct bh_loop_ops *);
const char *bh_loop_backend(const struct bh_loop *);
int bh_loop_fd(struct bh_loop *, int fd, unsigned events, bh_fd_fn, void *arg); // events 0 removes; 0 or -errno
int bh_loop_timer(struct bh_loop *, uint64_t at_ns, bh_fn, void *arg);          // one shot; id > 0 or -errno
void bh_loop_cancel(struct bh_loop *, int id);
int bh_loop_post(struct bh_loop *, bh_fn, void *arg); // from any thread
int bh_loop_run(struct bh_loop *);                    // until bh_loop_quit
void bh_loop_quit(struct bh_loop *);                  // from any thread or a signal handler
void bh_loop_free(struct bh_loop *);
