// C11 threads, or the part of them we use on top of pthreads.
#pragma once
#if defined(__STDC_NO_THREADS__) || defined(__APPLE__) || defined(BH_THREADS_PTHREAD)
#include <pthread.h>
#include <stdlib.h>

typedef pthread_mutex_t mtx_t;
typedef pthread_cond_t cnd_t;
typedef pthread_t thrd_t;
typedef int (*thrd_start_t)(void *);
enum { thrd_success = 0, thrd_error = 1, mtx_plain = 0 };

static inline int mtx_init(mtx_t *m, int type)
{
	(void)type;
	return pthread_mutex_init(m, NULL) ? thrd_error : thrd_success;
}
static inline int mtx_lock(mtx_t *m) { return pthread_mutex_lock(m) ? thrd_error : thrd_success; }
static inline int mtx_unlock(mtx_t *m) { return pthread_mutex_unlock(m) ? thrd_error : thrd_success; }
static inline void mtx_destroy(mtx_t *m) { pthread_mutex_destroy(m); }

static inline int cnd_init(cnd_t *c) { return pthread_cond_init(c, NULL) ? thrd_error : thrd_success; }
static inline int cnd_signal(cnd_t *c) { return pthread_cond_signal(c) ? thrd_error : thrd_success; }
static inline int cnd_wait(cnd_t *c, mtx_t *m) { return pthread_cond_wait(c, m) ? thrd_error : thrd_success; }
static inline void cnd_destroy(cnd_t *c) { pthread_cond_destroy(c); }

struct bh_thrd_start {
	thrd_start_t fn;
	void *arg;
};
static inline void *bh_thrd_trampoline(void *p)
{
	struct bh_thrd_start s = *(struct bh_thrd_start *)p;
	free(p);
	s.fn(s.arg);
	return NULL;
}
static inline int thrd_create(thrd_t *t, thrd_start_t fn, void *arg)
{
	struct bh_thrd_start *s = malloc(sizeof *s);
	if (!s)
		return thrd_error;
	*s = (struct bh_thrd_start){ fn, arg };
	if (pthread_create(t, NULL, bh_thrd_trampoline, s)) {
		free(s);
		return thrd_error;
	}
	return thrd_success;
}
// The result of the thread function is not carried.
static inline int thrd_join(thrd_t t, int *res)
{
	if (res)
		*res = 0;
	return pthread_join(t, NULL) ? thrd_error : thrd_success;
}
#else
#include <threads.h>
#endif
