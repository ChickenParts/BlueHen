// The only file that knows which clock call the system has.
#include "rt/clock.h"
#include <time.h>

#if defined(TIME_MONOTONIC) && !defined(BH_CLOCK_FALLBACK)
uint64_t bh_now_ns(void)
{
	struct timespec t = { 0 };
	timespec_get(&t, TIME_MONOTONIC);
	return (uint64_t)t.tv_sec * BH_SEC + (uint64_t)t.tv_nsec;
}

uint64_t bh_clock_res_ns(void)
{
	struct timespec t = { 0 };
	timespec_getres(&t, TIME_MONOTONIC);
	return (uint64_t)t.tv_sec * BH_SEC + (uint64_t)t.tv_nsec;
}
#else
uint64_t bh_now_ns(void)
{
	struct timespec t = { 0 };
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * BH_SEC + (uint64_t)t.tv_nsec;
}

uint64_t bh_clock_res_ns(void)
{
	struct timespec t = { 0 };
	clock_getres(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * BH_SEC + (uint64_t)t.tv_nsec;
}
#endif
