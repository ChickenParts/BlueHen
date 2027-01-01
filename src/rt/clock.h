// Monotonic time in nanoseconds.
#pragma once
#include <stdint.h>

#define BH_MS UINT64_C(1000000)
#define BH_SEC UINT64_C(1000000000)

uint64_t bh_now_ns(void);
uint64_t bh_clock_res_ns(void);
