// Handling of secrets.
#pragma once
#include <stddef.h>

// Zeroes memory that held a secret; unlike memset, never optimized away.
static inline void bh_wipe(void *p, size_t n)
{
	volatile unsigned char *v = p;
	while (n--)
		*v++ = 0;
}
