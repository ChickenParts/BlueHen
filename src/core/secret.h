// Handling of secrets.
#pragma once
#include <stdbool.h>
#include <stddef.h>

// Zeroes memory that held a secret; unlike memset, never optimized away.
static inline void bh_wipe(void *p, size_t n)
{
	volatile unsigned char *v = p;
	while (n--)
		*v++ = 0;
}

// Whether two secrets are the same, in a time that does not depend on where they differ.
static inline bool bh_equal_ct(const void *a, const void *b, size_t n)
{
	const volatile unsigned char *x = a, *y = b;
	unsigned char differ = 0;
	while (n--)
		differ |= (unsigned char)(*x++ ^ *y++);
	return !differ;
}
