// Minimal test harness: CHECK counts, check_done() reports.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, fails;

#define CHECK(cond) \
	do { \
		checks++; \
		if (!(cond)) { \
			fails++; \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			fflush(stdout); \
		} \
	} while (0)

static inline int check_done(void)
{
	printf("%d checks, %d failed\n", checks, fails);
	return fails || !checks ? 1 : 0;
}
