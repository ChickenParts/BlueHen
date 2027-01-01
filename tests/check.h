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

// A test program with mutation points prints its range of ids for cmake/mutate.sh.
#define CHECK_BOUNDS(argc, argv, first, last) \
	do { \
		if ((argc) > 1 && !strcmp((argv)[1], "--bounds")) { \
			printf("%d %d %d\n", (int)(first), (int)(last), (int)BH_B_COUNT); \
			return 0; \
		} \
	} while (0)

static inline int check_done(void)
{
	printf("%d checks, %d failed\n", checks, fails);
	return fails || !checks ? 1 : 0;
}
