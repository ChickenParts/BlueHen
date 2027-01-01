// Reads which bounds check a mutation run switches off. A mutant that loops is killed by
// the alarm.
#include "core/bound.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int bh_mutant;

__attribute__((constructor)) static void bh_mutant_read(void)
{
	if (getenv("BH_MUTANT_COUNT")) {
		printf("%d\n", BH_B_COUNT);
		exit(0);
	}
	const char *s = getenv("BH_MUTANT");
	if (s) {
		bh_mutant = atoi(s);
		alarm(30);
	}
}
