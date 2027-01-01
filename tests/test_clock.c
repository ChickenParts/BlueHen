#include "check.h"
#include "rt/clock.h"

int main(void)
{
	uint64_t last = bh_now_ns();
	int backwards = 0;
	for (int i = 0; i < 1000000; i++) {
		uint64_t t = bh_now_ns();
		backwards += t < last;
		last = t;
	}
	CHECK(backwards == 0);
	CHECK(last > 0);
	CHECK(bh_clock_res_ns() > 0 && bh_clock_res_ns() <= 1000000);
	return check_done();
}
