// The wake-up pipe of the backends without eventfd, and the timeout rounding.
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <unistd.h>

static inline int bh_wake_open(int p[2])
{
	if (pipe(p))
		return -errno;
	for (int i = 0; i < 2; i++) {
		fcntl(p[i], F_SETFL, fcntl(p[i], F_GETFL) | O_NONBLOCK);
		fcntl(p[i], F_SETFD, FD_CLOEXEC);
	}
	return 0;
}

// Async-signal-safe; a full pipe already means "wake up".
static inline void bh_wake_write(int fd)
{
	int saved = errno;
	ssize_t n = write(fd, "", 1);
	(void)n;
	errno = saved;
}

static inline void bh_wake_drain(int fd)
{
	char buf[64];
	while (read(fd, buf, sizeof buf) > 0)
		;
}

// Milliseconds, rounded up so a timer is not early; -1 is forever.
static inline int bh_timeout_ms(uint64_t ns)
{
	if (ns == UINT64_MAX)
		return -1;
	uint64_t ms = ns / 1000000 + (ns % 1000000 != 0);
	return ms > INT_MAX ? INT_MAX : (int)ms;
}
