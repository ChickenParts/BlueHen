// "fd:N": a channel to the controller that another program opened and handed over as
// descriptor N, so that the one who uses it needs no privilege of its own. A socket that
// keeps packets apart (as Linux's HCI user channel does) carries one packet a read or
// write; a stream socket, a FIFO or a terminal carries H4. Nobody can open it a second
// time: every failure here is -ENOTRECOVERABLE.
#include "core/bound.h"
#include "transport/port.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

extern const struct bh_transport_ops bh_transport_h4;

#define MAX_HANDED 8
// The numbers that have been used: whatever is there later is not what was handed over.
static int used[MAX_HANDED];
static unsigned n_used;

// The number in `s`: digits only, and none of standard input, output and error.
static int number(const char *s)
{
	long long v = 0;
	if (!*s)
		return -1;
	for (; *s; s++) {
		if (BH_BOUND(BH_B_TR_FD_DIGIT, *s < '0' || *s > '9'))
			return -1;
		v = v * 10 + (*s - '0');
		if (BH_BOUND(BH_B_TR_FD_RANGE, v > INT_MAX))
			return -1;
	}
	if (BH_BOUND(BH_B_TR_FD_STANDARD, v <= 2))
		return -1;
	return (int)v;
}

static bool taken(int fd)
{
	for (unsigned i = 0; i < n_used; i++)
		if (used[i] == fd)
			return true;
	return false;
}

static int fd_open(struct bh_transport *t, struct bh_loop *loop, const char *arg)
{
	static const struct bh_transport_ops packets = { "fd", NULL, bh_packet_send, bh_packet_close };
	int fd = number(arg);
	if (fd < 0 || BH_BOUND(BH_B_TR_FD_AGAIN, taken(fd)) || n_used == MAX_HANDED)
		return -ENOTRECOVERABLE;
	int flags = fcntl(fd, F_GETFL);
	if (flags < 0 || BH_BOUND(BH_B_TR_FD_ACCESS, (flags & O_ACCMODE) != O_RDWR))
		return -ENOTRECOVERABLE;
	int type = 0;
	socklen_t len = sizeof type;
	bool socket = getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
	bool packet = socket && (type == SOCK_RAW || type == SOCK_SEQPACKET || type == SOCK_DGRAM);
	struct stat st;
	bool stream = socket ? type == SOCK_STREAM : fstat(fd, &st) == 0 && (S_ISFIFO(st.st_mode) || isatty(fd));
	if (BH_BOUND(BH_B_TR_FD_KIND, !packet && !stream))
		return -ENOTRECOVERABLE;
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -ENOTRECOVERABLE;
	if ((packet ? bh_packet_attach(t, loop, fd, type == SOCK_RAW) : bh_h4_attach(t, loop, fd, socket)) < 0)
		return -ENOTRECOVERABLE;
	// From here on it is one of the two kinds, which send and close as theirs do.
	t->ops = packet ? &packets : &bh_transport_h4;
	used[n_used++] = fd;
	return 0;
}

const struct bh_transport_ops bh_transport_fd = { "fd", fd_open, NULL, NULL };
