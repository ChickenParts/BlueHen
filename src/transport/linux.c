// "linux:hciN": the whole controller through an HCI "user channel" socket of Linux. The
// controller has to be down and the program needs CAP_NET_ADMIN. The socket address and
// the numbers are the system call interface, declared here to need no library headers.
#include "core/bound.h"
#include "transport/linux.h"
#include "transport/port.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#define FAMILY_BLUETOOTH 31 // AF_BLUETOOTH
#define PROTO_HCI 1         // BTPROTO_HCI
#define CHANNEL_USER 1      // HCI_CHANNEL_USER

struct hci_address {
	sa_family_t family;
	unsigned short dev, channel;
};

// "hci" and a number below 0xFFFF (which means "none"), nothing else.
int bh_linux_index(const char *s)
{
	if (BH_BOUND(BH_B_TR_LINUX_NAME, strncmp(s, "hci", 3) != 0))
		return -1;
	s += 3;
	long v = 0;
	if (BH_BOUND(BH_B_TR_LINUX_EMPTY, !*s))
		return -1;
	for (; *s; s++) {
		if (BH_BOUND(BH_B_TR_LINUX_DIGIT, *s < '0' || *s > '9'))
			return -1;
		v = v * 10 + (*s - '0');
		if (BH_BOUND(BH_B_TR_LINUX_RANGE, v >= 0xFFFF))
			return -1;
	}
	return (int)v;
}

// Says what to do about an error, once until another one comes.
static void advise(const char *name, int err)
{
	static int last;
	if (err == last)
		return;
	last = err;
	if (err == EBUSY)
		fprintf(stderr, "%s is up: take it down first (btmgmt power off, or hciconfig %s down)\n", name, name);
	else if (err == EPERM || err == EACCES)
		fprintf(stderr, "%s: opening it needs CAP_NET_ADMIN\n", name);
	else if (err == ERFKILL)
		fprintf(stderr, "%s is blocked (rfkill unblock bluetooth)\n", name);
}

static int linux_open(struct bh_transport *t, struct bh_loop *loop, const char *arg)
{
	int index = bh_linux_index(arg);
	if (index < 0)
		return -EINVAL;
	int fd = socket(FAMILY_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, PROTO_HCI);
	if (fd < 0)
		return -errno;
	struct hci_address a = { .family = FAMILY_BLUETOOTH, .dev = (unsigned short)index, .channel = CHANNEL_USER };
	if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
		int err = errno;
		close(fd);
		advise(arg, err);
		return -err;
	}
	int rc = bh_packet_attach(t, loop, fd, true);
	if (rc < 0)
		close(fd);
	return rc;
}

const struct bh_transport_ops bh_transport_linux = { "linux", linux_open, bh_packet_send, bh_packet_close };
#endif
