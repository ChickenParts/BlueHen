// Transports: H4 over a stream, cut anywhere; what ends a connection; the send queue;
// the registry and a port's own transport. The real Linux port is only given names it
// must refuse: no test opens a controller.
#include "check.h"
#include "bluehen/limits.h"
#include "bluehen/transport.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "rt/thread.h"
#include "rt/unix.h"
#include "transport/h4frame.h"
#include "transport/linux.h"
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <stdlib.h>
#include <termios.h>
#ifdef __linux__
#include <sys/eventfd.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <sched.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

static struct bh_loop *L;
static struct bh_transport *T;
static int n_rx, n_up, n_gone, n_lost, n_blocked;
static uint8_t rx[8][4200];
static size_t rx_n[8];
static bool close_in_rx;
static const uint8_t *rx_at; // where the last packet lay, inside the transport
static size_t rx_len;

static void on_rx(void *ctx, const uint8_t *p, size_t n)
{
	(void)ctx;
	if (n_rx < 8 && n <= sizeof rx[0]) {
		memcpy(rx[n_rx], p, n);
		rx_n[n_rx] = n;
	}
	n_rx++;
	rx_at = p;
	rx_len = n;
	if (close_in_rx) {
		bh_transport_close(T);
		T = NULL;
	}
}
static void on_link(void *ctx, bool up)
{
	(void)ctx;
	n_up += up;
}
static void on_blocked(void *ctx, bool b)
{
	(void)ctx;
	n_blocked += b ? 1 : 100;
}
static void on_lost(void *ctx)
{
	(void)ctx;
	n_lost++;
}
static void on_gone(void *ctx)
{
	(void)ctx;
	n_gone++;
}
static const struct bh_transport_cb CB = { .rx = on_rx, .link = on_link, .blocked = on_blocked, .lost = on_lost,
					   .gone = on_gone };

static void quit(void *arg) { bh_loop_quit(arg); }
static void spin(unsigned ms)
{
	bh_loop_timer(L, bh_now_ns() + ms * BH_MS, quit, L);
	bh_loop_run(L);
}

// Runs the loop until it has happened, so that a busy machine only makes it slower; gives
// up after 10 s. What must not happen gets a spin() after that.
#define UNTIL(cond)                                                                                                    \
	for (uint64_t end_ = bh_now_ns() + 10000 * BH_MS; !(cond) && bh_now_ns() < end_;)                             \
	spin(1)

static int srv = -1;
static char path[64];
// A transport connected to us; our end of the connection.
static int connected(void)
{
	n_rx = n_up = n_gone = 0;
	close_in_rx = false;
	char spec[80];
	snprintf(spec, sizeof spec, "h4:%s", path);
	int err = 1;
	T = bh_transport_open(L, spec, &CB, &err);
	CHECK(T != NULL && err == 0);
	CHECK(n_up == 0); // nothing before open returns
	int fd = accept(srv, NULL, NULL);
	UNTIL(n_up);
	CHECK(n_up == 1);
	return fd;
}
static void put(int fd, const void *p, size_t n) { CHECK(write(fd, p, n) == (ssize_t)n); }
static void drop(int fd)
{
	close(fd);
	if (T)
		bh_transport_close(T);
	T = NULL;
	spin(2);
}

static void t_frame(void)
{
	static const struct { uint8_t b[6]; int head, total; bool host; } k[] = {
		{ { 1, 3, 12, 1, 0 }, 4, 5, true },   { { 4, 14, 2, 0, 0 }, 3, 5, false },
		{ { 2, 1, 0, 3, 0 }, 5, 8, false },   { { 3, 1, 0, 2 }, 4, 6, false },
		{ { 5, 1, 0, 2, 0x40 }, 5, 7, false }, // the top bits of an ISO length are flags
	};
	for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
		for (int n = 0; n <= k[i].head; n++) {
			uint8_t *e = malloc(n ? (size_t)n : 1);
			memcpy(e, k[i].b, (size_t)n);
			CHECK(bh_h4_frame(e, (size_t)n, k[i].host) == (n < k[i].head ? 0 : k[i].total));
			free(e);
		}
	}
	CHECK(bh_h4_frame((const uint8_t[]){ 1, 0, 0, 0 }, 4, false) == -1); // a command from a controller
	CHECK(bh_h4_frame((const uint8_t[]){ 4, 0, 0 }, 3, true) == -1);     // an event from a host
	CHECK(bh_h4_frame((const uint8_t[]){ 0 }, 1, false) == -1 && bh_h4_frame((const uint8_t[]){ 6 }, 1, false) == -1);
	uint8_t big[5] = { 2, 0, 0, (uint8_t)(BH_H4_MAX - 5), (uint8_t)((BH_H4_MAX - 5) >> 8) };
	CHECK(bh_h4_frame(big, 5, false) == (int)BH_H4_MAX);
	big[3] = (uint8_t)(BH_H4_MAX - 4);
	big[4] = (uint8_t)((BH_H4_MAX - 4) >> 8);
	CHECK(bh_h4_frame(big, 5, false) == -1);
}

static void t_stream(void)
{
	int fd = connected();
	static const uint8_t stream[] = { 4, 14, 4, 1, 3, 12, 0, 2, 0x40, 0x20, 3, 0, 7, 8, 9, 4, 1, 0 };
	// split at every byte
	for (size_t cut = 1; cut < sizeof stream; cut++) {
		n_rx = 0;
		put(fd, stream, cut);
		spin(1);
		put(fd, stream + cut, sizeof stream - cut);
		UNTIL(n_rx >= 3);
		CHECK(n_rx == 3 && rx_n[0] == 7 && rx_n[1] == 8 && rx_n[2] == 3 && !memcmp(rx[1], stream + 7, 8));
	}
	// a byte at a time
	n_rx = 0;
	for (size_t i = 0; i < sizeof stream; i++) {
		put(fd, stream + i, 1);
		spin(1);
	}
	UNTIL(n_rx >= 3);
	CHECK(n_rx == 3 && n_gone == 0);
	// the largest packet
	static uint8_t big[BH_H4_MAX] = { 2, 1, 0, (uint8_t)(BH_H4_MAX - 5), (uint8_t)((BH_H4_MAX - 5) >> 8) };
	n_rx = 0;
	put(fd, big, sizeof big);
	UNTIL(n_rx);
	CHECK(n_rx == 1 && rx_n[0] == BH_H4_MAX);
	// our packets arrive
	CHECK(bh_transport_send(T, (const uint8_t[]){ 1, 3, 12, 0 }, 4) == 0);
	uint8_t got[8];
	CHECK(read(fd, got, sizeof got) == 4 && got[1] == 3);
	CHECK(bh_transport_send(T, got, 0) == -EINVAL && bh_transport_send(T, big, BH_H4_MAX + 1) == -EINVAL);
	// the other end closes: gone, once
	close(fd);
	UNTIL(n_gone);
	CHECK(n_gone == 1);
	CHECK(bh_transport_send(T, got, 4) == -EPIPE);
	spin(10);
	CHECK(n_gone == 1);
	drop(-1);
}

static void t_bad_input(void)
{
	static const uint8_t bad[][6] = { { 9 }, { 1, 3, 12, 0 }, { 2, 1, 0, 0xFF, 0xFF } };
	static const size_t len[] = { 1, 4, 5 };
	for (int i = 0; i < 3; i++) {
		int fd = connected();
		put(fd, bad[i], len[i]);
		UNTIL(n_gone);
		spin(2);
		CHECK(n_gone == 1 && n_rx == 0);
		drop(fd);
	}
	// closing from within a callback, with more packets waiting
	int fd = connected();
	close_in_rx = true;
	put(fd, (const uint8_t[]){ 4, 1, 0, 4, 1, 0, 9 }, 7);
	UNTIL(n_rx);
	spin(2);
	CHECK(n_rx == 1 && n_gone == 0 && T == NULL);
	drop(fd);
}

static void t_queue(void)
{
	int fd = connected();
	static uint8_t pkt[4000] = { 2, 1, 0, (uint8_t)3995, 3995 >> 8 };
	int sent = 0, rc = 0;
	for (; sent < 10000; sent++) { // nobody reads: the socket fills, then the queue
		pkt[5] = (uint8_t)sent;
		rc = bh_transport_send(T, pkt, sizeof pkt);
		if (rc)
			break;
	}
	CHECK(rc == -EAGAIN && sent >= (int)BH_TX_QUEUE);
	int queued = sent;
	// everything accepted arrives whole and in order once the other end reads
	fcntl(fd, F_SETFL, O_NONBLOCK);
	static uint8_t in[4000];
	size_t at = 0;
	int got = 0;
	uint64_t end = bh_now_ns() + 10000 * BH_MS;
	bool ok = true;
	while (got < queued && bh_now_ns() < end) {
		ssize_t n = read(fd, in + at, sizeof in - at);
		if (n > 0) {
			at += (size_t)n;
			if (at == sizeof in) {
				ok = ok && in[0] == 2 && in[5] == (uint8_t)got;
				got++;
				at = 0;
			}
		} else {
			spin(1);
		}
	}
	CHECK(ok && got == queued && at == 0);
	CHECK(bh_transport_send(T, pkt, sizeof pkt) == 0);
	// closing with packets queued frees them
	for (int i = 0; i < 200; i++)
		bh_transport_send(T, pkt, sizeof pkt);
	drop(fd);
}

// ---- what held a key is not left behind ----
static const char SECRET[16] = "not-a-real-key!";
static int dirty_frees;
#ifdef __linux__
// Every free the transport makes passes here (--wrap=free).
void __real_free(void *);
void __wrap_free(void *p);
void __wrap_free(void *p)
{
	if (p && memmem(p, malloc_usable_size(p), SECRET, sizeof SECRET))
		dirty_frees++;
	__real_free(p);
}
#endif

static bool zero(const uint8_t *p, size_t n)
{
	while (n--)
		if (p[n])
			return false;
	return true;
}

static void t_wipe(void)
{
	int fd = connected();
	// a received packet is gone from the buffer once it has been handed over
	uint8_t ev[3 + sizeof SECRET] = { 4, 0x18, sizeof SECRET };
	memcpy(ev + 3, SECRET, sizeof SECRET);
	put(fd, ev, sizeof ev);
	UNTIL(n_rx);
	spin(1);
	CHECK(n_rx == 1 && rx_len == sizeof ev && zero(rx_at, rx_len));
	// also one that had to wait for the rest of the one before it
	uint8_t two[2 * sizeof ev];
	memcpy(two, ev, sizeof ev);
	memcpy(two + sizeof ev, ev, sizeof ev);
	n_rx = 0;
	put(fd, two, sizeof ev + 5);
	UNTIL(n_rx);
	const uint8_t *first = rx_at;
	put(fd, two + sizeof ev + 5, sizeof ev - 5);
	UNTIL(n_rx == 2);
	spin(1);
	CHECK(n_rx == 2 && zero(first, sizeof two));
	// a queued packet is wiped before its memory is given back, sent or not
	static uint8_t pkt[4000] = { 2, 1, 0, (uint8_t)3995, 3995 >> 8 };
	memcpy(pkt + 100, SECRET, sizeof SECRET);
	int sent = 0;
	while (sent < 10000 && bh_transport_send(T, pkt, sizeof pkt) == 0)
		sent++;
	CHECK(sent >= (int)BH_TX_QUEUE);
	dirty_frees = 0;
	fcntl(fd, F_SETFL, O_NONBLOCK);
	static uint8_t in[4000];
	size_t got = 0;
	uint64_t end = bh_now_ns() + 10000 * BH_MS;
	while (got < (size_t)(sent / 2) * sizeof pkt && bh_now_ns() < end) {
		ssize_t n = read(fd, in, sizeof in);
		if (n > 0)
			got += (size_t)n;
		else
			spin(1);
	}
	drop(fd); // closes with some still queued
	CHECK(dirty_frees == 0);
}

// ---- a channel handed over as a descriptor ----
// A socket pair with our end at a number of its own, so that no two tests use the same.
static int fd_pair(int type, int at, int sv[2])
{
	CHECK(socketpair(AF_UNIX, type, 0, sv) == 0);
	CHECK(dup2(sv[0], at) == at);
	close(sv[0]);
	sv[0] = at;
	return at;
}
static struct bh_transport *open_spec(const char *spec, int *err)
{
	n_rx = n_up = n_gone = 0;
	close_in_rx = false;
	*err = 1;
	return bh_transport_open(L, spec, &CB, err);
}
static struct bh_transport *open_fd(int fd, int *err)
{
	char spec[32];
	snprintf(spec, sizeof spec, "fd:%d", fd);
	return open_spec(spec, err);
}
static void refused_fd(const char *spec)
{
	int err;
	struct bh_transport *t = open_spec(spec, &err);
	if (t || err != -ENOTRECOVERABLE) {
		printf("  %s: %d\n", spec, err);
		CHECK(!"refused");
		bh_transport_close(t);
	} else {
		CHECK(true);
	}
}
static bool closed_fd(int fd) { return fcntl(fd, F_GETFD) < 0 && errno == EBADF; }

// The descriptor's flags are set, and closing the transport closes it.
static void fd_opened(int fd)
{
	CHECK(T != NULL && n_up == 0);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	UNTIL(n_up);
	CHECK(n_up == 1);
}

static void t_fd_stream(void)
{
	int sv[2], err;
	int fd = fd_pair(SOCK_STREAM, 100, sv);
	T = open_fd(fd, &err);
	CHECK(err == 0);
	fd_opened(fd);
	// H4, cut anywhere
	static const uint8_t stream[] = { 4, 14, 4, 1, 3, 12, 0, 4, 1, 0 };
	put(sv[1], stream, 5);
	spin(2);
	CHECK(n_rx == 0);
	put(sv[1], stream + 5, sizeof stream - 5);
	UNTIL(n_rx == 2);
	CHECK(n_rx == 2 && rx_n[0] == 7 && rx_n[1] == 3);
	uint8_t got[8];
	CHECK(bh_transport_send(T, (const uint8_t[]){ 1, 3, 12, 0 }, 4) == 0);
	CHECK(read(sv[1], got, sizeof got) == 4 && got[1] == 3);
	close(sv[1]);
	UNTIL(n_gone);
	CHECK(n_gone == 1 && bh_transport_send(T, got, 4) == -EPIPE);
	bh_transport_close(T);
	T = NULL;
	CHECK(closed_fd(fd));
	// the number is used up, whatever is there now
	int again[2];
	fd_pair(SOCK_STREAM, fd, again);
	CHECK(!open_fd(fd, &err) && err == -ENOTRECOVERABLE);
	CHECK(!closed_fd(fd)); // and left alone
	close(fd);
	close(again[1]);
}

static void t_fd_packets(void)
{
	static const int type[] = { SOCK_SEQPACKET, SOCK_DGRAM };
	for (int i = 0; i < 2; i++) {
		int sv[2], err;
		int fd = fd_pair(type[i], 110 + i, sv);
		T = open_fd(fd, &err);
		CHECK(err == 0);
		fd_opened(fd);
		// a packet a read: nothing is put together or cut apart
		put(sv[1], (const uint8_t[]){ 4, 14, 4, 1, 3, 12, 0 }, 7);
		put(sv[1], (const uint8_t[]){ 4, 1, 0 }, 3);
		put(sv[1], (const uint8_t[]){ 4, 14 }, 2); // the core checks what is in it
		UNTIL(n_rx == 3);
		CHECK(n_rx == 3 && rx_n[0] == 7 && rx_n[1] == 3 && rx_n[2] == 2 && rx[1][1] == 1);
		CHECK(rx_at && zero(rx_at, rx_len)); // wiped once handed over
		uint8_t got[16];
		CHECK(bh_transport_send(T, (const uint8_t[]){ 1, 3, 12, 0 }, 4) == 0);
		CHECK(bh_transport_send(T, (const uint8_t[]){ 1, 9, 16, 0 }, 4) == 0);
		CHECK(read(sv[1], got, sizeof got) == 4 && got[1] == 3);
		CHECK(read(sv[1], got, sizeof got) == 4 && got[1] == 9);
		// the other end closes: a datagram socket learns of it when it next sends
		close(sv[1]);
		if (type[i] == SOCK_DGRAM)
			CHECK(bh_transport_send(T, got, 4) == -EPIPE);
		UNTIL(n_gone);
		spin(2);
		CHECK(n_gone == 1 && bh_transport_send(T, got, 4) == -EPIPE);
		bh_transport_close(T);
		T = NULL;
		CHECK(closed_fd(fd));
	}
	// closing from within a callback
	int sv[2], err;
	int fd = fd_pair(SOCK_SEQPACKET, 112, sv);
	T = open_fd(fd, &err);
	close_in_rx = true;
	put(sv[1], (const uint8_t[]){ 4, 1, 0 }, 3);
	put(sv[1], (const uint8_t[]){ 4, 1, 0 }, 3);
	UNTIL(n_rx);
	spin(2);
	CHECK(n_rx == 1 && T == NULL && closed_fd(fd));
	close(sv[1]);
}

// A FIFO and a terminal are streams too.
static void t_fd_other_streams(void)
{
	static const uint8_t ev[] = { 4, 1, 0 };
	char name[64];
	snprintf(name, sizeof name, "fifo-test-%d", (int)getpid());
	CHECK(mkfifo(name, 0600) == 0);
	int err, fd = open(name, O_RDWR);
	CHECK(dup2(fd, 120) == 120);
	close(fd);
	unlink(name);
	T = open_fd(120, &err);
	CHECK(err == 0);
	fd_opened(120);
	CHECK(bh_transport_send(T, ev, sizeof ev) == 0); // a FIFO gives back what is written
	UNTIL(n_rx);
	CHECK(n_rx == 1 && rx_n[0] == 3);
	bh_transport_close(T);
	T = NULL;

	int master = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0);
	fd = open(ptsname(master), O_RDWR | O_NOCTTY);
	struct termios tio;
	CHECK(fd >= 0 && tcgetattr(fd, &tio) == 0);
	cfmakeraw(&tio); // whoever hands a terminal over has set it up
	CHECK(tcsetattr(fd, TCSANOW, &tio) == 0);
	CHECK(dup2(fd, 121) == 121);
	close(fd);
	T = open_fd(121, &err);
	CHECK(err == 0);
	fd_opened(121);
	put(master, ev, sizeof ev);
	UNTIL(n_rx);
	CHECK(n_rx == 1 && rx_n[0] == 3);
	bh_transport_close(T);
	T = NULL;
	close(master);
}

static void t_fd_refused(void)
{
	int sv[2], err;
	int fd = fd_pair(SOCK_STREAM, 100 + 30, sv); // 130: see "fd:12:" below
	static const char *const bad[] = { "fd:", "fd:x", "fd: 130", "fd:+130", "fd:130 ", "fd:12:", "fd:-1",
					   "fd:4294967426", "fd:18446744073709551746", "fd:999" };
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		refused_fd(bad[i]);
	CHECK(!(fcntl(fd, F_GETFD) & FD_CLOEXEC) && !(fcntl(fd, F_GETFL) & O_NONBLOCK)); // untouched
	close(sv[1]);
	close(fd);
	// standard input, output and error are not for this, even as sockets
	for (int std = 0; std <= 2; std++) {
		int keep = dup(std);
		fd_pair(SOCK_STREAM, std, sv);
		char spec[16];
		snprintf(spec, sizeof spec, "fd:%d", std);
		struct bh_transport *t = open_spec(spec, &err);
		bh_transport_close(t);
		if (!t)
			close(std);
		dup2(keep, std);
		close(keep);
		close(sv[1]);
		CHECK(!t && err == -ENOTRECOVERABLE);
	}
	// not readable and writable
	char name[64];
	snprintf(name, sizeof name, "fifo-test-%d", (int)getpid());
	CHECK(mkfifo(name, 0600) == 0);
	int r = open(name, O_RDONLY | O_NONBLOCK);
	int w = open(name, O_WRONLY | O_NONBLOCK);
	CHECK(dup2(r, 131) == 131 && dup2(w, 132) == 132);
	unlink(name);
	refused_fd("fd:131");
	refused_fd("fd:132");
	close(131), close(132), close(r), close(w);
	// neither a socket of a kind that carries packets, nor a stream
#ifdef __linux__
	fd = eventfd(0, 0);
	CHECK(dup2(fd, 133) == 133);
	close(fd);
	refused_fd("fd:133");
	close(133);
#endif
}

// ---- a port's own transport ----
static struct bh_transport *fake;
static int fake_closed;
static char fake_arg[32];
static int fake_open(struct bh_transport *t, struct bh_loop *l, const char *arg)
{
	(void)l;
	if (!strcmp(arg, "no"))
		return -EIO;
	fake = t;
	snprintf(fake_arg, sizeof fake_arg, "%s", arg);
	return 0;
}
static int fake_send(struct bh_transport *t, const uint8_t *p, size_t n)
{
	(void)t, (void)p;
	return (int)n;
}
static void fake_close(struct bh_transport *t)
{
	(void)t;
	fake_closed++;
}
static const struct bh_transport_ops FAKE = { "fake", fake_open, fake_send, fake_close };

static void t_registry(void)
{
	int err = 0;
	CHECK(!bh_transport_open(L, "fake:x", &CB, &err) && err == -ENOENT);
	CHECK(!bh_transport_open(L, "nocolon", &CB, &err) && err == -ENOENT);
	bh_transport_register(&FAKE);
	CHECK(!bh_transport_open(L, "fak:x", &CB, &err) && err == -ENOENT);
	CHECK(!bh_transport_open(L, "fake:no", &CB, &err) && err == -EIO);
	struct bh_transport *t = bh_transport_open(L, "fake:some:thing", &CB, &err);
	CHECK(t == fake && err == 0 && !strcmp(fake_arg, "some:thing"));
	CHECK(bh_transport_send(t, (const uint8_t[]){ 1 }, 1) == 1);
	n_lost = n_blocked = 0;
	fake->cb.lost(fake->cb.ctx);
	fake->cb.blocked(fake->cb.ctx, true);
	fake->cb.blocked(fake->cb.ctx, false);
	CHECK(n_lost == 1 && n_blocked == 101);
	// closing while held waits for the release
	bh_transport_hold(t);
	bh_transport_close(t);
	bh_transport_close(t);
	CHECK(fake_closed == 0 && bh_transport_send(t, (const uint8_t[]){ 1 }, 1) == -ENODEV);
	CHECK(!bh_transport_release(t) && fake_closed == 1);
	bh_transport_close(NULL);
	// nobody there
	CHECK(!bh_transport_open(L, "h4:no-such-socket", &CB, &err) && err == -ENOENT);
	char longpath[200] = "h4:";
	memset(longpath + 3, 'p', 150);
	CHECK(!bh_transport_open(L, longpath, &CB, &err) && err == -ENAMETOOLONG);
#ifdef __linux__
	// only the name parser: a test must never get as far as a socket
	static const char *const bad[] = { "", "usb0", "hci", "hcix", "hci0x", "hci-1", "hci65535",
					   "hci99999999999999999999" };
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK(bh_linux_index(bad[i]) == -1);
	CHECK(bh_linux_index("hci0") == 0 && bh_linux_index("hci12") == 12 && bh_linux_index("hci65534") == 65534);
#endif
}

// Whoever waits for the socket's file to appear can connect at once.
static atomic_bool stop_probing;
static atomic_int refused, probed;
static int probe(void *arg)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	memcpy(a.sun_path, arg, strlen(arg) + 1);
	while (!stop_probing) {
		if (access(a.sun_path, F_OK))
			continue;
		int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (connect(fd, (struct sockaddr *)&a, sizeof a) && errno == ECONNREFUSED)
			refused++;
		close(fd);
		probed++;
	}
	return 0;
}
static void t_listen(void)
{
	static char name[64];
	static int fds[40];
	snprintf(name, sizeof name, "listen-test-%d.sock", (int)getpid());
	thrd_t t;
	CHECK(thrd_create(&t, probe, name) == thrd_success);
	for (int i = 0; i < 40; i++) {
		fds[i] = bh_unix_listen(name, 0600);
		CHECK(fds[i] >= 0);
		struct stat st;
		CHECK(stat(name, &st) == 0 && (st.st_mode & 0777) == 0600);
		for (int seen = probed, n = 0; probed == seen && n < 1000; n++)
			sched_yield();
		unlink(name);
	}
	stop_probing = true;
	thrd_join(t, NULL);
	CHECK(probed > 0 && refused == 0);
	for (int i = 0; i < 40; i++)
		close(fds[i]);
	// no name left behind, a socket in use and another kind of file are left alone
	char other[80];
	snprintf(other, sizeof other, "%s.new", name);
	CHECK(access(name, F_OK) && access(other, F_OK));
	int fd = bh_unix_listen(name, 0600);
	CHECK(fd >= 0 && bh_unix_listen(name, 0600) == -EADDRINUSE);
	close(fd);
	fd = bh_unix_listen(name, 0600); // nobody listens there any more: taken over
	CHECK(fd >= 0);
	close(fd);
	unlink(name);
	fd = open(name, O_CREAT | O_WRONLY, 0600);
	CHECK(bh_unix_listen(name, 0600) == -EEXIST);
	close(fd);
	unlink(name);
}

int main(void)
{
	L = bh_loop_new(NULL);
	snprintf(path, sizeof path, "transport-test-%d.sock", (int)getpid());
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	strcpy(a.sun_path, path);
	srv = socket(AF_UNIX, SOCK_STREAM, 0);
	unlink(path);
	CHECK(bind(srv, (struct sockaddr *)&a, sizeof a) == 0 && listen(srv, 4) == 0);
	alarm(60);
	t_frame();
	t_stream();
	t_bad_input();
	t_queue();
	t_wipe();
	t_fd_stream();
	t_fd_packets();
	t_fd_other_streams();
	t_fd_refused();
	t_registry();
	t_listen();
	close(srv);
	unlink(path);
	bh_loop_free(L);
	return check_done();
}
