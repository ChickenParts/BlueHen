// btsim --listen PATH [--addr ADDR] [--refuse-scan-during-inquiry] [--peer SPEC]...
// Serves a virtual controller as an H4 byte stream on a Unix socket, one host at a time;
// each host gets a freshly powered controller.
//
// SPEC: ADDR[,classic][,le][,random][,rssi=-50][,cod=0x240404][,name=TEXT|namehex=HEX]
//       [,adv=HEX][,rsp=HEX][,eir=HEX][,interval=MS]
// A name goes into the remote name, and into the advertising data and the extended
// inquiry response unless those are given.
#include "btsim.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "transport/h4frame.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define OUT_MAX (64u * 1024)

static struct bh_loop *loop;
static struct btsim sim;
static struct btsim_cfg cfg;
static int listen_fd = -1, client = -1, timer;
static uint8_t in[BH_H4_MAX], out[OUT_MAX];
static size_t in_n, out_n;
static bool broken;

static int sim_send(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	if (len > OUT_MAX - out_n) {
		broken = true; // a host that reads nothing
		return -1;
	}
	memcpy(out + out_n, h4, len);
	out_n += len;
	return 0;
}

static void client_ready(void *arg, unsigned events);

static void drop_client(void)
{
	if (client < 0)
		return;
	bh_loop_fd(loop, client, 0, NULL, NULL);
	close(client);
	client = -1;
	in_n = out_n = 0;
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	timer = 0;
}

static void on_timer(void *arg);

// Writes what is queued and sets the next timer.
static void settle(void)
{
	while (client >= 0 && out_n) {
		ssize_t n = send(client, out, out_n, MSG_NOSIGNAL);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			break;
		if (n <= 0) {
			broken = true;
			break;
		}
		out_n -= (size_t)n;
		memmove(out, out + n, out_n);
	}
	if (broken)
		drop_client();
	if (client < 0)
		return;
	bh_loop_fd(loop, client, out_n ? BH_IN | BH_OUT : BH_IN, client_ready, NULL);
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	uint64_t next = btsim_next(&sim);
	timer = next == UINT64_MAX ? 0 : bh_loop_timer(loop, next, on_timer, NULL);
}

static void on_timer(void *arg)
{
	(void)arg;
	timer = 0;
	btsim_tick(&sim, bh_now_ns());
	settle();
}

static void client_ready(void *arg, unsigned events)
{
	(void)arg;
	if (events & (BH_IN | BH_HUP)) {
		ssize_t n = read(client, in + in_n, sizeof in - in_n);
		if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
			drop_client();
			return;
		}
		if (n > 0)
			in_n += (size_t)n;
		size_t at = 0;
		for (;;) {
			int len = bh_h4_frame(in + at, in_n - at, true);
			if (len < 0) {
				drop_client();
				return;
			}
			if (len == 0 || (size_t)len > in_n - at)
				break;
			btsim_rx(&sim, in + at, (size_t)len, bh_now_ns());
			at += (size_t)len;
		}
		in_n -= at;
		memmove(in, in + at, in_n);
	}
	settle();
}

static void accept_ready(void *arg, unsigned events)
{
	(void)arg, (void)events;
	int fd = accept(listen_fd, NULL, NULL);
	if (fd < 0)
		return;
	if (client >= 0) { // one host at a time
		close(fd);
		return;
	}
	fcntl(fd, F_SETFL, O_NONBLOCK);
	client = fd;
	broken = false;
	in_n = out_n = 0;
	btsim_init(&sim, &cfg, sim_send, NULL);
	settle();
}

// ---- options ----
static bool parse_addr(const char *s, uint8_t addr[6]) // AA:BB:CC:DD:EE:FF, stored reversed
{
	unsigned b[6];
	int end = 0;
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%n", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &end) != 6 || end != 17 ||
	    s[end])
		return false;
	for (int i = 0; i < 6; i++)
		addr[i] = (uint8_t)b[5 - i];
	return true;
}

static int parse_hex(const char *s, uint8_t *out_bytes, size_t cap)
{
	size_t n = strlen(s);
	if (n % 2 || n / 2 > cap || strspn(s, "0123456789abcdefABCDEF") != n)
		return -1;
	for (size_t i = 0; i < n / 2; i++) {
		char two[3] = { s[2 * i], s[2 * i + 1], 0 };
		out_bytes[i] = (uint8_t)strtoul(two, NULL, 16);
	}
	return (int)(n / 2);
}

// One AD structure holding the complete name, cut to what fits (CSS Part A 1.2).
static size_t name_ad(uint8_t *to, size_t cap, const char *name)
{
	size_t n = strlen(name);
	uint8_t type = 0x09; // Complete Local Name
	if (n > cap - 2) {
		n = cap - 2;
		type = 0x08; // Shortened Local Name
	}
	to[0] = (uint8_t)(n + 1);
	to[1] = type;
	memcpy(to + 2, name, n);
	return n + 2;
}

static bool parse_peer(char *spec, struct btsim_peer *p)
{
	memset(p, 0, sizeof *p);
	p->rssi = -50;
	char *save = NULL, *f = strtok_r(spec, ",", &save);
	if (!f || !parse_addr(f, p->addr))
		return false;
	bool adv_given = false, eir_given = false;
	while ((f = strtok_r(NULL, ",", &save))) {
		int n;
		if (!strcmp(f, "classic")) {
			p->classic = true;
		} else if (!strcmp(f, "le")) {
			p->le = true;
		} else if (!strcmp(f, "random")) {
			p->random = true;
		} else if (!strncmp(f, "rssi=", 5)) {
			p->rssi = (int8_t)strtol(f + 5, NULL, 0);
		} else if (!strncmp(f, "cod=", 4)) {
			p->cod = (uint32_t)strtoul(f + 4, NULL, 0);
		} else if (!strncmp(f, "interval=", 9)) {
			p->interval_ms = (uint32_t)strtoul(f + 9, NULL, 0);
		} else if (!strncmp(f, "name=", 5)) {
			snprintf(p->name, sizeof p->name, "%s", f + 5);
		} else if (!strncmp(f, "namehex=", 8)) {
			if ((n = parse_hex(f + 8, (uint8_t *)p->name, BTSIM_NAME_LEN)) < 0)
				return false;
			p->name[n] = 0;
		} else if (!strncmp(f, "adv=", 4)) {
			if ((n = parse_hex(f + 4, p->adv, sizeof p->adv)) < 0)
				return false;
			p->adv_len = (uint8_t)n;
			adv_given = true;
		} else if (!strncmp(f, "rsp=", 4)) {
			if ((n = parse_hex(f + 4, p->rsp, sizeof p->rsp)) < 0)
				return false;
			p->rsp_len = (uint8_t)n;
		} else if (!strncmp(f, "eir=", 4)) {
			if (parse_hex(f + 4, p->eir, sizeof p->eir) < 0)
				return false;
			eir_given = true;
		} else {
			return false;
		}
	}
	if (p->le && !adv_given) {
		memcpy(p->adv, (const uint8_t[]){ 2, 0x01, 0x06 }, 3); // Flags: general discoverable, LE only
		p->adv_len = 3;
		if (p->name[0])
			p->adv_len += (uint8_t)name_ad(p->adv + 3, sizeof p->adv - 3, p->name);
	}
	if (p->classic && !eir_given && p->name[0])
		name_ad(p->eir, sizeof p->eir, p->name);
	return true;
}

// A socket file nobody listens on is left over from a run that was killed.
static int listen_on(const char *path)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof a.sun_path)
		return -ENAMETOOLONG;
	strcpy(a.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -errno;
	struct stat st;
	if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode)) {
		if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
			close(fd);
			return -EADDRINUSE;
		}
		unlink(path);
		close(fd);
		fd = socket(AF_UNIX, SOCK_STREAM, 0);
	}
	if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 4) < 0) {
		int err = errno;
		close(fd);
		return -err;
	}
	return fd;
}

static void on_signal(int sig)
{
	(void)sig;
	bh_loop_quit(loop);
}

static int usage(void)
{
	fprintf(stderr, "usage: btsim --listen PATH [--addr ADDR] [--refuse-scan-during-inquiry] [--peer SPEC]...\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *path = NULL;
	parse_addr("02:00:00:00:00:01", cfg.addr);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--refuse-scan-during-inquiry")) {
			cfg.refuse_scan_during_inquiry = true;
		} else if (i + 1 >= argc) {
			return usage();
		} else if (!strcmp(argv[i], "--listen")) {
			path = argv[++i];
		} else if (!strcmp(argv[i], "--addr")) {
			if (!parse_addr(argv[++i], cfg.addr))
				return usage();
		} else if (!strcmp(argv[i], "--peer")) {
			if (cfg.n_peers >= BTSIM_MAX_PEERS || !parse_peer(argv[++i], &cfg.peers[cfg.n_peers])) {
				fprintf(stderr, "btsim: bad --peer\n");
				return usage();
			}
			cfg.n_peers++;
		} else {
			return usage();
		}
	}
	if (!path)
		return usage();
	loop = bh_loop_new(NULL);
	if (!loop)
		return 1;
	listen_fd = listen_on(path);
	if (listen_fd < 0) {
		fprintf(stderr, "btsim: %s: %s\n", path, strerror(-listen_fd));
		return 1;
	}
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	bh_loop_fd(loop, listen_fd, BH_IN, accept_ready, NULL);
	bh_loop_run(loop);
	drop_client();
	close(listen_fd);
	unlink(path);
	bh_loop_free(loop);
	return 0;
}
