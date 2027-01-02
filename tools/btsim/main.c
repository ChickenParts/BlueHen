// btsim --listen PATH | --air PATH PATH2 [--addr ADDR] [--addr2 ADDR]
//       [--no-public-address] [--refuse-scan-during-inquiry] [--peer SPEC]...
// Serves a virtual controller as an H4 byte stream on a Unix socket, one host at a time;
// each host gets a freshly powered controller. --air serves two of them, in range of each
// other, so that two hosts can find, connect and pair with one another. --addr is the
// first one's address, --addr2 the second's (by default the first's last octet plus one);
// both have the same scripted peers and options. --no-public-address makes the first one
// an LE controller without a public address (the second keeps its own).
//
// SPEC: ADDR[,classic][,le][,random][,rssi=-50][,cod=0x240404][,name=TEXT|namehex=HEX]
//       [,adv=HEX][,rsp=HEX][,eir=HEX][,interval=MS]
// A name goes into the remote name, and into the advertising data and the extended
// inquiry response unless those are given.
#include "air.h"
#include "btsim.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "rt/unix.h"
#include "transport/h4frame.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define OUT_MAX (64u * 1024)

struct port {
	struct btsim sim;
	const char *path;
	int listen_fd, client;
	uint8_t in[BH_H4_MAX], out[OUT_MAX];
	size_t in_n, out_n;
	bool broken;
};

static struct bh_loop *loop;
static struct btsim_cfg cfg;
static struct btsim_air air;
static struct port ports[2];
static unsigned n_ports;
static int timer;

static int sim_send(void *ctx, const uint8_t *h4, size_t len)
{
	struct port *p = ctx;
	if (p->client < 0)
		return 0; // nobody to tell
	if (len > OUT_MAX - p->out_n) {
		p->broken = true; // a host that reads nothing
		return -1;
	}
	memcpy(p->out + p->out_n, h4, len);
	p->out_n += len;
	return 0;
}

static void client_ready(void *arg, unsigned events);

static void drop_client(struct port *p)
{
	if (p->client < 0)
		return;
	bh_loop_fd(loop, p->client, 0, NULL, NULL);
	close(p->client);
	p->client = -1;
	p->in_n = p->out_n = 0;
	btsim_tick(&p->sim, bh_now_ns()); // the others count from now
	btsim_power_off(&p->sim);
}

static void on_timer(void *arg);

// Writes what is queued and sets the next timer.
static void settle(void)
{
	uint64_t next = UINT64_MAX;
	for (unsigned i = 0; i < n_ports; i++) {
		struct port *p = &ports[i];
		while (p->client >= 0 && p->out_n) {
			ssize_t n = send(p->client, p->out, p->out_n, MSG_NOSIGNAL);
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				break;
			if (n <= 0) {
				p->broken = true;
				break;
			}
			p->out_n -= (size_t)n;
			memmove(p->out, p->out + n, p->out_n);
		}
		if (p->broken)
			drop_client(p);
		if (p->client >= 0)
			bh_loop_fd(loop, p->client, p->out_n ? BH_IN | BH_OUT : BH_IN, client_ready, p);
	}
	for (unsigned i = 0; i < n_ports; i++) {
		uint64_t at = btsim_next(&ports[i].sim);
		if (at < next)
			next = at;
	}
	if (timer > 0)
		bh_loop_cancel(loop, timer);
	timer = next == UINT64_MAX ? 0 : bh_loop_timer(loop, next, on_timer, NULL);
}

static void on_timer(void *arg)
{
	(void)arg;
	timer = 0;
	uint64_t now = bh_now_ns();
	for (unsigned i = 0; i < n_ports; i++)
		btsim_tick(&ports[i].sim, now);
	settle();
}

static void client_read(struct port *p)
{
	ssize_t n = read(p->client, p->in + p->in_n, sizeof p->in - p->in_n);
	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
		drop_client(p);
		return;
	}
	if (n > 0)
		p->in_n += (size_t)n;
	size_t at = 0;
	for (;;) {
		int len = bh_h4_frame(p->in + at, p->in_n - at, true);
		if (len < 0) {
			drop_client(p);
			return;
		}
		if (len == 0 || (size_t)len > p->in_n - at)
			break;
		btsim_rx(&p->sim, p->in + at, (size_t)len, bh_now_ns());
		at += (size_t)len;
	}
	p->in_n -= at;
	memmove(p->in, p->in + at, p->in_n);
}

static void client_ready(void *arg, unsigned events)
{
	struct port *p = arg;
	if (events & (BH_IN | BH_HUP))
		client_read(p);
	settle();
}

static void accept_ready(void *arg, unsigned events)
{
	(void)events;
	struct port *p = arg;
	int fd = accept(p->listen_fd, NULL, NULL);
	if (fd < 0)
		return;
	// A host that has hung up may not have been noticed yet: look first.
	for (int i = 0; i < 16 && p->client >= 0; i++) {
		uint8_t c;
		if (recv(p->client, &c, 1, MSG_PEEK | MSG_DONTWAIT) < 0)
			break;
		client_ready(p, BH_IN);
	}
	if (p->client >= 0) { // one host at a time
		close(fd);
		return;
	}
	fcntl(fd, F_SETFL, O_NONBLOCK);
	p->client = fd;
	p->broken = false;
	p->in_n = p->out_n = 0;
	btsim_tick(&p->sim, bh_now_ns());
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

static void on_signal(int sig)
{
	(void)sig;
	bh_loop_quit(loop);
}

static int usage(void)
{
	fprintf(stderr, "usage: btsim --listen PATH | --air PATH PATH2 [--addr ADDR] [--addr2 ADDR]\n"
			"             [--no-public-address] [--refuse-scan-during-inquiry] [--peer SPEC]...\n");
	return 2;
}

int main(int argc, char **argv)
{
	uint8_t addr2[6];
	bool addr2_given = false;
	parse_addr("02:00:00:00:00:01", cfg.addr);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--no-public-address")) {
			cfg.no_public_addr = true;
		} else if (!strcmp(argv[i], "--refuse-scan-during-inquiry")) {
			cfg.refuse_scan_during_inquiry = true;
		} else if (i + 1 >= argc) {
			return usage();
		} else if (!strcmp(argv[i], "--listen") && !n_ports) {
			ports[n_ports++].path = argv[++i];
		} else if (!strcmp(argv[i], "--air") && !n_ports && i + 2 < argc) {
			ports[n_ports++].path = argv[++i];
			ports[n_ports++].path = argv[++i];
		} else if (!strcmp(argv[i], "--addr")) {
			if (!parse_addr(argv[++i], cfg.addr))
				return usage();
		} else if (!strcmp(argv[i], "--addr2")) {
			if (!parse_addr(argv[++i], addr2))
				return usage();
			addr2_given = true;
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
	if (!n_ports)
		return usage();
	loop = bh_loop_new(NULL);
	if (!loop)
		return 1;
	btsim_air_init(&air);
	for (unsigned i = 0; i < n_ports; i++) {
		struct port *p = &ports[i];
		p->client = -1;
		btsim_init(&p->sim, &cfg, sim_send, p);
		if (i) {
			p->sim.cfg.no_public_addr = false;
			if (addr2_given)
				memcpy(p->sim.cfg.addr, addr2, 6);
			else
				p->sim.cfg.addr[0]++;
		}
		if (n_ports > 1)
			btsim_air_join(&air, &p->sim);
		p->listen_fd = bh_unix_listen(p->path, 0600);
		if (p->listen_fd < 0) {
			fprintf(stderr, "btsim: %s: %s\n", p->path, strerror(-p->listen_fd));
			while (i--)
				unlink(ports[i].path);
			return 1;
		}
	}
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	for (unsigned i = 0; i < n_ports; i++)
		bh_loop_fd(loop, ports[i].listen_fd, BH_IN, accept_ready, &ports[i]);
	bh_loop_run(loop);
	for (unsigned i = 0; i < n_ports; i++) {
		drop_client(&ports[i]);
		close(ports[i].listen_fd);
		unlink(ports[i].path);
	}
	bh_loop_free(loop);
	return 0;
}
