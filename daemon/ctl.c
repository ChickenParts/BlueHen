// See ctl.h. Clients are untrusted enough: lines are bounded, output is bounded, and a
// client that does not read is dropped.
#include "ctl.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "rt/unix.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CLIENTS 8
#define LINE_MAX_BYTES 256
#define OUT_BYTES (BH_DEVICES_MAX * (BH_NAME_MAX * 3 + 64) + 1024)

struct client {
	struct bh_ctl *ctl;
	int fd, scan_timer;
	bool scanning;
	char in[LINE_MAX_BYTES];
	size_t in_n, out_n;
	char *out;
};

struct bh_ctl {
	struct bh_loop *loop;
	struct bh_service *service;
	int fd;
	char *path;
	struct client clients[CLIENTS];
};

static void client_ready(void *arg, unsigned events);

static void drop(struct client *c)
{
	if (c->fd < 0)
		return;
	if (c->scan_timer > 0)
		bh_loop_cancel(c->ctl->loop, c->scan_timer);
	bh_service_client_gone(c->ctl->service, c);
	bh_loop_fd(c->ctl->loop, c->fd, 0, NULL, NULL);
	close(c->fd);
	free(c->out);
	*c = (struct client){ .ctl = c->ctl, .fd = -1 };
}

__attribute__((format(printf, 2, 3))) static void say(struct client *c, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(c->out + c->out_n, OUT_BYTES - c->out_n, fmt, ap);
	va_end(ap);
	if (n > 0 && (size_t)n < OUT_BYTES - c->out_n)
		c->out_n += (size_t)n;
}

static void flush(struct client *c)
{
	while (c->out_n) {
		ssize_t n = send(c->fd, c->out, c->out_n, MSG_NOSIGNAL);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			break;
		if (n <= 0) {
			drop(c);
			return;
		}
		c->out_n -= (size_t)n;
		memmove(c->out, c->out + n, c->out_n);
	}
	bh_loop_fd(c->ctl->loop, c->fd, c->out_n ? BH_IN | BH_OUT : BH_IN, client_ready, c);
}

static void list_one(void *ctx, const struct bh_device *d)
{
	struct client *c = ctx;
	char addr[18], rssi[8] = "-";
	bh_addr_str(addr, d->addr);
	if (d->has_rssi)
		snprintf(rssi, sizeof rssi, "%d", d->rssi);
	say(c, "%s %s %s%s%s %s %s\n", addr, d->random ? "random" : "public", d->classic ? "classic" : "",
	    d->classic && d->le ? "," : "", d->le ? "le" : "", rssi, d->name);
}

static void status(struct client *c)
{
	const struct bh_adapter *a = bh_service_adapter(c->ctl->service);
	if (!a) {
		say(c, "adapter=none\n");
		return;
	}
	struct bh_service_stats st = bh_service_stats(c->ctl->service);
	char addr[18];
	bh_addr_str(addr, a->addr);
	say(c, "adapter=hci0 address=%s powered=%s discovering=%s devices=%u resets=%u timeouts=%u\n", addr,
	    a->powered ? "on" : "off", a->discovering ? "on" : "off", st.devices, st.resets, st.timeouts);
}

static const char *why(int rc)
{
	switch (rc) {
	case -ENODEV:
		return "no adapter";
	case -ENETDOWN:
		return "not powered";
	case -ERFKILL:
		return "blocked by rfkill";
	default:
		return strerror(-rc);
	}
}

static void done(struct client *c, int rc)
{
	if (rc)
		say(c, "error: %s\n", why(rc));
	else
		say(c, "ok\n");
}

static void scan_over(void *arg)
{
	struct client *c = arg;
	c->scan_timer = 0;
	c->scanning = false;
	bh_service_each(c->ctl->service, list_one, c);
	bh_service_undiscover(c->ctl->service, c);
	done(c, 0);
	flush(c);
}

static void command(struct client *c, char *line)
{
	struct bh_service *s = c->ctl->service;
	if (c->scanning) {
		say(c, "error: scan in progress\n");
	} else if (!strcmp(line, "status")) {
		status(c);
		done(c, 0);
	} else if (!strcmp(line, "list")) {
		bh_service_each(s, list_one, c);
		done(c, 0);
	} else if (!strcmp(line, "power on") || !strcmp(line, "power off")) {
		done(c, bh_service_power(s, line[7] == 'n'));
	} else if (!strncmp(line, "scan ", 5)) {
		char *end;
		long sec = strtol(line + 5, &end, 10);
		if (*end || end == line + 5 || sec < 1 || sec > 3600) {
			say(c, "error: bad duration\n");
			return;
		}
		int rc = bh_service_discover(s, c, true, true);
		if (rc) {
			done(c, rc);
			return;
		}
		c->scanning = true;
		c->scan_timer = bh_loop_timer(c->ctl->loop, bh_now_ns() + (uint64_t)sec * BH_SEC, scan_over, c);
	} else {
		say(c, "error: unknown command\n");
	}
}

static void client_ready(void *arg, unsigned events)
{
	struct client *c = arg;
	if (events & (BH_IN | BH_HUP)) {
		ssize_t n = read(c->fd, c->in + c->in_n, sizeof c->in - c->in_n);
		if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
			drop(c);
			return;
		}
		c->in_n += n > 0 ? (size_t)n : 0;
		char *nl;
		while ((nl = memchr(c->in, '\n', c->in_n))) {
			*nl = 0;
			size_t used = (size_t)(nl - c->in) + 1;
			command(c, c->in);
			c->in_n -= used;
			memmove(c->in, c->in + used, c->in_n);
		}
		if (c->in_n == sizeof c->in) { // a line with no end
			drop(c);
			return;
		}
	}
	flush(c);
}

static void accept_ready(void *arg, unsigned events)
{
	struct bh_ctl *ctl = arg;
	(void)events;
	int fd = accept(ctl->fd, NULL, NULL);
	if (fd < 0)
		return;
	for (unsigned i = 0; i < CLIENTS; i++) {
		struct client *c = &ctl->clients[i];
		if (c->fd >= 0)
			continue;
		c->out = malloc(OUT_BYTES);
		if (!c->out)
			break;
		fcntl(fd, F_SETFL, O_NONBLOCK);
		fcntl(fd, F_SETFD, FD_CLOEXEC);
		c->fd = fd;
		if (bh_loop_fd(ctl->loop, fd, BH_IN, client_ready, c) != 0)
			drop(c);
		return;
	}
	close(fd); // too many at once
}

struct bh_ctl *bh_ctl_new(struct bh_loop *loop, struct bh_service *service, const char *path, int *err)
{
	struct bh_ctl *ctl = calloc(1, sizeof *ctl);
	*err = -ENOMEM;
	if (!ctl || !(ctl->path = strdup(path))) {
		free(ctl);
		return NULL;
	}
	ctl->loop = loop;
	ctl->service = service;
	for (unsigned i = 0; i < CLIENTS; i++)
		ctl->clients[i] = (struct client){ .ctl = ctl, .fd = -1 };
	ctl->fd = bh_unix_listen(path, 0600);
	if (ctl->fd < 0) {
		*err = ctl->fd;
		free(ctl->path);
		free(ctl);
		return NULL;
	}
	*err = bh_loop_fd(loop, ctl->fd, BH_IN, accept_ready, ctl);
	return ctl;
}

void bh_ctl_free(struct bh_ctl *ctl)
{
	if (!ctl)
		return;
	for (unsigned i = 0; i < CLIENTS; i++)
		drop(&ctl->clients[i]);
	bh_loop_fd(ctl->loop, ctl->fd, 0, NULL, NULL);
	close(ctl->fd);
	unlink(ctl->path);
	free(ctl->path);
	free(ctl);
}
