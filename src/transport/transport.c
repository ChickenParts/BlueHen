// The registry of transports and what they share.
#include "bluehen/transport.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

extern const struct bh_transport_ops bh_transport_h4, bh_transport_linux, bh_transport_fd;

#define MAX_PORTS 8
static const struct bh_transport_ops *ports[MAX_PORTS];
static unsigned n_ports;

void bh_transport_register(const struct bh_transport_ops *ops)
{
	if (n_ports < MAX_PORTS)
		ports[n_ports++] = ops;
}

static bool is(const struct bh_transport_ops *ops, const char *spec, size_t n)
{
	return strlen(ops->prefix) == n && !memcmp(ops->prefix, spec, n);
}

static const struct bh_transport_ops *find(const char *spec, size_t n)
{
	// A later registration wins, and a port wins over what is built in.
	for (unsigned i = n_ports; i-- > 0;)
		if (is(ports[i], spec, n))
			return ports[i];
	if (is(&bh_transport_h4, spec, n))
		return &bh_transport_h4;
	if (is(&bh_transport_fd, spec, n))
		return &bh_transport_fd;
#ifdef __linux__
	if (is(&bh_transport_linux, spec, n))
		return &bh_transport_linux;
#endif
	return NULL;
}

struct bh_transport *bh_transport_open(struct bh_loop *loop, const char *spec, const struct bh_transport_cb *cb, int *err)
{
	const char *colon = strchr(spec, ':');
	const struct bh_transport_ops *ops = colon ? find(spec, (size_t)(colon - spec)) : NULL;
	struct bh_transport *t = ops ? calloc(1, sizeof *t) : NULL;
	int rc = !ops ? -ENOENT : !t ? -ENOMEM : 0;
	if (rc == 0) {
		t->ops = ops;
		t->cb = *cb;
		rc = ops->open(t, loop, colon + 1);
		if (rc < 0) {
			free(t);
			t = NULL;
		}
	}
	if (err)
		*err = rc;
	return t;
}

int bh_transport_send(struct bh_transport *t, const uint8_t *h4, size_t len)
{
	return t->closed ? -ENODEV : t->ops->send(t, h4, len);
}

static void destroy(struct bh_transport *t)
{
	t->ops->close(t);
	free(t);
}

void bh_transport_close(struct bh_transport *t)
{
	if (!t || t->closed)
		return;
	t->closed = true;
	if (!t->held)
		destroy(t);
}

void bh_transport_hold(struct bh_transport *t) { t->held++; }

bool bh_transport_release(struct bh_transport *t)
{
	bool closed = t->closed;
	if (--t->held == 0 && closed)
		destroy(t);
	return !closed;
}
