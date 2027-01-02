// bluehend --controller SPEC [--ctl PATH] [--state DIR] [--no-pin] [--no-dbus] [--bus ADDRESS] [--trace]
// SPEC: h4:PATH, a Unix socket carrying H4; linux:hciN, a Linux controller that is down
// (needs CAP_NET_ADMIN); fd:N, a channel another program opened and handed over as
// descriptor N, which ends the daemon when it closes.
// --state is where bonded devices and their keys are kept (/var/lib/bluehen): it is made if
// its parent is there, must belong to the daemon's user and be writable by nobody else.
// Without a usable one nothing can be bonded. --no-pin refuses the PIN pairing of devices
// older than Bluetooth 2.1.
// --bus names a D-Bus daemon other than the system bus to be org.bluez on.
#include "bluehen/transport.h"
#include "bluez.h"
#include "ctl.h"
#include "rt/loop.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int signal_pipe[2];
static struct bh_service *service;

static void on_signal(int sig)
{
	(void)sig;
	int keep = errno;
	if (write(signal_pipe[1], "", 1) < 0) {
		// full: a byte is already waiting
	}
	errno = keep;
}

static void signalled(void *arg, unsigned events)
{
	(void)arg, (void)events;
	char c[16];
	if (read(signal_pipe[0], c, sizeof c) > 0)
		bh_service_shutdown(service);
}

static int usage(void)
{
	fprintf(stderr, "usage: bluehend --controller h4:PATH|linux:hciN|fd:N [--ctl PATH] [--state DIR] [--no-pin] [--no-dbus] "
			"[--bus ADDRESS] [--trace]\n");
	return 2;
}

// Root's socket goes in /run, a user's in their runtime directory.
static const char *default_ctl(char *buf, size_t n)
{
	if (geteuid() == 0)
		return "/run/bluehend.sock";
	const char *dir = getenv("XDG_RUNTIME_DIR");
	if (!dir || snprintf(buf, n, "%s/bluehend.sock", dir) >= (int)n)
		return NULL;
	return buf;
}

int main(int argc, char **argv)
{
	const char *controller = NULL, *ctl_path = NULL, *bus = NULL;
	bool trace = false, dbus = true;
	struct bh_service_config config = { .state_dir = "/var/lib/bluehen" };
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--controller") && i + 1 < argc)
			controller = argv[++i];
		else if (!strcmp(argv[i], "--ctl") && i + 1 < argc)
			ctl_path = argv[++i];
		else if (!strcmp(argv[i], "--state") && i + 1 < argc)
			config.state_dir = argv[++i];
		else if (!strcmp(argv[i], "--no-pin"))
			config.no_pin = true;
		else if (!strcmp(argv[i], "--no-dbus"))
			dbus = false;
		else if (!strcmp(argv[i], "--bus") && i + 1 < argc)
			bus = argv[++i];
		else if (!strcmp(argv[i], "--trace"))
			trace = true;
		else
			return usage();
	}
	char buf[256];
	if (!ctl_path)
		ctl_path = default_ctl(buf, sizeof buf);
	if (!controller || !ctl_path)
		return usage();
	setvbuf(stderr, NULL, _IOLBF, 0);
	bh_port_init();
	struct bh_loop *loop = bh_loop_new(NULL);
	if (!loop || pipe(signal_pipe) < 0)
		return 1;
	fcntl(signal_pipe[0], F_SETFL, O_NONBLOCK);
	fcntl(signal_pipe[1], F_SETFL, O_NONBLOCK);
	fcntl(signal_pipe[0], F_SETFD, FD_CLOEXEC);
	fcntl(signal_pipe[1], F_SETFD, FD_CLOEXEC);
	bh_loop_fd(loop, signal_pipe[0], BH_IN, signalled, NULL);

	service = bh_service_new(loop, controller, trace);
	if (!service)
		return 1;
	int err = bh_service_setup(service, &config);
	if (err)
		fprintf(stderr, "bluehend: %s: cannot keep bonded devices there (%s): nothing can be bonded\n",
			config.state_dir, strerror(-err));
	struct bh_ctl *ctl = bh_ctl_new(loop, service, ctl_path, &err);
	if (!ctl) {
		fprintf(stderr, "bluehend: %s: %s\n", ctl_path, strerror(-err));
		return 1;
	}
	signal(SIGPIPE, SIG_IGN);
	struct bh_bluez *bluez = NULL;
	if (dbus && !(bluez = bh_bluez_new(loop, service, bus))) {
		fprintf(stderr, "bluehend: cannot offer D-Bus (a build without libdbus needs --no-dbus)\n");
		return 1;
	}
	struct sigaction sa = { .sa_handler = on_signal };
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	bh_service_start(service);
	int rc = bh_loop_run(loop);
	bool failed = bh_service_failed(service);
	bh_service_end(service); // results still owed go to the front ends while they are there
	bh_ctl_free(ctl);
	bh_bluez_free(bluez);
	bh_service_free(service);
	bh_loop_free(loop);
	close(signal_pipe[0]);
	close(signal_pipe[1]);
	return rc || failed ? 1 : 0;
}
