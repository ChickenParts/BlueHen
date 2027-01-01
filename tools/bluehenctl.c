// bluehenctl [--ctl PATH] status | list | scan SECONDS | power on|off
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int usage(void)
{
	fprintf(stderr, "usage: bluehenctl [--ctl PATH] status | list | scan SECONDS | power on|off\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *path = getenv("BLUEHEN_CTL");
	int i = 1;
	if (i + 1 < argc && !strcmp(argv[i], "--ctl")) {
		path = argv[i + 1];
		i += 2;
	}
	if (i >= argc)
		return usage();
	char line[256] = "";
	size_t n = 0;
	for (; i < argc; i++) {
		int w = snprintf(line + n, sizeof line - n, "%s%s", n ? " " : "", argv[i]);
		if (w < 0 || (size_t)w >= sizeof line - n - 1 || strchr(argv[i], '\n'))
			return usage();
		n += (size_t)w;
	}
	line[n++] = '\n';

	char def[256];
	if (!path) {
		const char *dir = getenv("XDG_RUNTIME_DIR");
		if (geteuid() == 0)
			path = "/run/bluehend.sock";
		else if (dir && snprintf(def, sizeof def, "%s/bluehend.sock", dir) < (int)sizeof def)
			path = def;
		else
			return usage();
	}
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof a.sun_path)
		return usage();
	strcpy(a.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
		perror("bluehenctl: cannot reach bluehend");
		return 1;
	}
	if (send(fd, line, n, MSG_NOSIGNAL) != (ssize_t)n) {
		perror("bluehenctl: send");
		return 1;
	}
	// Data lines are printed as they come; the last line says how it went.
	FILE *f = fdopen(fd, "r");
	char reply[1200];
	while (f && fgets(reply, sizeof reply, f)) {
		if (!strcmp(reply, "ok\n"))
			return 0;
		if (!strncmp(reply, "error: ", 7)) {
			fputs(reply, stderr);
			return 1;
		}
		fputs(reply, stdout);
	}
	fprintf(stderr, "bluehenctl: bluehend closed the connection\n");
	return 1;
}
