#include "rt/unix.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int bh_unix_listen(const char *path, unsigned mode)
{
	// Made under another name and renamed once it listens: whoever waits for the file to
	// appear can connect at once.
	static const char suffix[] = ".new";
	struct sockaddr_un a = { .sun_family = AF_UNIX }, fresh = a;
	if (strlen(path) + sizeof suffix > sizeof a.sun_path)
		return -ENAMETOOLONG;
	strcpy(fresh.sun_path, path);
	strcat(fresh.sun_path, suffix);
	strcpy(a.sun_path, path);
	struct stat st;
	if (lstat(path, &st) == 0) {
		if (!S_ISSOCK(st.st_mode))
			return -EEXIST;
		int probe = socket(AF_UNIX, SOCK_STREAM, 0);
		if (probe < 0)
			return -errno;
		int rc = connect(probe, (struct sockaddr *)&a, sizeof a);
		int err = errno;
		close(probe);
		if (rc == 0 || err != ECONNREFUSED)
			return -EADDRINUSE;
		unlink(path);
	}
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -errno;
	if (lstat(fresh.sun_path, &st) == 0 && S_ISSOCK(st.st_mode))
		unlink(fresh.sun_path); // left by one that was killed
	mode_t old = umask(0777 & ~mode); // no moment with a wider mode
	int rc = bind(fd, (struct sockaddr *)&fresh, sizeof fresh);
	int err = errno;
	umask(old);
	if (rc < 0 || chmod(fresh.sun_path, (mode_t)mode) < 0 || listen(fd, 8) < 0 ||
	    fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || rename(fresh.sun_path, path) < 0) {
		if (rc == 0) {
			err = errno;
			unlink(fresh.sun_path);
		}
		close(fd);
		return -err;
	}
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	return fd;
}
