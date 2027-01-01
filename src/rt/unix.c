#include "rt/unix.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int bh_unix_listen(const char *path, unsigned mode)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof a.sun_path)
		return -ENAMETOOLONG;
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
	mode_t old = umask(0777 & ~mode); // no moment with a wider mode
	int rc = bind(fd, (struct sockaddr *)&a, sizeof a);
	int err = errno;
	umask(old);
	if (rc < 0 || chmod(path, (mode_t)mode) < 0 || listen(fd, 8) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
		if (rc == 0) {
			err = errno;
			unlink(path);
		}
		close(fd);
		return -err;
	}
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	return fd;
}
