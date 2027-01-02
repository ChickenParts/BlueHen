// usage: fd_exec SOCKET N PROGRAM [ARG...]
// Connects to a Unix stream socket and starts the program with the connection as
// descriptor N, as one who opens a controller for bluehend would.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (argc < 4 || strlen(argv[1]) >= sizeof a.sun_path)
		return 2;
	strcpy(a.sun_path, argv[1]);
	int n = atoi(argv[2]);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) < 0 || dup2(fd, n) < 0) {
		perror("fd_exec");
		return 1;
	}
	if (fd != n)
		close(fd);
	execv(argv[3], argv + 3);
	perror("fd_exec");
	return 1;
}
