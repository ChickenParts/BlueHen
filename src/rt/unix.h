// Listening on a Unix socket.
#pragma once

// A listening, nonblocking socket at path with the given file mode, or -errno. A socket
// file nobody listens on (left by a killed run) is replaced; anything else is kept.
int bh_unix_listen(const char *path, unsigned mode);
