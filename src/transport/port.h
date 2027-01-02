// What the built-in transports share: a channel that is an open descriptor. Private.
#pragma once
#include "bluehen/transport.h"

// Take over an open, nonblocking descriptor: run it as t's channel and report the link
// up from the loop. On failure (-errno) the descriptor is still the caller's.

// A stream carrying H4. A socket is written to without a SIGPIPE.
int bh_h4_attach(struct bh_transport *t, struct bh_loop *, int fd, bool socket);
// A socket that carries one packet a read and a write. `raw` is Linux's HCI socket,
// written to as a file.
int bh_packet_attach(struct bh_transport *t, struct bh_loop *, int fd, bool raw);
int bh_packet_send(struct bh_transport *t, const uint8_t *h4, size_t len);
void bh_packet_close(struct bh_transport *t);
