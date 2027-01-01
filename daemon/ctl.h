// The control socket: one text command a line. Data lines, then "ok" or "error: ...".
//   status | list | scan SECONDS | power on|off
#pragma once
#include "service.h"

struct bh_ctl;
struct bh_ctl *bh_ctl_new(struct bh_loop *, struct bh_service *, const char *path, int *err); // mode 0600
void bh_ctl_free(struct bh_ctl *);
