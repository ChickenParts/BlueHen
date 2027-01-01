// The org.bluez D-Bus interface, discovery part (docs/ORG_BLUEZ.md).
#pragma once
#include "service.h"

struct bh_bluez;
// address NULL: the system bus. NULL when this build has no D-Bus.
struct bh_bluez *bh_bluez_new(struct bh_loop *, struct bh_service *, const char *address);
void bh_bluez_free(struct bh_bluez *);
