// A build without libdbus.
#include "bluez.h"
#include <stddef.h>

struct bh_bluez *bh_bluez_new(struct bh_loop *loop, struct bh_service *service, const char *address)
{
	(void)loop, (void)service, (void)address;
	return NULL;
}
void bh_bluez_free(struct bh_bluez *b) { (void)b; }
