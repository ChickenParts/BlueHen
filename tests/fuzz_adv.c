// libFuzzer: advertising data, names, and the discovery events that carry them.
#include "bluehen/discovery.h"
#include "core/adv.h"
#include "core/hci_wire.h"
#include <stdlib.h>
#include <string.h>

static int drop(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx, (void)h4, (void)len;
	return 0;
}
static void check_device(void *ctx, const struct bh_device *d, enum bh_dev_change c)
{
	(void)ctx, (void)c;
	if (d->n_uuids > BH_DEV_UUIDS || d->mfg.len > BH_MFG_MAX || strnlen(d->name, sizeof d->name) > BH_NAME_MAX)
		abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct bh_device dev;
	static struct bh_hci hci;
	static struct bh_disc disc;
	memset(&dev, 0, sizeof dev);
	bh_adv_parse(&dev, data, size);
	check_device(NULL, &dev, BH_DEV_ADDED);
	char name[32];
	bh_utf8_clean(name, sizeof name, data, size);

	// A discovery in progress, then the input as events: code, length, parameters.
	struct bh_hci_io hio = { .send = drop };
	bh_hci_init(&hci, &hio);
	struct bh_disc_io io = { .device = check_device };
	bh_disc_init(&disc, &hci, &io);
	hci.state = BH_HCI_READY;
	hci.le = hci.bredr = true;
	bh_disc_start(&disc, true, true, 1);
	for (size_t i = 0; size - i >= 2;) {
		uint8_t code = data[i], len = data[i + 1];
		i += 2;
		size_t n = len < size - i ? len : size - i;
		bh_disc_event(&disc, code, data + i, n, 2 + i);
		i += n;
	}
	return 0;
}
