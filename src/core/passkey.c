#include "core/passkey.h"

// Random numbers from here up would favor the small passkeys: 2^32 holds 4294 millions.
#define RANDOM_LIMIT 4294000000u

bool bh_passkey_from(const uint8_t rnd[BH_PASSKEY_BYTES], uint32_t *passkey)
{
	uint32_t v = RANDOM_LIMIT;
	for (unsigned i = 0; i < BH_PASSKEY_BYTES && BH_BOUND(BH_B_PASSKEY_BIAS, v >= RANDOM_LIMIT); i += 4)
		v = (uint32_t)rnd[i] << 24 | (uint32_t)rnd[i + 1] << 16 | (uint32_t)rnd[i + 2] << 8 | rnd[i + 3];
	if (v >= RANDOM_LIMIT)
		return false;
	*passkey = v % 1000000u;
	return true;
}
