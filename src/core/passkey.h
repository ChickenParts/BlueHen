// A passkey of six digits from random bytes, each number as likely as any other.
#pragma once
#include "core/bound.h"
#include <stdbool.h>
#include <stdint.h>

#define BH_PASSKEY_BYTES 16 // four tries at once

// False: none of these bytes would do, ask for others.
bool bh_passkey_from(const uint8_t rnd[BH_PASSKEY_BYTES], uint32_t *passkey);
