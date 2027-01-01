// Advertising data and extended inquiry response, and the text inside them. All of it
// comes from strangers' radios.
#pragma once
#include "bluehen/discovery.h"

// Adds what the block says to the device. 1 something changed, 0 nothing did,
// -BH_E_INVAL a structure overruns the block (then nothing is taken).
int bh_adv_parse(struct bh_device *, const uint8_t *ad, size_t len);
// Copies at most len bytes of text, stopping at a NUL, into dst as valid UTF-8: bytes
// that are not, and control characters, become U+FFFD. Cuts between characters.
// Returns the length. cap counts the terminating NUL.
size_t bh_utf8_clean(char *dst, size_t cap, const uint8_t *src, size_t len);
// Takes a name: a complete one is never replaced by a shortened one. True if it changed.
bool bh_device_set_name(struct bh_device *, const uint8_t *name, size_t len, bool complete);
void bh_uuid_str(char out[37], const uint8_t uuid[16]);
void bh_uuid16(uint8_t out[16], uint16_t v);
