// Advertising data: structures of {length, type, data} (Core Vol 3 Part C 11). The data
// types are from Assigned Numbers 2.3, their layouts from the Core Specification
// Supplement, Part A.
#include "core/adv.h"
#include "core/bound.h"
#include <string.h>

enum {
	AD_UUID16_MORE = 0x02, AD_UUID16 = 0x03, AD_UUID32_MORE = 0x04, AD_UUID32 = 0x05, AD_UUID128_MORE = 0x06,
	AD_UUID128 = 0x07, // CSS 1.1
	AD_NAME_SHORT = 0x08, AD_NAME = 0x09, // CSS 1.2
	AD_TX_POWER = 0x0A,                   // CSS 1.5
	AD_CLASS = 0x0D,
	AD_APPEARANCE = 0x19,   // CSS 1.12
	AD_MANUFACTURER = 0xFF, // CSS 1.4
};

// ---- text ----
// One code point from p (n > 0 bytes). Returns the bytes it takes; *cp is -1 when they
// are not UTF-8.
static size_t utf8_next(const uint8_t *p, size_t n, int32_t *cp)
{
	uint8_t c = p[0];
	unsigned more;
	int32_t v, min;
	*cp = -1;
	if (c < 0x80) {
		*cp = c;
		return 1;
	}
	if (c >= 0xC2 && c <= 0xDF) {
		more = 1, v = c & 0x1F, min = 0x80;
	} else if (c >= 0xE0 && c <= 0xEF) {
		more = 2, v = c & 0x0F, min = 0x800;
	} else if (c >= 0xF0 && c <= 0xF4) {
		more = 3, v = c & 0x07, min = 0x10000;
	} else {
		return 1;
	}
	for (unsigned k = 1; k <= more; k++) {
		if (BH_BOUND(BH_B_UTF8_SHORT, k >= n))
			return k;
		if (BH_BOUND(BH_B_UTF8_CONT, (p[k] & 0xC0) != 0x80))
			return k;
		v = v << 6 | (p[k] & 0x3F);
	}
	if (!BH_BOUND(BH_B_UTF8_RANGE, v < min || (v >= 0xD800 && v <= 0xDFFF) || v > 0x10FFFF))
		*cp = v;
	return 1 + more;
}

size_t bh_utf8_clean(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	size_t out = 0;
	if (cap == 0)
		return 0;
	for (size_t i = 0; i < len && src[i];) {
		int32_t cp;
		size_t took = utf8_next(src + i, len - i, &cp);
		// Control characters would reach terminals and logs; noncharacters upset D-Bus.
		bool bad = cp < 0 || cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) || (cp >= 0xFDD0 && cp <= 0xFDEF) ||
			   (cp & 0xFFFE) == 0xFFFE;
		const uint8_t *from = bad ? (const uint8_t *)"\xEF\xBF\xBD" : src + i;
		size_t n = bad ? 3 : took;
		if (BH_BOUND(BH_B_UTF8_CAP, n > cap - 1 - out))
			break;
		memcpy(dst + out, from, n);
		out += n;
		i += took;
	}
	dst[out] = 0;
	return out;
}

bool bh_device_set_name(struct bh_device *d, const uint8_t *name, size_t len, bool complete)
{
	char clean[BH_NAME_MAX + 1];
	if (!complete && d->name_complete)
		return false;
	size_t n = bh_utf8_clean(clean, sizeof clean, name, len);
	if (!n)
		return false;
	if (!memcmp(clean, d->name, n + 1) && complete == d->name_complete)
		return false;
	memcpy(d->name, clean, n + 1);
	d->name_complete = complete;
	return true;
}

// ---- UUIDs ----
// 00000000-0000-1000-8000-00805F9B34FB, Core Vol 3 Part B 2.5.1.
static const uint8_t base_uuid[16] = { 0, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB };

void bh_uuid16(uint8_t out[16], uint16_t v)
{
	memcpy(out, base_uuid, 16);
	out[2] = (uint8_t)(v >> 8);
	out[3] = (uint8_t)v;
}

void bh_uuid_str(char out[37], const uint8_t uuid[16])
{
	static const char hex[] = "0123456789abcdef";
	char *p = out;
	for (int i = 0; i < 16; i++) {
		if (i == 4 || i == 6 || i == 8 || i == 10)
			*p++ = '-';
		*p++ = hex[uuid[i] >> 4];
		*p++ = hex[uuid[i] & 15];
	}
	*p = 0;
}

// `n` bytes of little-endian UUIDs of `size` bytes each.
static bool add_uuids(struct bh_device *d, const uint8_t *p, size_t n, size_t size)
{
	bool changed = false;
	for (size_t i = 0; i + size <= n; i += size) {
		uint8_t u[16];
		memcpy(u, base_uuid, 16);
		size_t end = size == 16 ? 16 : 4; // 16 and 32 bit values fill the first four bytes
		for (size_t k = 0; k < size; k++)
			u[end - 1 - k] = p[i + k];
		unsigned j = 0;
		while (j < d->n_uuids && memcmp(d->uuids[j], u, 16))
			j++;
		if (j < d->n_uuids || BH_BOUND(BH_B_ADV_UUID_FULL, d->n_uuids >= BH_DEV_UUIDS))
			continue;
		memcpy(d->uuids[d->n_uuids++], u, 16);
		changed = true;
	}
	return changed;
}

// ---- the block ----
static bool field(struct bh_device *d, uint8_t type, const uint8_t *p, size_t n)
{
	switch (type) {
	case AD_UUID16_MORE:
	case AD_UUID16:
		return !BH_BOUND(BH_B_ADV_U16, n % 2) && add_uuids(d, p, n, 2);
	case AD_UUID32_MORE:
	case AD_UUID32:
		return !BH_BOUND(BH_B_ADV_U32, n % 4) && add_uuids(d, p, n, 4);
	case AD_UUID128_MORE:
	case AD_UUID128:
		return !BH_BOUND(BH_B_ADV_U128, n % 16) && add_uuids(d, p, n, 16);
	case AD_NAME_SHORT:
		return bh_device_set_name(d, p, n, false);
	case AD_NAME:
		return bh_device_set_name(d, p, n, true);
	case AD_TX_POWER: {
		if (BH_BOUND(BH_B_ADV_TX, n != 1))
			return false;
		bool same = d->has_tx_power && d->tx_power == (int8_t)p[0];
		d->has_tx_power = true;
		d->tx_power = (int8_t)p[0];
		return !same;
	}
	case AD_CLASS: {
		if (BH_BOUND(BH_B_ADV_CLASS, n != 3))
			return false;
		uint32_t cod = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16;
		bool same = d->has_cod && d->cod == cod;
		d->has_cod = true;
		d->cod = cod;
		return !same;
	}
	case AD_APPEARANCE: {
		if (BH_BOUND(BH_B_ADV_APPEARANCE, n != 2))
			return false;
		uint16_t v = (uint16_t)(p[0] | p[1] << 8);
		bool same = d->has_appearance && d->appearance == v;
		d->has_appearance = true;
		d->appearance = v;
		return !same;
	}
	case AD_MANUFACTURER: { // company identifier, then its data
		if (BH_BOUND(BH_B_ADV_MFG_SHORT, n < 2) || BH_BOUND(BH_B_ADV_MFG_LONG, n > 2 + BH_MFG_MAX))
			return false;
		uint16_t company = (uint16_t)(p[0] | p[1] << 8);
		size_t len = n - 2;
		if (d->has_mfg && d->mfg.company == company && d->mfg.len == len && !memcmp(d->mfg.data, p + 2, len))
			return false;
		d->has_mfg = true;
		d->mfg.company = company;
		d->mfg.len = (uint8_t)len;
		memcpy(d->mfg.data, p + 2, len);
		return true;
	}
	}
	return false;
}

int bh_adv_parse(struct bh_device *d, const uint8_t *ad, size_t len)
{
	size_t end = 0;
	while (end < len && ad[end]) { // a zero length ends the block
		if (BH_BOUND(BH_B_ADV_OVERRUN, ad[end] > len - end - 1))
			return -BH_E_INVAL;
		end += 1u + ad[end];
	}
	bool changed = false;
	for (size_t i = 0; i < end; i += 1u + ad[i])
		changed |= field(d, ad[i + 1], ad + i + 2, ad[i] - 1u);
	return changed;
}
