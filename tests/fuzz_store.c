// libFuzzer: the input as a device file, and as the makings of a record. Whatever loads is
// written back as the very same bytes; whatever record can be written loads as it was; a
// refusal gives a reason and leaves nothing of the text behind.
//
// build/fuzz_store -max_total_time=60
#include "store.h"
#include <stdlib.h>
#include <string.h>

// Writes r, reads it, writes that: the two texts must be the same. The record read back is
// left in *back. False if r cannot be kept.
static bool there_and_back(const struct bh_record *r, struct bh_record *back)
{
	char text[BH_STORE_FILE_MAX], again[BH_STORE_FILE_MAX];
	int n = bh_record_format(r, text, sizeof text);
	if (n < 0)
		return false;
	const char *why = NULL;
	if (bh_record_parse(text, (size_t)n, back, &why) || why)
		abort();
	if (bh_record_format(back, again, sizeof again) != n || memcmp(text, again, (size_t)n))
		abort();
	if (memcmp(r->bond.addr, back->bond.addr, 6) || r->bond.random != back->bond.random ||
	    strcmp(r->name, back->name) || strcmp(r->alias, back->alias) || r->n_uuids != back->n_uuids)
		abort();
	return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct bh_record r, back;
	const char *why = NULL;
	// A copy of just that size, so that reading past it is seen.
	char *copy = malloc(size ? size : 1);
	if (!copy)
		return 0;
	memcpy(copy, data, size);
	if (!bh_record_parse(copy, size, &r, &why)) {
		char text[BH_STORE_FILE_MAX];
		int n = bh_record_format(&r, text, sizeof text);
		if (why || n < 0 || (size_t)n != size || memcmp(text, copy, size) || !there_and_back(&r, &back))
			abort();
	} else {
		static const struct bh_record zero;
		if (!why || memcmp(&r, &zero, sizeof r))
			abort();
	}
	free(copy);

	// The input as the bytes of a record: flags, lengths and names as they come.
	memset(&r, 0, sizeof r);
	size_t n = size < sizeof r ? size : sizeof r;
	memcpy(&r, data, n);
	// A bool may only be 0 or 1.
#define BOOL(x)                                                                                                        \
	do {                                                                                                           \
		unsigned char c_;                                                                                      \
		memcpy(&c_, &(x), 1);                                                                                  \
		(x) = c_ & 1;                                                                                          \
	} while (0)
	BOOL(r.bond.random);
	BOOL(r.bond.has_link_key);
	BOOL(r.bond.has_ltk);
	BOOL(r.bond.has_local_ltk);
	BOOL(r.bond.sc);
	BOOL(r.bond.has_irk);
	BOOL(r.bond.authenticated);
	BOOL(r.classic);
	BOOL(r.le);
	BOOL(r.trusted);
	BOOL(r.blocked);
	there_and_back(&r, &back);
	// The same with values in range and text for names, so that most of these are written.
	r.cod &= 0xFFFFFF;
	r.n_uuids %= BH_DEV_UUIDS + 1;
	r.bond.link_key_type %= 9;
	for (size_t i = 0; i < size && i < BH_NAME_MAX; i++)
		r.name[i] = (char)(data[i] < 0x20 || data[i] >= 0x7F ? ' ' : data[i]);
	r.name[size < BH_NAME_MAX ? size : BH_NAME_MAX] = 0;
	r.alias[0] = 0;
	there_and_back(&r, &back);
	return 0;
}
