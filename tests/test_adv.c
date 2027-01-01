// Advertising data parsing and text cleaning. Every input is an exact-size heap buffer.
#include "check.h"
#include "core/adv.h"
#include <stdlib.h>

#define FFFD "\xEF\xBF\xBD"

static struct bh_device D;
static int parse(const void *ad, size_t len)
{
	uint8_t *e = calloc(1, len ? len : 1);
	if (len)
		memcpy(e, ad, len);
	int rc = bh_adv_parse(&D, e, len);
	free(e);
	return rc;
}
#define PARSE(...) parse((const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))
static void fresh(void) { memset(&D, 0, sizeof D); }

static bool clean_is(const void *src, size_t len, size_t cap, const char *want)
{
	uint8_t *e = calloc(1, len ? len : 1);
	memcpy(e, src, len);
	char *dst = malloc(cap);
	size_t n = bh_utf8_clean(dst, cap, e, len);
	bool ok = n == strlen(want) && !strcmp(dst, want);
	free(dst);
	free(e);
	return ok;
}
#define CLEAN(src, want) clean_is(src, sizeof(src) - 1, 64, want)

static void t_utf8(void)
{
	CHECK(CLEAN("ok", "ok"));
	CHECK(CLEAN("a\xff" "b", "a" FFFD "b"));
	CHECK(CLEAN("x\xC3", "x" FFFD));
	CHECK(CLEAN("a\0b", "a"));
	CHECK(CLEAN("", ""));
	CHECK(CLEAN("\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x8E\xA7", "\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x8E\xA7"));
	CHECK(CLEAN("\x80", FFFD));                           // a continuation byte alone
	CHECK(CLEAN("\xC3(", FFFD "("));                      // not followed by a continuation
	CHECK(CLEAN("\xE2\x82(", FFFD "("));                  // one bad sequence, one replacement
	CHECK(CLEAN("\xE2\x82", FFFD));                       // cut off
	CHECK(CLEAN("\xF0\x9F\x8E", FFFD));
	CHECK(CLEAN("\xC0\xAF", FFFD FFFD));                  // overlong lead bytes are never valid
	CHECK(CLEAN("\xE0\x80\xAF", FFFD));                   // overlong
	CHECK(CLEAN("\xF0\x80\x80\xAF", FFFD));               // overlong
	CHECK(CLEAN("\xED\xA0\x80", FFFD));                   // surrogate
	CHECK(CLEAN("\xF4\x90\x80\x80", FFFD));               // above U+10FFFF
	CHECK(CLEAN("\xF5\x80\x80\x80", FFFD FFFD FFFD FFFD));
	CHECK(CLEAN("a\x1b[2J", "a" FFFD "[2J"));             // no terminal escapes
	CHECK(CLEAN("\n\x7f", FFFD FFFD));
	CHECK(CLEAN("\xC2\x9B", FFFD));                       // C1 control
	CHECK(CLEAN("\xEF\xBF\xBF", FFFD));                   // noncharacter
	CHECK(CLEAN("\xEF\xB7\x90", FFFD));                   // noncharacter U+FDD0
	CHECK(clean_is("abcd", 4, 4, "abc"));
	CHECK(clean_is("a\xE2\x82\xAC", 4, 4, "a"));          // cut between characters
	CHECK(clean_is("a\xE2\x82\xAC", 4, 5, "a\xE2\x82\xAC"));
	CHECK(clean_is("ab\xff", 3, 5, "ab"));                // no room for the replacement
	CHECK(clean_is("abc", 3, 1, ""));
}

static void t_fields(void)
{
	char s[37];
	fresh();
	CHECK(PARSE(2, 0x01, 0x06) == 0); // flags are not kept
	CHECK(PARSE(3, 0x03, 0x0F, 0x18) == 1 && D.n_uuids == 1);
	bh_uuid_str(s, D.uuids[0]);
	CHECK(!strcmp(s, "0000180f-0000-1000-8000-00805f9b34fb"));
	CHECK(PARSE(3, 0x02, 0x0F, 0x18) == 0 && D.n_uuids == 1); // the same again
	CHECK(PARSE(5, 0x05, 0x78, 0x56, 0x34, 0x12) == 1);
	bh_uuid_str(s, D.uuids[1]);
	CHECK(!strcmp(s, "12345678-0000-1000-8000-00805f9b34fb"));
	CHECK(PARSE(17, 0x07, 0xFB, 0x34, 0x9B, 0x5F, 0x80, 0, 0, 0x80, 0, 0x10, 0, 0, 0xEF, 0xBE, 0xAD, 0xDE) == 1);
	bh_uuid_str(s, D.uuids[2]);
	CHECK(!strcmp(s, "deadbeef-0000-1000-8000-00805f9b34fb"));
	// a list that is not a whole number of UUIDs is ignored
	CHECK(PARSE(4, 0x03, 1, 2, 3) == 0 && PARSE(4, 0x05, 1, 2, 3) == 0 && PARSE(6, 0x07, 1, 2, 3, 4, 5) == 0 &&
	      D.n_uuids == 3);
	// one whole UUID and a piece of another
	CHECK(PARSE(7, 0x05, 9, 9, 9, 9, 9, 9) == 0);
	CHECK(PARSE(19, 0x07, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9) == 0 && D.n_uuids == 3);
	CHECK(PARSE(2, 0x0A, 0xF4) == 1 && D.has_tx_power && D.tx_power == -12);
	CHECK(PARSE(3, 0x0A, 1, 2) == 0 && PARSE(1, 0x0A) == 0 && D.tx_power == -12);
	CHECK(PARSE(3, 0x19, 0xC1, 0x03) == 1 && D.has_appearance && D.appearance == 0x03C1);
	CHECK(PARSE(2, 0x19, 7) == 0 && PARSE(4, 0x19, 7, 7, 7) == 0 && D.appearance == 0x03C1);
	CHECK(PARSE(4, 0x0D, 0x04, 0x04, 0x24) == 1 && D.has_cod && D.cod == 0x240404);
	CHECK(PARSE(3, 0x0D, 1, 2) == 0 && PARSE(5, 0x0D, 1, 2, 3, 4) == 0 && D.cod == 0x240404);
	CHECK(PARSE(5, 0xFF, 0x34, 0x12, 0xAA, 0xBB) == 1 && D.has_mfg && D.mfg.company == 0x1234 && D.mfg.len == 2 &&
	      D.mfg.data[1] == 0xBB);
	CHECK(PARSE(5, 0xFF, 0x34, 0x12, 0xAA, 0xBB) == 0);
	CHECK(PARSE(2, 0xFF, 1) == 0 && D.mfg.company == 0x1234);
	CHECK(PARSE(3, 0xFF, 1, 0) == 1 && D.mfg.len == 0 && D.mfg.company == 1);
	uint8_t big[4 + BH_MFG_MAX + 1] = { 3 + BH_MFG_MAX, 0xFF, 2, 0 };
	CHECK(parse(big, 4 + BH_MFG_MAX) == 1 && D.mfg.len == BH_MFG_MAX);
	big[0] = 4 + BH_MFG_MAX;
	big[2] = 3;
	CHECK(parse(big, 5 + BH_MFG_MAX) == 0 && D.mfg.company == 2);
	// more UUIDs than fit
	for (unsigned i = 0; i < BH_DEV_UUIDS + 3; i++)
		PARSE(3, 0x03, (uint8_t)i, 0x20);
	CHECK(D.n_uuids == BH_DEV_UUIDS);
}

static void t_names(void)
{
	fresh();
	CHECK(PARSE(4, 0x08, 'H', 'e', 'a') == 1 && !strcmp(D.name, "Hea") && !D.name_complete);
	CHECK(PARSE(5, 0x09, 'H', 'e', 'a', 'd') == 1 && !strcmp(D.name, "Head") && D.name_complete);
	CHECK(PARSE(4, 0x08, 'H', 'e', 'a') == 0 && !strcmp(D.name, "Head") && D.name_complete);
	CHECK(PARSE(5, 0x09, 'H', 'e', 'a', 'd') == 0);
	CHECK(PARSE(3, 0x09, 'P', 'h') == 1 && !strcmp(D.name, "Ph"));
	CHECK(PARSE(1, 0x09) == 0 && PARSE(2, 0x09, 0) == 0 && !strcmp(D.name, "Ph")); // an empty name says nothing
	CHECK(PARSE(3, 0x09, 'a', 0xff) == 1 && !strcmp(D.name, "a" FFFD));
	uint8_t longname[2 + 251] = { 252, 0x09 };
	memset(longname + 2, 'n', 251);
	CHECK(parse(longname, sizeof longname) == 1 && strlen(D.name) == BH_NAME_MAX);
}

static void t_structure(void)
{
	static const uint8_t sample[] = { 2, 0x01, 0x06, 3, 0x03, 0x0F, 0x18, 5, 0x09, 'H', 'e', 'a', 'd',
					  5, 0xFF, 0x34, 0x12, 1, 2, 2, 0x0A, 4 };
	// every truncation parses or is rejected, and a rejected one changes nothing
	for (size_t n = 0; n <= sizeof sample; n++) {
		fresh();
		int rc = parse(sample, n);
		struct bh_device zero;
		memset(&zero, 0, sizeof zero);
		CHECK(rc >= 0 || (rc == -BH_E_INVAL && !memcmp(&D, &zero, sizeof D)));
		bool boundary = n == 0 || n == 3 || n == 7 || n == 13 || n == 19 || n == 22;
		CHECK((rc >= 0) == boundary);
	}
	fresh();
	CHECK(PARSE(3, 0x03, 0x0F, 0x18, 9, 0x09, 'x') == -BH_E_INVAL && D.n_uuids == 0);
	// a zero length ends the block; what follows is padding
	CHECK(PARSE(0, 9, 0x09, 'x') == 0 && !D.name[0]);
	CHECK(PARSE(2, 0x09, 'y', 0, 0, 0) == 1 && !strcmp(D.name, "y"));
	srand(7);
	for (int i = 0; i < 20000; i++) {
		uint8_t b[64];
		size_t n = (size_t)(rand() % 64);
		for (size_t k = 0; k < n; k++)
			b[k] = (uint8_t)(rand() % 3 ? rand() % 20 : rand());
		fresh();
		parse(b, n);
		CHECK(D.n_uuids <= BH_DEV_UUIDS && D.mfg.len <= BH_MFG_MAX && strlen(D.name) <= BH_NAME_MAX);
	}
}

int main(void)
{
	t_utf8();
	t_fields();
	t_names();
	t_structure();
	return check_done();
}
