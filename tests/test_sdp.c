// SDP against a peer that is this file. Every request it expects and every answer it
// gives is written out, well formed or not. Time is made up: nothing here waits.
// Section numbers are Core 6.0 Vol 3 Part B.
#include "check.h"
#include "sdp_rig.h"

#define CH 0x0041
#define CH2 0x0042

// ---- what a browse reported ----
static struct {
	int n, err;
	void *arg;
	struct bh_services r;
} D;
static void (*in_done)(void);
static void done(void *arg, int err, const struct bh_services *r)
{
	D.n++;
	D.err = err;
	D.arg = arg;
	D.r = *r;
	if (in_done)
		in_done();
	CHECK(!memcmp(&D.r, r, sizeof D.r)); // the result lasts until we return
}

static const struct bh_device_id OUR_ID = { .source = 2, .vendor = 0x1234, .product = 0xABCD, .version = 0x0213 };

static void boot(void)
{
	rig_boot();
	bh_sdp_init(&S, &C, &OUR_ID);
	memset(&D, 0, sizeof D);
	in_done = NULL;
	seen = R.n_pdu;
}

// ---- the client ----
static uint16_t ours;  // our CID of the browse's channel
static uint16_t tid;   // of the last request

static int browse(uint16_t h)
{
	int rc = bh_sdp_browse(&S, h, done, &D, g_now);
	rig_run();
	return rc;
}
// A browse whose channel is open.
static void asking(void)
{
	boot();
	rig_classic(CH);
	seen = R.n_pdu;
	CHECK(browse(CH) == 0);
	ours = peer_accepts(CH, 1024);
	CHECK(ours != 0);
}

// The next request on our channel, or NULL.
static const struct pdu *request(void)
{
	const struct pdu *p;
	while ((p = rig_next_pdu()))
		if (p->cid == PEER_CID)
			return p;
	return NULL;
}
// The next request asks for the records with this UUID, carrying this continuation state.
static bool asked(uint16_t uuid, const uint8_t *cont, size_t n_cont)
{
	const struct pdu *p = request();
	if (!p || p->len < 5 || p->data[0] != 0x06 || be16(p->data + 3) != p->len - 5)
		return false;
	tid = be16(p->data + 1);
	const uint16_t max = BH_L2CAP_MTU - 32;
	uint8_t want[64] = { 0x35, 3, 0x19, (uint8_t)(uuid >> 8), (uint8_t)uuid, (uint8_t)(max >> 8), (uint8_t)max,
			     // the service classes, and the Device ID attributes (Device ID 5)
			     0x35, 8, 0x09, 0x00, 0x01, 0x0A, 0x02, 0x00, 0x02, 0x05 };
	size_t n = 17;
	want[n++] = (uint8_t)n_cont;
	if (n_cont)
		memcpy(want + n, cont, n_cont);
	n += n_cont;
	return p->len == 5 + n && !memcmp(p->data + 5, want, n);
}
#define ASKED(uuid) asked(uuid, NULL, 0)

static void pdu_in(uint8_t id, uint16_t t, const void *params, size_t n)
{
	static uint8_t f[BH_L2CAP_MTU];
	f[0] = id;
	f[1] = (uint8_t)(t >> 8);
	f[2] = (uint8_t)t;
	f[3] = (uint8_t)(n >> 8);
	f[4] = (uint8_t)n;
	if (n)
		memcpy(f + 5, params, n);
	rig_frame(CH, ours, f, 5 + n, 0);
}
// A Service Search Attribute Response with these bytes of the attribute lists.
static void part(const void *bytes, size_t n, const uint8_t *cont, size_t n_cont)
{
	static uint8_t f[BH_L2CAP_MTU];
	f[0] = (uint8_t)(n >> 8);
	f[1] = (uint8_t)n;
	if (n)
		memcpy(f + 2, bytes, n);
	f[2 + n] = (uint8_t)n_cont;
	if (n_cont)
		memcpy(f + 3 + n, cont, n_cont);
	pdu_in(0x07, tid, f, 3 + n + n_cont);
}
// All of it, in as many parts as it takes.
static void answer(const struct el *e)
{
	size_t at = 0;
	while (e->n - at > 600) {
		const uint8_t cont[2] = { (uint8_t)(at >> 8), (uint8_t)at };
		part(e->d + at, 600, cont, 2);
		at += 600;
		const struct pdu *p = request();
		CHECK(p != NULL);
		if (!p)
			return;
		tid = be16(p->data + 1);
	}
	part(e->d + at, e->n - at, NULL, 0);
}

// One record with these service classes and, if `id`, the Device ID attributes.
static void record(struct el *e, const uint16_t *classes, size_t n, const struct bh_device_id *id, int primary)
{
	size_t r = el_seq(e);
	el_u16(e, 0x0001);
	size_t c = el_seq(e);
	for (size_t i = 0; i < n; i++)
		el_uuid16(e, classes[i]);
	el_end(e, c);
	if (id) {
		el_u16(e, 0x0201), el_u16(e, id->vendor);
		el_u16(e, 0x0202), el_u16(e, id->product);
		el_u16(e, 0x0203), el_u16(e, id->version);
		el_u16(e, 0x0204), el_byte(e, 0x28), el_byte(e, primary);
		el_u16(e, 0x0205), el_u16(e, id->source);
	}
	el_end(e, r);
}
static const struct bh_device_id THEIR_ID = { .source = 1, .vendor = 0x004C, .product = 0x200E, .version = 0x0100 };
static const uint16_t PNP[] = { 0x1200 };

static bool has16(uint16_t v)
{
	uint8_t u[16];
	bh_uuid16(u, v);
	for (unsigned i = 0; i < D.r.n_uuids; i++)
		if (!memcmp(D.r.uuids[i], u, 16))
			return true;
	return false;
}
static bool same_id(const struct bh_device_id *a)
{
	return D.r.has_id && D.r.id.source == a->source && D.r.id.vendor == a->vendor &&
	       D.r.id.product == a->product && D.r.id.version == a->version;
}
// A Disconnection Request for our channel was sent.
static bool closed_it(void)
{
	for (unsigned i = R.n_pdu > RIG_PDUS ? R.n_pdu - RIG_PDUS : 0; i < R.n_pdu; i++) {
		const struct pdu *p = &R.pdu[i % RIG_PDUS];
		if (p->cid == 1 && p->len == 8 && p->data[0] == 0x06 && rd16(p->data + 4) == PEER_CID &&
		    rd16(p->data + 6) == ours)
			return true;
	}
	return false;
}

static void client_browse(void)
{
	asking();
	CHECK(ASKED(0x1002));
	struct el e = { 0 };
	size_t top = el_seq(&e);
	const uint16_t a[] = { 0x110B, 0x110D }, b[] = { 0x111E, 0x110B }; // one twice
	record(&e, a, 2, NULL, 0);
	record(&e, b, 2, NULL, 0);
	record(&e, PNP, 1, &THEIR_ID, 1);
	el_end(&e, top);
	CHECK(D.n == 0);
	answer(&e);
	CHECK(D.n == 1 && D.err == 0 && D.arg == &D);
	CHECK(D.r.n_uuids == 4 && has16(0x110B) && has16(0x110D) && has16(0x111E) && has16(0x1200));
	CHECK(!D.r.cut && same_id(&THEIR_ID));
	CHECK(!D.r.name[0] && !D.r.has_appearance);
	CHECK(closed_it());
	CHECK(bh_sdp_next(&S) == UINT64_MAX);
	// what comes after is nothing to us
	answer(&e);
	rig_tick(60 * SEC);
	CHECK(D.n == 1);
}

// 16, 32 and 128 bit UUIDs (2.5.1), and every size form of an element (3.3).
static void client_uuid_sizes(void)
{
	asking();
	CHECK(ASKED(0x1002));
	const uint8_t lists[] = {
		0x37, 0, 0, 0, 44,                                            // 32 bit length
		0x36, 0, 41,                                                  // 16 bit
		0x09, 0x00, 0x01, 0x35, 36,                                   // 8 bit
		0x19, 0x11, 0x01,                                             //
		0x1A, 0x12, 0x34, 0x56, 0x78,                                 //
		0x1C, 1,    2,    3,    4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		0x1C, 0,    0,    0x11, 0x01, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5F, // 0x1101 again,
		0x9B, 0x34, 0xFB,                                             // written long
	};
	struct el e = { 0 };
	el_raw(&e, lists, sizeof lists);
	e.d[4] = (uint8_t)(e.n - 5);
	e.d[7] = (uint8_t)(e.n - 8);
	e.d[12] = (uint8_t)(e.n - 13);
	answer(&e);
	CHECK(ASKED(0x1200)); // no Device ID among them: asked for by itself
	part("\x35\x00", 2, NULL, 0);
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 3 && !D.r.has_id);
	CHECK(has16(0x1101));
	const uint8_t u32[16] = { 0x12, 0x34, 0x56, 0x78, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
	const uint8_t u128[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	CHECK(!memcmp(D.r.uuids[1], u32, 16) && !memcmp(D.r.uuids[2], u128, 16));
}

// 0, 1, BH_DEV_UUIDS and more services.
static void client_counts(void)
{
	const unsigned counts[] = { 1, BH_DEV_UUIDS, BH_DEV_UUIDS + 1, 3 * BH_DEV_UUIDS };
	for (unsigned k = 0; k < 4; k++) {
		asking();
		CHECK(ASKED(0x1002));
		struct el e = { 0 };
		size_t top = el_seq(&e);
		for (unsigned i = 0; i < counts[k]; i++) {
			const uint16_t c = (uint16_t)(0x2000 + i);
			record(&e, &c, 1, NULL, 0);
		}
		record(&e, NULL, 0, &THEIR_ID, 1); // Device ID attributes of no class: not one
		el_end(&e, top);
		answer(&e);
		CHECK(ASKED(0x1200));
		part("\x35\x00", 2, NULL, 0);
		CHECK(D.n == 1 && D.err == 0 && !D.r.has_id);
		CHECK(D.r.n_uuids == (counts[k] < BH_DEV_UUIDS ? counts[k] : BH_DEV_UUIDS));
		CHECK(D.r.cut == (counts[k] > BH_DEV_UUIDS));
		CHECK(has16(0x2000));
	}
	// none at all: asked again by L2CAP, which is in every protocol list
	asking();
	CHECK(ASKED(0x1002));
	part("\x35\x00", 2, NULL, 0);
	CHECK(D.n == 0);
	CHECK(ASKED(0x0100));
	part("\x35\x00", 2, NULL, 0);
	CHECK(ASKED(0x1200));
	part("\x35\x00", 2, NULL, 0);
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 0 && !D.r.has_id && !D.r.cut);
}

// The Device Identification record: the primary one, from a source we know.
static void client_device_id(void)
{
	const struct bh_device_id other = { .source = 2, .vendor = 7, .product = 8, .version = 9 };
	// asked for by itself when browsing did not show it
	asking();
	CHECK(ASKED(0x1002));
	struct el e = { 0 };
	size_t top = el_seq(&e);
	const uint16_t c = 0x1124;
	record(&e, &c, 1, &other, 1); // a HID record has attributes of the same numbers
	el_end(&e, top);
	answer(&e);
	CHECK(ASKED(0x1200));
	e.n = 0;
	top = el_seq(&e);
	record(&e, PNP, 1, &other, 0);
	record(&e, PNP, 1, &THEIR_ID, 1);
	record(&e, PNP, 1, &other, 0);
	el_end(&e, top);
	answer(&e);
	CHECK(D.n == 1 && D.err == 0 && same_id(&THEIR_ID) && has16(0x1124) && has16(0x1200));

	// with no primary record, the first; a record without its attributes is none
	asking();
	CHECK(ASKED(0x1002));
	e.n = 0;
	top = el_seq(&e);
	record(&e, PNP, 1, NULL, 0);
	record(&e, PNP, 1, &other, 0);
	record(&e, PNP, 1, &THEIR_ID, 0);
	el_end(&e, top);
	answer(&e);
	CHECK(D.n == 1 && same_id(&other));

	// a source the profile does not define; a vendor or product missing or mistyped
	for (int k = 0; k < 5; k++) {
		asking();
		CHECK(ASKED(0x1002));
		e.n = 0;
		top = el_seq(&e);
		size_t r = el_seq(&e);
		el_u16(&e, 0x0001);
		size_t s = el_seq(&e);
		el_uuid16(&e, 0x1200);
		el_end(&e, s);
		if (k != 1)
			el_u16(&e, 0x0201), el_u16(&e, 1);
		if (k != 2)
			el_u16(&e, 0x0202);
		if (k == 4)
			el_u32(&e, 2); // not 16 bits
		else if (k != 2)
			el_u16(&e, 2);
		el_u16(&e, 0x0205), el_u16(&e, k == 0 ? 0 : k == 3 ? 3 : 1);
		el_end(&e, r);
		el_end(&e, top);
		answer(&e);
		if (D.n == 0) { // it is not asked again: its record was seen
			CHECK(ASKED(0x1200));
			part("\x35\x00", 2, NULL, 0);
		}
		CHECK(D.n == 1 && D.err == 0 && !D.r.has_id);
	}

	// an error to the last question loses nothing
	asking();
	CHECK(ASKED(0x1002));
	e.n = 0;
	top = el_seq(&e);
	record(&e, &c, 1, NULL, 0);
	el_end(&e, top);
	answer(&e);
	CHECK(ASKED(0x1200));
	pdu_in(0x01, tid, "\x00\x03", 2);
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 1);
}

static void client_continuation(void)
{
	struct el e = { 0 };
	size_t top = el_seq(&e);
	const uint16_t c[] = { 0x1105, 0x1106 };
	record(&e, c, 2, NULL, 0);
	record(&e, PNP, 1, &THEIR_ID, 1);
	el_end(&e, top);
	// in small pieces, with states of every length; empty parts are allowed
	asking();
	CHECK(ASKED(0x1002));
	uint8_t cont[17] = { 0 };
	for (size_t i = 0, k = 0; i < e.n; i += 3, k++) {
		size_t n = 1 + k % 16, left = e.n - i;
		memset(cont, (int)k + 1, n);
		if (k % 5 == 0) {
			part(NULL, 0, cont, n);
			CHECK(asked(0x1002, cont, n));
			cont[0] ^= 0xFF;
		}
		part(e.d + i, left < 3 ? left : 3, left > 3 ? cont : NULL, left > 3 ? n : 0);
		if (left > 3)
			CHECK(asked(0x1002, cont, n));
	}
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 3 && same_id(&THEIR_ID));
	// for ever: stopped at BH_SDP_PARTS
	asking();
	CHECK(ASKED(0x1002));
	unsigned parts = 0;
	while (D.n == 0 && parts < 2 * BH_SDP_PARTS) {
		cont[0] = (uint8_t)parts;
		part("\x00", 1, cont, 1);
		parts++;
		const struct pdu *p = request();
		if (p)
			tid = be16(p->data + 1);
		else
			break;
	}
	CHECK(parts == BH_SDP_PARTS && D.n == 1 && D.err == -BH_E_PROTO);
	CHECK(closed_it());
	// just inside it
	asking();
	CHECK(ASKED(0x1002));
	for (unsigned i = 0; i + 1 < BH_SDP_PARTS; i++) {
		cont[0] = (uint8_t)i;
		part(i + 2 < BH_SDP_PARTS ? NULL : e.d, i + 2 < BH_SDP_PARTS ? 0 : e.n - 1, cont, 1);
		const struct pdu *p = request();
		CHECK(p != NULL);
		if (!p)
			return;
		tid = be16(p->data + 1);
	}
	part(e.d + e.n - 1, 1, NULL, 0);
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 3);
	// the same state twice with nothing new
	asking();
	CHECK(ASKED(0x1002));
	part(e.d, 3, (const uint8_t *)"ab", 2);
	CHECK(asked(0x1002, (const uint8_t *)"ab", 2));
	part(e.d + 3, 3, (const uint8_t *)"ab", 2); // new data: go on
	CHECK(asked(0x1002, (const uint8_t *)"ab", 2));
	part(NULL, 0, (const uint8_t *)"ac", 2); // another state: go on
	CHECK(asked(0x1002, (const uint8_t *)"ac", 2));
	part(NULL, 0, (const uint8_t *)"ac", 2);
	CHECK(D.n == 1 && D.err == -BH_E_PROTO && !request());
	// a state longer than 16 (4.3)
	asking();
	CHECK(ASKED(0x1002));
	memset(cont, 1, sizeof cont);
	part(e.d, 3, cont, 17);
	CHECK(D.n == 1 && D.err == -BH_E_PROTO);
	// more than we keep
	asking();
	CHECK(ASKED(0x1002));
	static uint8_t zeros[600];
	size_t got = 0;
	while (D.n == 0) {
		cont[0]++;
		part(zeros, sizeof zeros, cont, 1);
		got += sizeof zeros;
		const struct pdu *p = request();
		if (p)
			tid = be16(p->data + 1);
		else
			break;
	}
	CHECK(D.n == 1 && D.err == -BH_E_NOBUFS && got > BH_SDP_BYTES_MAX && got <= BH_SDP_BYTES_MAX + 600);
}

// One answer that must be refused; what was found by earlier questions stays.
static void refused(const void *lists, size_t n, int line)
{
	asking();
	CHECK(ASKED(0x1002));
	part(lists, n, NULL, 0);
	checks++;
	if (D.n != 1 || D.err != -BH_E_PROTO || D.r.n_uuids || D.r.has_id) {
		fails++;
		printf("FAIL %s:%d: not refused (n %d err %d)\n", __FILE__, line, D.n, D.err);
	}
}
#define REFUSED(...) \
	refused((const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }), __LINE__)

// A good record with one more attribute, whose value is these bytes: nothing reads it,
// so only its form can be wrong.
static void bad_value(const uint8_t *v, size_t n, int line)
{
	uint8_t b[64] = { 0x35, (uint8_t)(n + 5), 0x35, (uint8_t)(n + 3), 0x09, 0, 9 };
	memcpy(b + 7, v, n);
	refused(b, 7 + n, line);
}
#define VALUE(...) \
	bad_value((const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }), __LINE__)

// `depth` sequences inside one another around a UUID, in the place of a protocol list.
static void nested(struct el *e, unsigned depth)
{
	e->n = 0;
	size_t top = el_seq(e), r = el_seq(e);
	el_u16(e, 0x0001);
	size_t c = el_seq(e);
	el_uuid16(e, 0x1101);
	el_end(e, c);
	el_u16(e, 0x0004);
	size_t at[32];
	for (unsigned i = 2; i < depth; i++)
		at[i] = el_seq(e);
	el_uuid16(e, 0x0100);
	for (unsigned i = depth; i > 2; i--)
		el_end(e, at[i - 1]);
	el_end(e, r);
	el_end(e, top);
}

static void client_elements(void)
{
	struct el e = { 0 };
	for (unsigned depth = 3; depth <= BH_SDP_DEPTH + 2; depth++) {
		asking();
		CHECK(ASKED(0x1002));
		nested(&e, depth);
		answer(&e);
		if (depth <= BH_SDP_DEPTH) {
			CHECK(ASKED(0x1200));
			part("\x35\x00", 2, NULL, 0);
			CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 1);
		} else {
			CHECK(D.n == 1 && D.err == -BH_E_PROTO);
		}
	}
	// not a sequence at the top, or more after it
	REFUSED(0x09, 0, 1);
	REFUSED(0x35, 0, 0);
	REFUSED(0x3D, 0); // an alternative is not a sequence
	// an element of the top sequence that is not a list
	REFUSED(0x35, 3, 0x09, 0, 1);
	// a length beyond the answer, beyond its parent, beyond 32 bits of it
	REFUSED(0x35, 1);
	REFUSED(0x35, 2, 0x35, 1, 0);
	REFUSED(0x35, 4, 0x35, 2, 0x35, 1);
	REFUSED(0x37, 0xFF, 0xFF, 0xFF, 0xFF);
	REFUSED(0x35, 5, 0x37, 0xFF, 0xFF, 0xFF, 0xFC);
	// a header cut short
	REFUSED(0x35);
	REFUSED(0x36, 0);
	REFUSED(0x35, 1, 0x35);
	REFUSED(0x35, 2, 0x36, 0);
	// a size that its type does not have (Table 3.1), and reserved types
	REFUSED(0x35, 3, 0x35, 1, 0x01);          // nil with a size
	REFUSED(0x35, 5, 0x35, 3, 0x1B, 0, 0);    // a UUID of 8
	REFUSED(0x35, 4, 0x35, 2, 0x18, 0);       // a UUID of 1
	REFUSED(0x35, 5, 0x35, 3, 0x22, 'a', 'b'); // text with a fixed size
	REFUSED(0x35, 5, 0x35, 3, 0x29, 0, 1);    // a boolean of 2
	REFUSED(0x35, 4, 0x35, 2, 0x30, 0);       // a sequence with a fixed size
	REFUSED(0x35, 4, 0x35, 2, 0x48, 0);       // type 9
	REFUSED(0x35, 4, 0x35, 2, 0xF8, 0);       // type 31
	// an attribute list that is not pairs of a 16 bit ID and a value
	REFUSED(0x35, 5, 0x35, 3, 0x09, 0, 1);
	REFUSED(0x35, 6, 0x35, 4, 0x08, 1, 0x08, 2);
	REFUSED(0x35, 9, 0x35, 7, 0x0A, 0, 0, 0, 1, 0x08, 2);
	// service classes that are not a sequence of UUIDs
	REFUSED(0x35, 7, 0x35, 5, 0x09, 0, 1, 0x08, 2);
	REFUSED(0x35, 9, 0x35, 7, 0x09, 0, 1, 0x35, 2, 0x08, 2);
	// a good record first does not make a bad one acceptable
	REFUSED(0x35, 14, 0x35, 8, 0x09, 0, 1, 0x35, 3, 0x19, 0x11, 0x01, 0x35, 2, 0x35, 1);
	// in a value nobody reads, and in places where only its kind is wrong
	VALUE(0x01);                   // nil with a size
	VALUE(0x0D, 0);                // an integer of variable length
	VALUE(0x1B, 0, 0, 0, 0, 0, 0, 0, 0);
	VALUE(0x29, 0, 0);
	VALUE(0x20, 'a');              // text of fixed size
	VALUE(0x48, 0);                // type 9
	VALUE(0x36, 0);                // a header cut short, whose length reads as 0
	REFUSED(0x35, 2, 0x3D, 0);     // a list that is an alternative
	REFUSED(0x35, 7, 0x35, 5, 0x11, 0, 9, 0x08, 1); // a signed attribute ID
	// every truncation of a good answer
	nested(&e, 5);
	for (size_t n = 0; n < e.n; n++)
		refused(e.d, n, __LINE__);
}

// The response around the lists (4.2, 4.7.2).
static void client_pdus(void)
{
	static const uint8_t good[] = { 0, 2, 0x35, 0, 0 };
	// another transaction's, and what is too short to tell: ignored
	asking();
	CHECK(ASKED(0x1002));
	pdu_in(0x07, (uint16_t)(tid + 1), good, sizeof good);
	pdu_in(0x07, (uint16_t)(tid - 1), good, sizeof good);
	rig_frame(CH, ours, (const uint8_t *)"\x07\x7F\x7F\x00", 4, 0);
	rig_frame(CH, ours, NULL, 0, 0);
	CHECK(D.n == 0 && !request());
	pdu_in(0x07, tid, good, sizeof good);
	CHECK(ASKED(0x0100));
	// transaction 0 is one like any other, and one byte cannot name it (what is not
	// there reads as 0 from a buffer L2CAP has wiped)
	boot();
	rig_classic(CH);
	seen = R.n_pdu;
	S.tid = 0xFFFF;
	CHECK(browse(CH) == 0);
	ours = peer_accepts(CH, 1024);
	CHECK(ASKED(0x1002) && tid == 0);
	for (size_t n = 1; n < 3; n++) {
		rig_frame(CH, ours, (const uint8_t *)"\x07\x00", n, 0);
		CHECK(D.n == 0 && !request());
	}
	struct {
		uint8_t id;
		const char *p;
		size_t n;
		int err;
	} bad[] = {
		{ 0x01, "\x00\x06", 2, -BH_E_IO },    // SDP_ERROR_RSP
		{ 0x03, "\x00\x02\x35\x00\x00", 5, -BH_E_PROTO }, // not what we asked
		{ 0x06, "\x00\x02\x35\x00\x00", 5, -BH_E_PROTO },
		{ 0x07, "", 0, -BH_E_PROTO },
		{ 0x07, "\x00", 1, -BH_E_PROTO },
		{ 0x07, "\x00\x02", 2, -BH_E_PROTO },
		{ 0x07, "\x00\x02\x35\x00", 4, -BH_E_PROTO },
		{ 0x07, "\x00\x04\x35\x00\x00", 5, -BH_E_PROTO },
		{ 0x07, "\xFF\xFF\x35\x00\x00", 5, -BH_E_PROTO },
		{ 0x07, "\x00\x02\x35\x00\x01", 5, -BH_E_PROTO }, // a state cut short
		{ 0x07, "\x00\x02\x35\x00\x00\x00", 6, -BH_E_PROTO }, // more after it
	};
	for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
		asking();
		CHECK(ASKED(0x1002));
		pdu_in(bad[i].id, tid, bad[i].p, bad[i].n);
		CHECK(D.n == 1 && D.err == bad[i].err);
		CHECK(closed_it());
	}
	// a ParameterLength that is not the PDU's
	for (int d = -1; d <= 1; d += 2) {
		asking();
		CHECK(ASKED(0x1002));
		uint8_t f[10] = { 7, (uint8_t)(tid >> 8), (uint8_t)tid, 0, (uint8_t)(5 + d), 0, 2, 0x35, 0, 0 };
		rig_frame(CH, ours, f, sizeof f, 0);
		CHECK(D.n == 1 && D.err == -BH_E_PROTO);
	}
}

static void again_from_done(void)
{
	in_done = NULL;
	CHECK(bh_sdp_browse(&S, CH, done, &D, g_now) == 0);
}

static void client_channel(void)
{
	// one browse of a link at a time; another link has its own
	boot();
	rig_classic(CH);
	rig_classic(CH2);
	CHECK(bh_sdp_browse(&S, 0x99, done, NULL, g_now) == -BH_E_NOENT);
	rig_le(3, true);
	CHECK(bh_sdp_browse(&S, 3, done, NULL, g_now) == -BH_E_INVAL);
	seen = R.n_pdu;
	CHECK(browse(CH) == 0);
	CHECK(browse(CH) == -BH_E_AGAIN);
	CHECK(browse(CH2) == 0);
	CHECK(D.n == 0);
	rig_unlink(CH);
	CHECK(D.n == 1 && D.err == -BH_E_PIPE && D.r.n_uuids == 0);
	rig_unlink(CH2);
	CHECK(D.n == 2);

	// the link goes while we ask: what was found stays
	asking();
	CHECK(ASKED(0x1002));
	struct el e = { 0 };
	size_t top = el_seq(&e);
	const uint16_t c = 0x1108;
	record(&e, &c, 1, NULL, 0);
	el_end(&e, top);
	answer(&e);
	CHECK(ASKED(0x1200));
	rig_unlink(CH);
	CHECK(D.n == 1 && D.err == -BH_E_PIPE && D.r.n_uuids == 1);

	// no SDP there
	boot();
	rig_classic(CH);
	seen = R.n_pdu;
	CHECK(browse(CH) == 0);
	uint8_t ident;
	const uint8_t *d = rig_find_sig(0x02, &ident);
	CHECK(d != NULL);
	if (!d)
		return;
	const uint8_t rsp[8] = { 0, 0, d[2], d[3], 2, 0, 0, 0 }; // PSM not supported
	rig_sig(CH, 0x03, ident, rsp, sizeof rsp);
	CHECK(D.n == 1 && D.err == -BH_E_NOENT);

	// no answer within BH_SDP_TIMEOUT_NS, whether the channel opened or not
	for (int open = 0; open < 2; open++) {
		boot();
		rig_classic(CH);
		seen = R.n_pdu;
		uint64_t start = g_now;
		CHECK(browse(CH) == 0);
		if (open) {
			ours = peer_accepts(CH, 1024);
			CHECK(ours && ASKED(0x1002));
		}
		CHECK(bh_sdp_next(&S) == start + BH_SDP_TIMEOUT_NS);
		rig_tick(BH_SDP_TIMEOUT_NS - 1);
		bh_sdp_tick(&S, g_now);
		CHECK(D.n == 0);
		g_now += 1;
		bh_sdp_tick(&S, g_now);
		rig_run();
		CHECK(D.n == 1 && D.err == -BH_E_TIMEDOUT);
		CHECK(bh_sdp_next(&S) == UINT64_MAX);
	}

	// the other side closes the channel
	asking();
	CHECK(ASKED(0x1002));
	const uint8_t disc[4] = { (uint8_t)ours, (uint8_t)(ours >> 8), PEER_CID, 0 };
	rig_sig(CH, 0x06, 3, disc, 4);
	CHECK(D.n == 1 && D.err == -BH_E_PIPE);

	// done() may start the next browse
	asking();
	CHECK(ASKED(0x1002));
	in_done = again_from_done;
	pdu_in(0x01, tid, "\x00\x03", 2);
	CHECK(D.n == 1 && D.err == -BH_E_IO);
	// the old channel's Disconnection Request is answered first
	uint8_t did;
	const uint8_t *q = rig_find_sig(0x06, &did);
	CHECK(q != NULL);
	if (q)
		rig_sig(CH, 0x07, did, q, 4);
	CHECK(peer_accepts(CH, 1024) != 0);

	// as many browses as there are links, each with done() starting another
	boot();
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		rig_classic((uint16_t)(0x20 + i));
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		CHECK(bh_sdp_browse(&S, (uint16_t)(0x20 + i), done, NULL, g_now) == 0);

	// the transport breaks under the first send, and takes the link: done() comes, later
	boot();
	rig_classic(CH);
	R.break_acl = true;
	int rc = bh_sdp_browse(&S, CH, done, NULL, g_now);
	CHECK(D.n == 0);
	if (rc == 0) {
		bh_sdp_tick(&S, g_now);
		CHECK(D.n == 1 && D.err == -BH_E_PIPE);
	}
}

// A browse after a long quiet time has its full time, and so has its channel.
static void client_idle(void)
{
	boot();
	rig_classic(CH);
	g_now += 1000 * SEC;
	seen = R.n_pdu;
	CHECK(browse(CH) == 0);
	CHECK(bh_sdp_next(&S) == g_now + BH_SDP_TIMEOUT_NS);
	rig_tick(SEC);
	bh_sdp_tick(&S, g_now);
	CHECK(D.n == 0);
	ours = peer_accepts(CH, 1024);
	CHECK(ours && ASKED(0x1002));
}

// No room to send the request: it goes when there is.
static void client_blocked(void)
{
	boot();
	rig_classic(CH);
	seen = R.n_pdu;
	CHECK(browse(CH) == 0);
	R.stall = true;
	// fill what the controller will take
	uint8_t junk[100] = { 0 };
	int full = 0;
	ours = 0;
	uint8_t ident;
	const uint8_t *d = rig_find_sig(0x02, &ident);
	CHECK(d != NULL);
	if (!d)
		return;
	ours = rd16(d + 2);
	const uint8_t rsp[8] = { PEER_CID, 0, (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0, 0, 0 };
	rig_sig(CH, 0x03, ident, rsp, sizeof rsp);
	while (bh_hci_acl_send(&H, CH, junk, sizeof junk) == 0 && full < 500)
		full++;
	CHECK(full > 0 && full < 500);
	const uint8_t req[4] = { (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0 };
	rig_sig(CH, 0x04, 30, req, sizeof req);
	const uint8_t crsp[6] = { (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0, 0, 0 };
	const struct pdu *p;
	R.stall = false;
	rig_run();
	seen = 0;
	// find our Configure Request among what went out
	uint8_t conf_ident = 0;
	while ((p = rig_next_pdu()))
		if (p->cid == 1 && p->data[0] == 0x04)
			conf_ident = p->data[1];
	CHECK(conf_ident != 0);
	R.stall = true;
	while (bh_hci_acl_send(&H, CH, junk, sizeof junk) == 0)
		;
	rig_sig(CH, 0x05, conf_ident, crsp, sizeof crsp); // open, and no room
	CHECK(D.n == 0);
	R.stall = false;
	seen = R.n_pdu;
	rig_run();
	CHECK(ASKED(0x1002));
}

// ---- the server ----
static uint16_t srv; // our CID of the peer's channel

static void serving(uint16_t mtu)
{
	boot();
	rig_classic(CH);
	// nothing of ours but what we write may go out
	for (unsigned i = 0; i < BH_SDP_CHANNELS; i++)
		memset(S.peer[i].answer, 0xA5, sizeof S.peer[i].answer);
	srv = peer_opens(CH, PEER_CID, mtu);
	CHECK(srv != 0);
	for (unsigned i = 0; i < BH_SDP_CHANNELS; i++)
		memset(S.peer[i].answer, 0xA5, sizeof S.peer[i].answer);
	seen = R.n_pdu;
}

static uint8_t got[BH_L2CAP_MTU]; // the parameters of the last response
static size_t n_got;
static uint16_t next_tid = 0x1234;

// Sends a request and takes the response: its PDU ID, or 0 if there is none.
static uint8_t ask(uint8_t id, const void *params, size_t n)
{
	uint8_t f[256] = { id, (uint8_t)(next_tid >> 8), (uint8_t)next_tid, (uint8_t)(n >> 8), (uint8_t)n };
	if (n)
		memcpy(f + 5, params, n);
	seen = R.n_pdu;
	rig_frame(CH, srv, f, 5 + n, 0);
	const struct pdu *p = request();
	n_got = 0;
	if (!p || p->len < 5 || be16(p->data + 1) != next_tid || be16(p->data + 3) != p->len - 5 || request())
		return 0;
	next_tid++;
	n_got = (size_t)p->len - 5;
	memcpy(got, p->data + 5, n_got);
	return p->data[0];
}
static bool error(uint8_t id, const void *params, size_t n, uint16_t code)
{
	return ask(id, params, n) == 0x01 && n_got == 2 && be16(got) == code;
}
#define BYTES(...) (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ })
static bool got_is(const void *want, size_t n) { return n_got == n && !memcmp(got, want, n); }

// Our two records, as the answer to a question for the whole of them (attributes
// 0x0000 to 0xFFFF).
#define SDP_RECORD /* 5.2 */                                                                      \
	0x35, 40, 0x09, 0, 0, 0x0A, 0, 0, 0, 0,   /* handle 0 */                                   \
		0x09, 0, 1, 0x35, 3, 0x19, 0x10, 0x00, /* ServiceDiscoveryServer */                 \
		0x09, 0, 5, 0x35, 3, 0x19, 0x10, 0x02, /* public browse group */                    \
		0x09, 2, 0, 0x35, 3, 0x09, 0x01, 0x00, /* version 1.0 */                            \
		0x09, 2, 1, 0x0A, 0, 0, 0, 0           /* database state */
#define DI_RECORD                                                                                  \
	0x35, 59, 0x09, 0, 0, 0x0A, 0, 1, 0, 0,   /* handle */                                     \
		0x09, 0, 1, 0x35, 3, 0x19, 0x12, 0x00, /* PnPInformation */                         \
		0x09, 0, 5, 0x35, 3, 0x19, 0x10, 0x02, /* public browse group */                    \
		0x09, 2, 0, 0x09, 0x01, 0x03,          /* Device ID Profile 1.3 */                  \
		0x09, 2, 1, 0x09, 0x12, 0x34,          /* vendor */                                 \
		0x09, 2, 2, 0x09, 0xAB, 0xCD,          /* product */                                \
		0x09, 2, 3, 0x09, 0x02, 0x13,          /* version */                                \
		0x09, 2, 4, 0x28, 1,                   /* primary */                                \
		0x09, 2, 5, 0x09, 0, 2                 /* vendor source */

#define ALL 0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF // every attribute

static void server_answers(void)
{
	serving(1024);
	// Service Search (4.5): the public browse group holds both
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 2, 0, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0)));
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 1, 0)) == 0x03); // one at most
	CHECK(got_is(BYTES(0, 1, 0, 1, 0, 0, 0, 0, 0)));
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x12, 0x00, 0xFF, 0xFF, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 1, 0, 1, 0, 1, 0, 0, 0)));
	// every UUID of the pattern must be in the record (2.5.2), in any size
	CHECK(ask(0x02, BYTES(0x35, 8, 0x1A, 0, 0, 0x12, 0x00, 0x19, 0x10, 0x02, 0, 5, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 1, 0, 1, 0, 1, 0, 0, 0)));
	CHECK(ask(0x02, BYTES(0x35, 17, 0x1C, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
			      0, 5, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 1, 0, 1, 0, 0, 0, 0, 0)));
	CHECK(ask(0x02, BYTES(0x35, 6, 0x19, 0x12, 0x00, 0x19, 0x10, 0x00, 0, 5, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 0, 0, 0, 0)));
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x01, 0x00, 0, 5, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 0, 0, 0, 0)));
	// Service Attribute (4.6)
	CHECK(ask(0x04, BYTES(0, 0, 0, 0, 0xFF, 0xFF, ALL, 0)) == 0x05);
	CHECK(got_is(BYTES(0, 42, SDP_RECORD, 0)));
	CHECK(ask(0x04, BYTES(0, 1, 0, 0, 0xFF, 0xFF, ALL, 0)) == 0x05);
	CHECK(got_is(BYTES(0, 61, DI_RECORD, 0)));
	CHECK(ask(0x04, BYTES(0, 1, 0, 0, 0xFF, 0xFF, 0x35, 11, 0x09, 0, 1, 0x0A, 2, 1, 2, 2, 0x09, 9, 9, 0)) == 0x05);
	CHECK(got_is(BYTES(0, 22, 0x35, 20, 0x09, 0, 1, 0x35, 3, 0x19, 0x12, 0x00, 0x09, 2, 1, 0x09, 0x12, 0x34,
			   0x09, 2, 2, 0x09, 0xAB, 0xCD, 0)));
	CHECK(ask(0x04, BYTES(0, 1, 0, 0, 0xFF, 0xFF, 0x35, 3, 0x09, 9, 9, 0)) == 0x05);
	CHECK(got_is(BYTES(0, 2, 0x35, 0, 0)));
	// Service Search Attribute (4.7): what our own client asks
	CHECK(ask(0x06, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0xFF, 0xFF, ALL, 0)) == 0x07);
	CHECK(got_is(BYTES(0, 105, 0x35, 103, SDP_RECORD, DI_RECORD, 0)));
	CHECK(ask(0x06, BYTES(0x35, 3, 0x19, 0x10, 0x00, 0xFF, 0xFF, 0x35, 3, 0x09, 0, 1, 0)) == 0x07);
	CHECK(got_is(BYTES(0, 12, 0x35, 10, 0x35, 8, 0x09, 0, 1, 0x35, 3, 0x19, 0x10, 0x00, 0)));
	CHECK(ask(0x06, BYTES(0x35, 3, 0x19, 0x11, 0x01, 0xFF, 0xFF, ALL, 0)) == 0x07);
	CHECK(got_is(BYTES(0, 2, 0x35, 0, 0)));

	// without an identification there is one record
	rig_boot();
	bh_sdp_init(&S, &C, NULL);
	rig_classic(CH);
	srv = peer_opens(CH, PEER_CID, 1024);
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0)) == 0x03);
	CHECK(got_is(BYTES(0, 1, 0, 1, 0, 0, 0, 0, 0)));
	CHECK(error(0x04, BYTES(0, 1, 0, 0, 0xFF, 0xFF, ALL, 0), 0x0002));
}

// The whole answer through its continuation states, each response no longer than the
// requester allows.
static size_t whole(uint8_t id, const uint8_t *params, size_t n, size_t max, uint16_t mtu, uint8_t *out,
		    unsigned *responses)
{
	uint8_t req[128], cont[17] = { 0 };
	size_t total = 0;
	*responses = 0;
	do {
		memcpy(req, params, n - 1);
		memcpy(req + n - 1, cont, 1u + cont[0]);
		if (ask(id, req, n + cont[0]) != id + 1 || n_got < 3)
			return 0;
		size_t count = be16(got);
		if (count > max || count == 0 || n_got < 3 + count || n_got != 3 + count + got[2 + count] ||
		    got[2 + count] > 16 || 5 + n_got > mtu)
			return 0;
		memcpy(out + total, got + 2, count);
		total += count;
		memcpy(cont, got + 2 + count, 1u + got[2 + count]);
		++*responses;
	} while (cont[0] && *responses < 200);
	return total;
}

static void server_continuation(void)
{
	static const uint8_t want[] = { 0x35, 103, SDP_RECORD, DI_RECORD };
	const uint16_t maxes[] = { 7, 8, 40, 104, 105, 106 };
	uint8_t out[512];
	unsigned n;
	for (unsigned i = 0; i < 6; i++) {
		serving(1024);
		const uint8_t p[] = { 0x35, 3, 0x19, 0x10, 0x02, (uint8_t)(maxes[i] >> 8), (uint8_t)maxes[i], ALL, 0 };
		size_t len = whole(0x06, p, sizeof p, maxes[i], 1024, out, &n);
		CHECK(len == sizeof want && !memcmp(out, want, len));
		CHECK(n == (sizeof want + maxes[i] - 1) / maxes[i]);
	}
	// our answer keeps to the peer's MTU
	serving(48);
	const uint8_t p[] = { 0x35, 3, 0x19, 0x10, 0x02, 0xFF, 0xFF, ALL, 0 };
	size_t len = whole(0x06, p, sizeof p, 48, 48, out, &n);
	CHECK(len == sizeof want && !memcmp(out, want, len) && n > 2);
	const uint8_t a[] = { 0, 1, 0, 0, 0, 7, ALL, 0 };
	len = whole(0x04, a, sizeof a, 7, 48, out, &n);
	CHECK(len == 61 && !memcmp(out, want + sizeof want - 61, 61) && n == 9);

	// a state we did not give out, or gave for another request (4.3, 4.4.1)
	serving(1024);
#define FIRST 0x35, 3, 0x19, 0x10, 0x02, 0, 20, ALL
	CHECK(ask(0x06, BYTES(FIRST, 0)) == 0x07);
	CHECK(n_got >= 23 && got[22] > 0 && got[22] <= 16);
	uint8_t state[17];
	memcpy(state, got + 22, 1u + got[22]);
	uint8_t req[64];
	const uint8_t first[] = { FIRST };
	memcpy(req, first, sizeof first);
	memcpy(req + sizeof first, state, 1u + state[0]);
	size_t rn = sizeof first + 1 + state[0];
	uint8_t bad[64];
	for (size_t i = sizeof first + 1; i < rn; i++) {
		memcpy(bad, req, rn);
		bad[i] ^= 1;
		CHECK(error(0x06, bad, rn, 0x0005));
	}
	memcpy(bad, req, rn);
	bad[4] = 0x00; // another pattern
	CHECK(error(0x06, bad, rn, 0x0005));
	memcpy(bad, req, rn);
	bad[13] = 0xFE; // other attributes
	CHECK(error(0x06, bad, rn, 0x0005));
	// shorter, longer than 16, another PDU
	memcpy(bad, req, rn);
	bad[sizeof first] = (uint8_t)(state[0] - 1);
	CHECK(error(0x06, bad, rn - 1, 0x0005));
	memcpy(bad, req, rn);
	bad[sizeof first] = (uint8_t)(state[0] + 1);
	bad[rn] = 0;
	CHECK(error(0x06, bad, rn + 1, 0x0005));
	memcpy(bad, req, rn);
	memset(bad + sizeof first, 0, 20);
	bad[sizeof first] = 17;
	CHECK(error(0x06, bad, sizeof first + 18, 0x0005));
	uint8_t attr[64] = { 0, 1, 0, 0, 0, 20, ALL };
	memcpy(attr + 13, state, 1u + state[0]);
	CHECK(error(0x04, attr, 13 + 1u + state[0], 0x0005));
	uint8_t search[64] = { 0x35, 3, 0x19, 0x10, 0x02, 0, 10 };
	memcpy(search + 7, state, 1u + state[0]);
	CHECK(error(0x02, search, 7 + 1u + state[0], 0x0005));
	// the right one still works, twice, with another maximum
	CHECK(ask(0x06, req, rn) == 0x07);
	uint8_t once[64];
	size_t n_once = n_got;
	memcpy(once, got, n_got);
	// and the state before it is spent
	CHECK(ask(0x06, BYTES(FIRST, 0)) == 0x07);
	CHECK(ask(0x06, req, rn) == 0x07 && got_is(once, n_once));
	CHECK(ask(0x06, BYTES(FIRST, 0)) == 0x07);
	req[6] = 30;
	CHECK(ask(0x06, req, rn) == 0x07 && be16(got) == 30);
	// another channel does not have it
	srv = peer_opens(CH, PEER_CID + 1, 1024);
	CHECK(srv != 0);
	uint8_t f[64] = { 0x06, 0, 1, 0, (uint8_t)rn };
	memcpy(f + 5, req, rn);
	seen = R.n_pdu;
	rig_frame(CH, srv, f, 5 + rn, 0);
	const struct pdu *pd = rig_next_pdu();
	CHECK(pd && pd->len == 7 && pd->data[0] == 0x01 && be16(pd->data + 5) == 0x0005);
}

static void server_errors(void)
{
	serving(1024);
	// no such record (4.6.1)
	CHECK(error(0x04, BYTES(0, 0, 0, 1, 0, 7, ALL, 0), 0x0002));
	CHECK(error(0x04, BYTES(0, 2, 0, 0, 0, 7, ALL, 0), 0x0002));
	CHECK(error(0x04, BYTES(0xFF, 0xFF, 0xFF, 0xFF, 0, 7, ALL, 0), 0x0002));
	// request syntax: a PDU a server does not take
	CHECK(error(0x07, BYTES(0), 0x0003));
	CHECK(error(0x03, BYTES(0), 0x0003));
	CHECK(error(0x00, BYTES(0), 0x0003));
	CHECK(error(0x55, BYTES(0), 0x0003));
	// an error is not answered
	CHECK(ask(0x01, BYTES(0, 3)) == 0 && ask(0x01, BYTES(0)) == 0);
	// patterns: a sequence of 1 to 12 UUIDs
	CHECK(error(0x02, BYTES(0x35, 0, 0, 10, 0), 0x0003));
	CHECK(error(0x02, BYTES(0x19, 0x10, 0x02, 0, 10, 0), 0x0003));
	CHECK(error(0x02, BYTES(0x35, 3, 0x09, 0x10, 0x02, 0, 10, 0), 0x0003));
	CHECK(error(0x02, BYTES(0x35, 5, 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0), 0x0003));
	uint8_t many[64] = { 0x35, 39 };
	for (unsigned i = 0; i < 13; i++)
		memcpy(many + 2 + 3 * i, "\x19\x10\x02", 3);
	memcpy(many + 41, "\x00\x0A\x00", 3);
	CHECK(error(0x02, many, 44, 0x0003));
	many[1] = 36;
	memmove(many + 38, many + 41, 3);
	CHECK(ask(0x02, many, 41) == 0x03);
	// counts below their ranges
	CHECK(error(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 0, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 6, ALL, 0), 0x0003));
	CHECK(error(0x06, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 6, ALL, 0), 0x0003));
	// attribute ID lists: 16 bit IDs and 32 bit ranges, ascending, no duplicates
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 0, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x09, 0, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 2, 0x08, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 6, 0x09, 0, 2, 0x09, 0, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 6, 0x09, 0, 2, 0x09, 0, 2, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 5, 0x0A, 0, 2, 0, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 8, 0x0A, 0, 1, 0, 5, 0x09, 0, 5, 0), 0x0003));
	CHECK(error(0x06, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 99, 0x35, 2, 0x35, 0, 0), 0x0003));
	// elements that do not fit are a wrong size (4.4.1)
	CHECK(error(0x02, BYTES(0x35, 9, 0x19, 0x10, 0x02, 0, 10, 0), 0x0003));
	CHECK(error(0x02, BYTES(0x35, 3, 0x19, 0x10), 0x0003));
	// of a kind that is only wrong there
	CHECK(error(0x02, BYTES(0x3D, 3, 0x19, 0x10, 0x02, 0, 10, 0), 0x0003));
	CHECK(error(0x02, BYTES(0x35, 4, 0x19, 0x10, 0x02, 0x19, 0, 10, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x3D, 3, 0x09, 0, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 4, 0x09, 0, 1, 0x09, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 3, 0x11, 0, 1, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 2, 0x08, 5, 0), 0x0003));
	CHECK(error(0x04, BYTES(0, 0, 0, 0, 0, 99, 0x35, 9, 0x0B, 0, 1, 0, 5, 0, 0, 0, 0, 0), 0x0003));
	// a continuation state longer than any (4.3), with or without its bytes
	CHECK(error(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 10, 200), 0x0005));
	// a PDU a server does not take, with the parameters of one it does
	CHECK(error(0x07, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 99, ALL, 0), 0x0003));
	CHECK(error(0x55, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 99, ALL, 0), 0x0003));
	// cut short between two fields: the size
	const struct {
		uint8_t id;
		size_t n;
	} cut[] = { { 0x02, 0 }, { 0x02, 5 }, { 0x02, 6 }, { 0x02, 7 }, { 0x04, 2 }, { 0x04, 4 }, { 0x04, 5 },
		    { 0x04, 6 }, { 0x04, 13 }, { 0x06, 0 }, { 0x06, 5 }, { 0x06, 6 }, { 0x06, 7 }, { 0x06, 14 } };
	static const uint8_t whole_of[3][15] = { { 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 },
						 { 0, 0, 0, 0, 0, 99, ALL, 0 },
						 { 0x35, 3, 0x19, 0x10, 0x02, 0, 99, ALL, 0 } };
	for (unsigned i = 0; i < sizeof cut / sizeof *cut; i++)
		CHECK(error(cut[i].id, whole_of[cut[i].id / 2 - 1], cut[i].n, 0x0004));
	// a PDU cut short, or with more than the request has: every length of each
	const struct {
		uint8_t id;
		uint8_t p[24];
		size_t n;
	} good[] = {
		{ 0x02, { 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 }, 8 },
		{ 0x04, { 0, 0, 0, 0, 0, 99, ALL, 0 }, 14 },
		{ 0x06, { 0x35, 3, 0x19, 0x10, 0x02, 0, 99, ALL, 0 }, 15 },
	};
	for (unsigned i = 0; i < 3; i++) {
		for (size_t n = 0; n < good[i].n; n++) {
			uint8_t id = ask(good[i].id, good[i].p, n);
			CHECK(id == 0x01 && n_got == 2 && (be16(got) == 0x0003 || be16(got) == 0x0004));
		}
		uint8_t more[32] = { 0 };
		memcpy(more, good[i].p, good[i].n);
		CHECK(error(good[i].id, more, good[i].n + 1, 0x0004));
	}
	// a ParameterLength that is not the PDU's
	for (int d = -1; d <= 1; d += 2) {
		uint8_t f[32] = { 0x02, 0x55, 0x66, 0, (uint8_t)(8 + d), 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 };
		seen = R.n_pdu;
		rig_frame(CH, srv, f, 13, 0);
		const struct pdu *p = request();
		CHECK(p && p->len == 7 && !memcmp(p->data, "\x01\x55\x66\x00\x02\x00\x04", 7));
	}
	// headers too short to have a transaction ID are ignored, longer ones are not
	seen = R.n_pdu;
	rig_frame(CH, srv, NULL, 0, 0);
	rig_frame(CH, srv, (const uint8_t *)"\x02\x00", 2, 0);
	CHECK(!request());
	seen = R.n_pdu;
	rig_frame(CH, srv, (const uint8_t *)"\x02\x00\x07", 3, 0);
	const struct pdu *p = request();
	CHECK(p && !memcmp(p->data, "\x01\x00\x07\x00\x02\x00\x04", 7));
}

// No room to answer: the answer waits, and goes once.
static void server_blocked(void)
{
	serving(1024);
	R.stall = true;
	uint8_t junk[100] = { 0 };
	while (bh_hci_acl_send(&H, CH, junk, sizeof junk) == 0)
		;
	const uint8_t f[] = { 0x02, 0, 5, 0, 8, 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 };
	seen = R.n_pdu;
	rig_frame(CH, srv, f, sizeof f, 0);
	CHECK(!request());
	// a second request before the first is answered is not one we take
	const uint8_t g[] = { 0x02, 0, 6, 0, 8, 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 };
	rig_frame(CH, srv, g, sizeof g, 0);
	R.stall = false;
	rig_run();
	unsigned n = 0;
	const struct pdu *p;
	while ((p = request()))
		n += p->len == 18 && p->data[0] == 0x03 && p->data[2] == 5;
	CHECK(n == 1);
}

// More channels than we have places for are closed.
static void server_channels(void)
{
	boot();
	unsigned opened = 0, refused_ = 0;
	for (unsigned li = 0; li < BH_CONN_MAX && opened + refused_ <= BH_SDP_CHANNELS; li++) {
		uint16_t h = (uint16_t)(0x20 + li);
		rig_classic(h);
		for (unsigned k = 0; k < BH_CHANNELS_PER_LINK && opened + refused_ <= BH_SDP_CHANNELS; k++) {
			srv = peer_opens(h, (uint16_t)(0x60 + k), 1024);
			CHECK(srv != 0);
			uint8_t ident;
			if (rig_find_sig(0x06, &ident))
				refused_++;
			else
				opened++;
		}
	}
	CHECK(opened == BH_SDP_CHANNELS && refused_ == 1);
	// a link that goes gives its places back
	rig_unlink(0x20);
	rig_classic(CH);
	srv = peer_opens(CH, PEER_CID, 1024);
	seen = R.n_pdu;
	CHECK(ask(0x02, BYTES(0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0)) == 0x03);
}

int main(void)
{
	client_browse();
	client_uuid_sizes();
	client_counts();
	client_device_id();
	client_continuation();
	client_elements();
	client_pdus();
	client_channel();
	client_blocked();
	client_idle();
	server_answers();
	server_continuation();
	server_errors();
	server_blocked();
	server_channels();
	return check_done();
}
