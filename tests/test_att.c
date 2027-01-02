// ATT and GATT against a peer that is this file: every PDU it expects or gives is written
// out, well formed or not. Time is made up: nothing here waits. Section numbers are
// Core 6.0 Vol 3 Part F unless they say Part G.
#include "check.h"
#include "core/adv.h"
#include "l2cap_rig.h"
#include "proto/att.h"
#include <stdio.h>

#define LEH 0x0003
#define LE2 0x0004
#define OUR_NAME "BlueHen test"
#define OUR_LOOK 0x0080 // Computer

static struct bh_att A;
static unsigned seen;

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

static void boot(void)
{
	rig_boot();
	bh_att_init(&A, &C, &L, OUR_NAME, OUR_LOOK);
	memset(&D, 0, sizeof D);
	in_done = NULL;
	rig_le(LEH, true);
	seen = R.n_pdu;
}

// The next ATT PDU we sent on a link, or NULL.
static const struct pdu *next_pdu(void)
{
	while (seen != R.n_pdu) {
		const struct pdu *p = &R.pdu[seen++ % RIG_PDUS];
		if (p->cid == BH_CID_ATT)
			return p;
	}
	return NULL;
}
static void att_in_on(uint16_t h, const void *d, size_t n)
{
	rig_frame(h, BH_CID_ATT, d, n, 0);
}
static void att_in(const void *d, size_t n) { att_in_on(LEH, d, n); }
static bool sent_is(const void *want, size_t n)
{
	const struct pdu *p = next_pdu();
	if (!p || p->handle != LEH || p->len != n || memcmp(p->data, want, n)) {
		if (p) {
			printf("sent:");
			for (unsigned i = 0; i < p->len && i < 40; i++)
				printf(" %02x", p->data[i]);
			printf("\n");
		}
		return false;
	}
	return true;
}
#define B(...) (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ })
#define SENT(...) sent_is(B(__VA_ARGS__))
#define GIVE(...) att_in(B(__VA_ARGS__))
#define QUIET() (next_pdu() == NULL)
#define W(v) (uint8_t)(v), (uint8_t)((v) >> 8)

#define MTU_REQ 0x02, W(BH_ATT_MTU)
#define SERVICES(from) 0x10, W(from), 0xFF, 0xFF, 0x00, 0x28
#define BY_TYPE(uuid, from, to) 0x08, W(from), W(to), W(uuid)
#define NAME BY_TYPE(0x2A00, 1, 0xFFFF)
#define LOOK BY_TYPE(0x2A01, 1, 0xFFFF)
#define ERR(req, h, code) 0x01, req, W(h), code

static int browse(void)
{
	int rc = bh_gatt_browse(&A, LEH, done, &D, g_now);
	rig_run();
	return rc;
}
// A browse that has got as far as asking for services.
static void discovering(void)
{
	boot();
	CHECK(browse() == 0);
	CHECK(SENT(MTU_REQ));
	GIVE(0x03, W(BH_ATT_MTU));
	CHECK(SENT(SERVICES(1)));
}
static bool has16(uint16_t v)
{
	uint8_t u[16];
	bh_uuid16(u, v);
	for (unsigned i = 0; i < D.r.n_uuids; i++)
		if (!memcmp(D.r.uuids[i], u, 16))
			return true;
	return false;
}
#define UUID128 0xF0, 0xE0, 0xD0, 0xC0, 0xB0, 0xA0, 0x90, 0x80, 0x70, 0x60, 0x50, 0x40, 0x30, 0x20, 0x10, 0x00
static const uint8_t uuid128[16] = { 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
				     0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0 };

static void client_browse(void)
{
	boot();
	CHECK(browse() == 0 && D.n == 0);
	CHECK(SENT(MTU_REQ));
	CHECK(bh_att_next(&A) == g_now + BH_ATT_TIMEOUT_NS);
	CHECK(QUIET()); // one request at a time (3.3.2)
	GIVE(0x03, W(247));
	CHECK(SENT(SERVICES(1)));
	GIVE(0x11, 6, W(1), W(5), W(0x1800), W(6), W(9), W(0x1801), W(10), W(20), W(0x180A));
	CHECK(SENT(SERVICES(21)));
	GIVE(0x11, 20, W(21), W(30), UUID128);
	CHECK(SENT(SERVICES(31)));
	GIVE(0x11, 6, W(40), W(50), W(0x1812), W(51), W(60), W(0x1812)); // one twice
	CHECK(SENT(SERVICES(61)));
	GIVE(ERR(0x10, 61, 0x0A)); // no more (Part G 4.4.1)
	CHECK(SENT(NAME));
	GIVE(0x09, 11, W(3), 'M', 'o', 'u', 's', 'e', ' ', '4', '2', '!');
	CHECK(SENT(LOOK));
	GIVE(0x09, 4, W(5), W(0x03C2));
	CHECK(SENT(BY_TYPE(0x2A50, 10, 20))); // the Device Information service has it
	CHECK(D.n == 0);
	GIVE(0x09, 9, W(12), 2, W(0x046D), W(0xB023), W(0x0007));
	CHECK(D.n == 1 && D.err == 0 && D.arg == &D && QUIET());
	CHECK(D.r.n_uuids == 5 && has16(0x1800) && has16(0x1801) && has16(0x180A) && has16(0x1812));
	CHECK(!memcmp(D.r.uuids[3], uuid128, 16) && !D.r.cut);
	CHECK(!strcmp(D.r.name, "Mouse 42!"));
	CHECK(D.r.has_appearance && D.r.appearance == 0x03C2);
	CHECK(D.r.has_id && D.r.id.source == 2 && D.r.id.vendor == 0x046D && D.r.id.product == 0xB023 &&
	      D.r.id.version == 7);
	CHECK(bh_att_next(&A) == UINT64_MAX && !R.disconnects);
	// the MTU is exchanged once on a link (3.4.2.1)
	CHECK(browse() == 0);
	CHECK(SENT(SERVICES(1)));
	rig_unlink(LEH);
	CHECK(D.n == 2 && D.err == -BH_E_PIPE && D.r.n_uuids == 0 && !D.r.name[0]);
	// and again on a new one
	rig_le(LEH, true);
	seen = R.n_pdu;
	CHECK(browse() == 0);
	CHECK(SENT(MTU_REQ));
}

// The last service may end at 0xFFFF; no service at all; more than we keep.
static void client_services(void)
{
	discovering();
	GIVE(0x11, 6, W(1), W(0xFFFF), W(0x1800));
	CHECK(SENT(NAME));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 1 && !D.r.has_id && !D.r.has_appearance && !D.r.name[0]);

	discovering();
	GIVE(ERR(0x10, 1, 0x0A));
	CHECK(SENT(NAME));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 0);

	discovering();
	uint16_t h = 1;
	for (unsigned i = 0; i < 3 * BH_DEV_UUIDS; i++, h += 2) {
		GIVE(0x11, 6, W(h), W(h + 1), W(0x2000 + i));
		CHECK(SENT(SERVICES(h + 2)));
	}
	GIVE(ERR(0x10, h, 0x0A));
	CHECK(SENT(NAME));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == BH_DEV_UUIDS && D.r.cut && has16(0x2000));
}

// What is refused is left out, not an error (Part G 8.1).
static void client_refused(void)
{
	const uint8_t codes[] = { 0x02, 0x05, 0x08, 0x0C, 0x0F };
	for (unsigned i = 0; i < sizeof codes; i++) {
		discovering();
		GIVE(0x11, 6, W(1), W(9), W(0x180A));
		CHECK(SENT(SERVICES(10)));
		GIVE(ERR(0x10, 10, codes[i]));
		CHECK(SENT(NAME));
		GIVE(ERR(0x08, 3, codes[i]));
		CHECK(SENT(LOOK));
		GIVE(ERR(0x08, 5, codes[i]));
		CHECK(SENT(BY_TYPE(0x2A50, 1, 9)));
		GIVE(ERR(0x08, 7, codes[i]));
		CHECK(D.n == 1 && D.err == 0 && D.r.n_uuids == 1 && !D.r.name[0] && !D.r.has_id);
	}
	// an MTU request not supported: the default stays (Part G 4.3.1)
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	GIVE(ERR(0x02, 0, 0x06));
	CHECK(SENT(SERVICES(1)));
	// another error to the services ends the browse with what was found
	GIVE(0x11, 6, W(1), W(9), W(0x180F));
	CHECK(SENT(SERVICES(10)));
	GIVE(ERR(0x10, 10, 0x0E));
	CHECK(D.n == 1 && D.err == -BH_E_IO && D.r.n_uuids == 1 && has16(0x180F) && QUIET());
	// and the bearer is still good
	CHECK(browse() == 0);
	CHECK(SENT(SERVICES(1)));
}

// A name longer than one response carries is read to its end (3.4.4.5).
static void client_long_name(void)
{
	char name[300];
	for (unsigned i = 0; i < sizeof name; i++)
		name[i] = (char)('a' + i % 26);
	const unsigned lengths[] = { 18, 19, 20, 40, 63, 248, 260 };
	for (unsigned k = 0; k < 7; k++) {
		unsigned len = lengths[k];
		boot();
		CHECK(browse() == 0 && SENT(MTU_REQ));
		GIVE(0x03, W(23));
		CHECK(SENT(SERVICES(1)));
		GIVE(0x11, 6, W(1), W(0xFFFF), W(0x1812)); // kept beside the name
		CHECK(SENT(NAME));
		uint8_t rsp[23] = { 0x09 };
		unsigned first = len < 19 ? len : 19;
		rsp[1] = (uint8_t)(2 + first);
		rsp[2] = 3;
		memcpy(rsp + 4, name, first);
		att_in(rsp, 4 + first);
		unsigned at = first;
		bool more = first == 19;
		while (more && at < BH_NAME_MAX) {
			CHECK(SENT(0x0C, W(3), W(at)));
			unsigned n = len - at < 22 ? len - at : 22;
			rsp[0] = 0x0D;
			memcpy(rsp + 1, name + at, n);
			att_in(rsp, 1 + n);
			at += n;
			more = n == 22;
		}
		CHECK(SENT(LOOK));
		GIVE(ERR(0x08, 1, 0x0A));
		unsigned want = len < BH_NAME_MAX ? len : BH_NAME_MAX;
		CHECK(D.n == 1 && D.err == 0 && strlen(D.r.name) == want && !memcmp(D.r.name, name, want));
		CHECK(D.r.n_uuids == 1 && has16(0x1812));
	}
	// a refusal on the way keeps what there is
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	GIVE(0x03, W(23));
	CHECK(SENT(SERVICES(1)));
	GIVE(ERR(0x10, 1, 0x0A));
	CHECK(SENT(NAME));
	GIVE(0x09, 21, W(3), 'n', 'i', 'n', 'e', 't', 'e', 'e', 'n', ' ', 'l', 'e', 't', 't', 'e', 'r', 's', ' ', '.',
	     '.');
	CHECK(SENT(0x0C, W(3), W(19)));
	GIVE(ERR(0x0C, 3, 0x0B)); // Attribute Not Long
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(D.n == 1 && D.err == 0 && !strcmp(D.r.name, "nineteen letters .."));
	// text that is not UTF-8, and what would upset a terminal, is cleaned
	discovering();
	GIVE(ERR(0x10, 1, 0x0A));
	CHECK(SENT(NAME));
	GIVE(0x09, 7, W(3), 'a', 0x1B, 0xFF, 'b', 0);
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(!strcmp(D.r.name, "a\xEF\xBF\xBD\xEF\xBF\xBD" "b"));
}

// A PnP ID from a source that is not defined, or of the wrong size, is none; so is an
// appearance of the wrong size.
static void client_values(void)
{
	const struct {
		uint8_t p[12];
		size_t n;
	} bad[] = {
		{ { 0x09, 9, 2, 0, 0, 1, 0, 2, 0, 3, 0 }, 11 }, // source 0
		{ { 0x09, 9, 2, 0, 3, 1, 0, 2, 0, 3, 0 }, 11 }, // source 3
		{ { 0x09, 8, 2, 0, 1, 1, 0, 2, 0, 3 }, 10 },
		{ { 0x09, 10, 2, 0, 1, 1, 0, 2, 0, 3, 0, 0 }, 12 },
	};
	for (unsigned i = 0; i < 4; i++) {
		discovering();
		GIVE(0x11, 6, W(1), W(9), W(0x180A));
		CHECK(SENT(SERVICES(10)));
		GIVE(ERR(0x10, 10, 0x0A));
		CHECK(SENT(NAME));
		GIVE(ERR(0x08, 1, 0x0A));
		CHECK(SENT(LOOK));
		if (i & 1)
			GIVE(0x09, 5, W(5), 1, 2, 3);
		else
			GIVE(0x09, 3, W(5), 1);
		CHECK(SENT(BY_TYPE(0x2A50, 1, 9)));
		att_in(bad[i].p, bad[i].n);
		CHECK(D.n == 1 && D.err == 0 && !D.r.has_id && !D.r.has_appearance);
	}
}

// An answer that must end the browse: nothing more is asked of that device.
static void broke(const uint8_t *p, size_t n, int line)
{
	checks++;
	if (D.n != 0) {
		fails++;
		printf("FAIL %s:%d: ended early\n", __FILE__, line);
		return;
	}
	att_in(p, n);
	if (D.n != 1 || D.err != -BH_E_PROTO || !QUIET() || R.disconnects ||
	    bh_gatt_browse(&A, LEH, done, NULL, g_now) != -BH_E_PIPE) {
		fails++;
		printf("FAIL %s:%d: not refused (n %d err %d)\n", __FILE__, line, D.n, D.err);
	}
}
#define BROKE(...) broke(B(__VA_ARGS__), __LINE__)

// A browse waiting for the second answer about services: handles up to 9 are done.
static void further(void)
{
	discovering();
	GIVE(0x11, 6, W(1), W(9), W(0x180F));
	CHECK(SENT(SERVICES(10)));
}
static void naming(void)
{
	discovering();
	GIVE(0x11, 6, W(1), W(9), W(0x180A));
	CHECK(SENT(SERVICES(10)));
	GIVE(ERR(0x10, 10, 0x0A));
	CHECK(SENT(NAME));
}
static void looking_at_pnp(void)
{
	naming();
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(SENT(LOOK));
	GIVE(ERR(0x08, 1, 0x0A));
	CHECK(SENT(BY_TYPE(0x2A50, 1, 9)));
}
static void blobbing(void)
{
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	GIVE(0x03, W(23));
	CHECK(SENT(SERVICES(1)));
	GIVE(ERR(0x10, 1, 0x0A));
	CHECK(SENT(NAME));
	GIVE(0x09, 21, W(3), '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '1', '2', '3', '4', '5', '6', '7', '8',
	     '9');
	CHECK(SENT(0x0C, W(3), W(19)));
}

static void client_protocol(void)
{
	// ranges: before what was asked, ends before it starts, not advancing
	further();
	BROKE(0x11, 6, W(9), W(12), W(0x1800));
	further();
	BROKE(0x11, 6, W(1), W(9), W(0x180F));
	further();
	BROKE(0x11, 6, W(12), W(11), W(0x1800));
	further();
	BROKE(0x11, 6, W(10), W(20), W(0x1800), W(20), W(25), W(0x1801));
	further();
	BROKE(0x11, 6, W(10), W(20), W(0x1800), W(15), W(25), W(0x1801));
	further();
	BROKE(0x11, 6, W(10), W(0xFFFF), W(0x1800), W(10), W(20), W(0x1801));
	// item lengths that do not fit
	further();
	BROKE(0x11);
	further();
	BROKE(0x11, 6);
	further();
	BROKE(0x11, 0, W(10), W(20), W(0x1800));
	further();
	BROKE(0x11, 4, W(10), W(20));
	further();
	BROKE(0x11, 8, W(10), W(20), 1, 2, 3, 4); // a 32 bit UUID is not sent (3.2.1)
	further();
	BROKE(0x11, 6, W(10), W(20), 0);
	further();
	BROKE(0x11, 6, W(10), W(20), W(0x1800), 0);
	further();
	BROKE(0x11, 20, W(10), W(20), W(0x1800));
	// longer than the MTU
	{
		boot();
		CHECK(browse() == 0 && SENT(MTU_REQ));
		GIVE(0x03, W(23));
		CHECK(SENT(SERVICES(1)));
		BROKE(0x11, 6, W(1), W(2), W(1), W(3), W(4), W(1), W(5), W(6), W(1), W(7), W(8), W(1));
	}
	// an answer to something else
	further();
	BROKE(0x09, 4, W(10), 1, 2);
	further();
	BROKE(0x03, W(100));
	further();
	BROKE(0x0B, 1);
	further();
	BROKE(ERR(0x08, 10, 0x0A));
	further();
	BROKE(ERR(0x02, 0, 0x06));
	further();
	BROKE(0x01, 0x10, W(10));
	further();
	BROKE(0x01, 0x10, W(10), 0x0A, 0);
	// MTU
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	BROKE(0x03, 100);
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	BROKE(0x03, W(100), 0);
	// read by type
	naming();
	BROKE(0x09);
	naming();
	BROKE(0x09, 4);
	naming();
	BROKE(0x09, 1, W(3));
	naming();
	BROKE(0x09, 4, W(3), 'a');
	naming();
	BROKE(0x09, 4, W(3), 'a', 'b', 'c');
	naming();
	BROKE(0x09, 4, W(0), 'a', 'b');
	// the right shape, the wrong opcode
	further();
	BROKE(0x09, 6, W(10), W(20), W(0x1800));
	naming();
	BROKE(0x11, 4, W(3), 'a', 'b');
	looking_at_pnp();
	BROKE(0x09, 9, W(10), 1, W(1), W(2), W(3)); // outside the range asked
	// read blob: no more than fits (3.4.4.6)
	blobbing();
	{
		uint8_t big[24] = { 0x0D };
		broke(big, sizeof big, __LINE__);
	}
}

// Nothing pending: answers are nobody's.
static void client_stray(void)
{
	boot();
	GIVE(0x03, W(100));
	GIVE(0x11, 6, W(1), W(9), W(0x180F));
	GIVE(ERR(0x10, 10, 0x0A));
	GIVE(0x1E);
	CHECK(QUIET() && D.n == 0);
	CHECK(browse() == 0);
	CHECK(SENT(MTU_REQ));
}

// 30 s without an answer: the bearer is dead (3.3.3).
static void client_timeout(void)
{
	discovering();
	GIVE(0x11, 6, W(1), W(9), W(0x180F));
	CHECK(SENT(SERVICES(10)));
	rig_tick(BH_ATT_TIMEOUT_NS - 1);
	bh_att_tick(&A, g_now);
	rig_run();
	CHECK(D.n == 0 && !R.disconnects);
	g_now += 1;
	bh_att_tick(&A, g_now);
	rig_run();
	CHECK(D.n == 1 && D.err == -BH_E_TIMEDOUT && D.r.n_uuids == 1);
	CHECK(R.disconnects == 1);
	CHECK(bh_att_next(&A) == UINT64_MAX);
	// nothing more is sent on it, for anyone
	GIVE(0x11, 6, W(10), W(12), W(0x1800));
	GIVE(0x0A, W(3));
	GIVE(0x1D, W(3), 1);
	CHECK(QUIET());
	CHECK(bh_gatt_browse(&A, LEH, done, NULL, g_now) == -BH_E_PIPE);
	rig_unlink(LEH);
	CHECK(D.n == 1);
	rig_le(LEH, true);
	seen = R.n_pdu;
	CHECK(browse() == 0 && SENT(MTU_REQ));

	// a device that answers each request in time, but never finishes
	discovering();
	uint16_t h = 1;
	unsigned rounds = 0;
	while (D.n == 0 && rounds < 100) {
		rig_tick(BH_ATT_TIMEOUT_NS / 3);
		bh_att_tick(&A, g_now);
		rig_run();
		if (D.n)
			break;
		GIVE(0x11, 6, W(h), W(h), W(0x2000));
		h++;
		rounds++;
	}
	CHECK(D.n == 1 && D.err == -BH_E_TIMEDOUT && rounds < 100 && rounds > 2);
	CHECK(R.disconnects == 1);
}

// The timer of a request runs from the call that sent it, however long nothing happened.
static void client_idle(void)
{
	boot();
	g_now += 1000 * SEC;
	CHECK(browse() == 0 && SENT(MTU_REQ));
	CHECK(bh_att_next(&A) == g_now + BH_ATT_TIMEOUT_NS);
	bh_att_tick(&A, g_now);
	CHECK(D.n == 0 && !R.disconnects);
}

// A request from the other side while ours is out is answered (3.3.2).
static void crossed(void)
{
	boot();
	CHECK(browse() == 0 && SENT(MTU_REQ));
	GIVE(0x0A, W(5));
	CHECK(SENT(0x0B, W(OUR_LOOK)));
	GIVE(0x02, W(100));
	CHECK(SENT(0x03, W(BH_ATT_MTU)));
	CHECK(D.n == 0);
	GIVE(0x03, W(100));
	CHECK(SENT(SERVICES(1)));
	// an indication is confirmed, a notification ignored (3.4.7)
	GIVE(0x1B, W(3), 1, 2);
	CHECK(QUIET());
	GIVE(0x1D, W(3), 1, 2);
	CHECK(SENT(0x1E));
	GIVE(0x1D);
	CHECK(SENT(0x1E));
	GIVE(0x23, W(3), W(1), 1);
	CHECK(QUIET() && D.n == 0);
	GIVE(ERR(0x10, 1, 0x0A));
	CHECK(SENT(NAME));
	// the peer exchanged first: we do not ask again
	boot();
	GIVE(0x02, W(100));
	CHECK(SENT(0x03, W(BH_ATT_MTU)));
	CHECK(browse() == 0);
	CHECK(SENT(SERVICES(1)));
}

static void again_from_done(void)
{
	in_done = NULL;
	CHECK(bh_gatt_browse(&A, LEH, done, &D, g_now) == 0);
}

static void client_calls(void)
{
	boot();
	CHECK(bh_gatt_browse(&A, 0x99, done, NULL, g_now) == -BH_E_NOENT);
	rig_classic(0x41);
	CHECK(bh_gatt_browse(&A, 0x41, done, NULL, g_now) == -BH_E_NOENT);
	CHECK(browse() == 0);
	CHECK(browse() == -BH_E_AGAIN);
	// done() may start the next one, with every link browsing
	for (unsigned i = 1; i < BH_CONN_MAX - 1; i++)
		rig_le((uint16_t)(0x10 + i), true);
	for (unsigned i = 1; i < BH_CONN_MAX - 1; i++)
		CHECK(bh_gatt_browse(&A, (uint16_t)(0x10 + i), done, NULL, g_now) == 0);
	rig_run();
	seen = R.n_pdu;
	GIVE(0x03, 1); // broken
	CHECK(D.n == 1 && D.err == -BH_E_PROTO);

	discovering();
	in_done = again_from_done;
	GIVE(ERR(0x10, 1, 0x0E));
	CHECK(D.n == 1 && D.err == -BH_E_IO);
	CHECK(SENT(SERVICES(1)));

	// the transport breaks under the first send, and takes the link: done() comes, later
	boot();
	R.break_acl = true;
	int rc = bh_gatt_browse(&A, LEH, done, NULL, g_now);
	CHECK(D.n == 0);
	if (rc == 0) {
		bh_att_tick(&A, g_now);
		CHECK(D.n == 1 && D.err == -BH_E_PIPE);
	}
}

// No room to send: the request, the answer and the confirmation wait, and go once.
static void blocked(void)
{
	boot();
	uint8_t junk[20] = { 0 };
	R.stall = true;
	while (bh_hci_acl_send(&H, LEH, junk, sizeof junk) == 0)
		;
	CHECK(browse() == 0);
	CHECK(QUIET());
	GIVE(0x0A, W(5));
	GIVE(0x1D, W(3), 1);
	CHECK(QUIET());
	// an answer to a request still here is nobody's, and a second request of theirs
	// is not taken while our answer to the first waits
	GIVE(0x03, W(100));
	GIVE(0x0A, W(1));
	R.stall = false;
	rig_run();
	unsigned req = 0, rsp = 0, cfm = 0;
	const struct pdu *p;
	while ((p = next_pdu())) {
		req += p->len == 3 && p->data[0] == 0x02;
		rsp += p->len == 3 && p->data[0] == 0x0B && p->data[1] == (uint8_t)OUR_LOOK;
		cfm += p->len == 1 && p->data[0] == 0x1E;
	}
	CHECK(req == 1 && rsp == 1 && cfm == 1);
	// the timer runs while the request waits
	boot();
	R.stall = true;
	while (bh_hci_acl_send(&H, LEH, junk, sizeof junk) == 0)
		;
	CHECK(browse() == 0);
	g_now += BH_ATT_TIMEOUT_NS;
	bh_att_tick(&A, g_now);
	CHECK(D.n == 1 && D.err == -BH_E_TIMEDOUT);
}

// ---- the server ----
// One request and exactly one response.
static bool asked(const void *req, size_t n, const void *want, size_t w)
{
	att_in(req, n);
	return sent_is(want, w) && QUIET();
}
#define ASKED(req, ...) asked(req, B(__VA_ARGS__))
#define Q(...) B(__VA_ARGS__)
static bool refuses(const uint8_t *req, size_t n, uint16_t h, uint8_t code)
{
	const uint8_t want[5] = { 0x01, req[0], (uint8_t)h, (uint8_t)(h >> 8), code };
	return asked(req, n, want, 5);
}
#define REFUSES(h, code, ...) refuses(B(__VA_ARGS__), h, code)

static void serving(void)
{
	boot();
	// nothing but what is written may go out
	for (unsigned i = 0; i < BH_CONN_MAX; i++)
		memset(A.bearer[i].rsp, 0xA5, sizeof A.bearer[i].rsp);
	memset(A.name + strlen(A.name) + 1, 0xA5, sizeof A.name - strlen(A.name) - 1);
}
#define NAME_BYTES 'B', 'l', 'u', 'e', 'H', 'e', 'n', ' ', 't', 'e', 's', 't'

static void server_discovery(void)
{
	serving();
	CHECK(ASKED(Q(0x10, W(1), 0xFF, 0xFF, 0x00, 0x28), 0x11, 6, W(1), W(5), W(0x1800), W(6), W(6), W(0x1801)));
	CHECK(ASKED(Q(0x10, W(2), 0xFF, 0xFF, 0x00, 0x28), 0x11, 6, W(6), W(6), W(0x1801)));
	CHECK(ASKED(Q(0x10, W(1), W(5), 0x00, 0x28), 0x11, 6, W(1), W(5), W(0x1800)));
	CHECK(REFUSES(7, 0x0A, 0x10, W(7), 0xFF, 0xFF, 0x00, 0x28));
	CHECK(REFUSES(1, 0x0A, 0x10, W(1), 0xFF, 0xFF, 0x01, 0x28)); // secondary: none
	CHECK(REFUSES(1, 0x10, 0x10, W(1), 0xFF, 0xFF, 0x03, 0x28)); // not a group (Part G 2.5.3)
	// the same, with a 128 bit type
	CHECK(ASKED(Q(0x10, W(1), 0xFF, 0xFF, 0xFB, 0x34, 0x9B, 0x5F, 0x80, 0, 0, 0x80, 0, 0x10, 0, 0, 0x00, 0x28, 0, 0),
		    0x11, 6, W(1), W(5), W(0x1800), W(6), W(6), W(0x1801)));
	// Find By Type Value: a service by its UUID (Part G 4.4.2)
	CHECK(ASKED(Q(0x06, W(1), 0xFF, 0xFF, W(0x2800), W(0x1800)), 0x07, W(1), W(5)));
	CHECK(ASKED(Q(0x06, W(1), 0xFF, 0xFF, W(0x2800), W(0x1801)), 0x07, W(6), W(6)));
	CHECK(ASKED(Q(0x06, W(1), 0xFF, 0xFF, W(0x2A01), W(OUR_LOOK)), 0x07, W(5), W(5)));
	CHECK(ASKED(Q(0x06, W(1), 0xFF, 0xFF, W(0x2A00), NAME_BYTES), 0x07, W(3), W(3)));
	CHECK(ASKED(Q(0x06, W(1), 0xFF, 0xFF, W(0x2803), 0x02, W(3), W(0x2A00)), 0x07, W(2), W(3)));
	CHECK(REFUSES(1, 0x0A, 0x06, W(1), 0xFF, 0xFF, W(0x2800), W(0x180F)));
	CHECK(REFUSES(1, 0x0A, 0x06, W(1), 0xFF, 0xFF, W(0x2800), W(0x1800), 0));
	CHECK(REFUSES(1, 0x0A, 0x06, W(1), 0xFF, 0xFF, W(0x2800), 0));
	CHECK(REFUSES(1, 0x0A, 0x06, W(1), 0xFF, 0xFF, W(0x2800)));
	CHECK(REFUSES(1, 0x0A, 0x06, W(1), 0xFF, 0xFF, W(0x2A00), NAME_BYTES, 0));
	CHECK(REFUSES(2, 0x0A, 0x06, W(2), 0xFF, 0xFF, W(0x2800), W(0x1800)));
	// Find Information
	CHECK(ASKED(Q(0x04, W(1), 0xFF, 0xFF), 0x05, 1, W(1), W(0x2800), W(2), W(0x2803), W(3), W(0x2A00), W(4),
		    W(0x2803), W(5), W(0x2A01)));
	CHECK(ASKED(Q(0x04, W(6), 0xFF, 0xFF), 0x05, 1, W(6), W(0x2800)));
	CHECK(ASKED(Q(0x04, W(3), W(4)), 0x05, 1, W(3), W(0x2A00), W(4), W(0x2803)));
	CHECK(REFUSES(7, 0x0A, 0x04, W(7), 0xFF, 0xFF));
	// characteristic declarations (Part G 3.3.1)
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2803)), 0x09, 7, W(2), 0x02, W(3), W(0x2A00), W(4), 0x02, W(5),
		    W(0x2A01)));
	CHECK(ASKED(Q(0x08, W(3), 0xFF, 0xFF, W(0x2803)), 0x09, 7, W(4), 0x02, W(5), W(0x2A01)));
	CHECK(REFUSES(6, 0x0A, 0x08, W(6), 0xFF, 0xFF, W(0x2803)));
	// values
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2A00)), 0x09, 14, W(3), NAME_BYTES));
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2A01)), 0x09, 4, W(5), W(OUR_LOOK)));
	CHECK(REFUSES(1, 0x0A, 0x08, W(1), 0xFF, 0xFF, W(0x2A50)));
	CHECK(REFUSES(4, 0x0A, 0x08, W(4), 0xFF, 0xFF, W(0x2A00)));
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2800)), 0x09, 4, W(1), W(0x1800), W(6), W(0x1801)));
	CHECK(ASKED(Q(0x0A, W(1)), 0x0B, W(0x1800)));
	CHECK(ASKED(Q(0x0A, W(2)), 0x0B, 0x02, W(3), W(0x2A00)));
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B, NAME_BYTES));
	CHECK(ASKED(Q(0x0A, W(5)), 0x0B, W(OUR_LOOK)));
	CHECK(ASKED(Q(0x0A, W(6)), 0x0B, W(0x1801)));
	CHECK(ASKED(Q(0x0C, W(3), W(0)), 0x0D, NAME_BYTES));
	CHECK(ASKED(Q(0x0C, W(3), W(8)), 0x0D, 't', 'e', 's', 't'));
	CHECK(ASKED(Q(0x0C, W(3), W(12)), 0x0D));
	CHECK(REFUSES(3, 0x07, 0x0C, W(3), W(13)));
	CHECK(REFUSES(3, 0x07, 0x0C, W(3), W(0xFFFF)));
	CHECK(ASKED(Q(0x0E, W(5), W(3)), 0x0F, W(OUR_LOOK), NAME_BYTES));
	CHECK(ASKED(Q(0x0E, W(3), W(5), W(3)), 0x0F, NAME_BYTES, W(OUR_LOOK), 'B', 'l', 'u', 'e', 'H', 'e', 'n', ' '));
}

static void server_errors(void)
{
	serving();
	// handles that are none (3.4.4.3)
	CHECK(REFUSES(0, 0x01, 0x0A, W(0)));
	CHECK(REFUSES(7, 0x01, 0x0A, W(7)));
	CHECK(REFUSES(0xFFFF, 0x01, 0x0A, W(0xFFFF)));
	CHECK(REFUSES(7, 0x01, 0x0C, W(7), W(0)));
	CHECK(REFUSES(7, 0x01, 0x0E, W(1), W(7), W(0)));
	CHECK(REFUSES(0, 0x01, 0x0E, W(0), W(3)));
	// ranges that are none
	CHECK(REFUSES(0, 0x01, 0x04, W(0), 0xFF, 0xFF));
	CHECK(REFUSES(3, 0x01, 0x04, W(3), W(2)));
	CHECK(REFUSES(0, 0x01, 0x06, W(0), 0xFF, 0xFF, W(0x2800), W(0x1800)));
	CHECK(REFUSES(3, 0x01, 0x06, W(3), W(2), W(0x2800), W(0x1800)));
	CHECK(REFUSES(0, 0x01, 0x08, W(0), 0xFF, 0xFF, W(0x2800)));
	CHECK(REFUSES(3, 0x01, 0x08, W(3), W(2), W(0x2800)));
	CHECK(REFUSES(0, 0x01, 0x10, W(0), 0xFF, 0xFF, W(0x2800)));
	CHECK(REFUSES(3, 0x01, 0x10, W(3), W(2), W(0x2800)));
	// writes (3.4.5, 3.4.6): the handle first, then that it may not be
	for (uint16_t h = 1; h <= 6; h++)
		CHECK(REFUSES(h, 0x03, 0x12, W(h), 'x'));
	CHECK(REFUSES(3, 0x03, 0x12, W(3)));
	CHECK(REFUSES(7, 0x01, 0x12, W(7), 'x'));
	CHECK(REFUSES(0, 0x01, 0x12, W(0), 'x'));
	CHECK(REFUSES(3, 0x03, 0x16, W(3), W(0), 'x'));
	CHECK(REFUSES(9, 0x01, 0x16, W(9), W(0), 'x'));
	CHECK(REFUSES(0, 0x06, 0x18, 1));
	// commands are ignored, whatever they say (3.3)
	GIVE(0x52, W(3), 'x');
	GIVE(0xD2, W(3), 'x', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
	GIVE(0x52);
	GIVE(0x7F);
	CHECK(QUIET());
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B, NAME_BYTES));
	// requests we do not support
	CHECK(REFUSES(0, 0x06, 0x20, W(3), W(5)));
	CHECK(REFUSES(0, 0x06, 0x14, 1));
	CHECK(REFUSES(0, 0x06, 0x00));
	CHECK(REFUSES(0, 0x06, 0x8A, W(3)));
	CHECK(REFUSES(0, 0x06, 0x3F));
	// an empty PDU is nothing
	att_in("", 0);
	CHECK(QUIET());
}

// Every request at every wrong length: Invalid PDU (3.3).
static void server_lengths(void)
{
	serving();
	const struct {
		uint8_t p[24];
		size_t min, max, other; // the lengths allowed
	} r[] = {
		{ { 0x02, 100, 0 }, 3, 3, 0 },
		{ { 0x04, 1, 0, 9, 0 }, 5, 5, 0 },
		{ { 0x06, 1, 0, 9, 0, 0, 0x28, 0, 0x18 }, 7, 23, 0 },
		{ { 0x08, 1, 0, 9, 0, 0, 0x28 }, 7, 7, 21 },
		{ { 0x0A, 3, 0 }, 3, 3, 0 },
		{ { 0x0C, 3, 0, 0, 0 }, 5, 5, 0 },
		{ { 0x0E, 3, 0, 5, 0, 1, 0 }, 5, 5, 7 },
		{ { 0x10, 1, 0, 9, 0, 0, 0x28 }, 7, 7, 21 },
		{ { 0x12, 3, 0 }, 3, 23, 0 },
		{ { 0x16, 3, 0, 0, 0 }, 5, 23, 0 },
	};
	for (unsigned i = 0; i < sizeof r / sizeof *r; i++)
		for (size_t n = 1; n <= 23; n++) {
			if ((n >= r[i].min && n <= r[i].max) || n == r[i].other ||
			    (r[i].p[0] == 0x0E && n > 5 && n % 2))
				continue;
			CHECK(refuses(r[i].p, n, 0, 0x04));
		}
}

// The MTU (3.4.2): ours and theirs, the smaller; 23 at least.
static void server_mtu(void)
{
	char name[249];
	for (unsigned i = 0; i < 248; i++)
		name[i] = (char)('A' + i % 26);
	name[248] = 0;
	const struct {
		uint16_t theirs;
		unsigned mtu;
	} t[] = { { 23, 23 }, { 22, 23 }, { 0, 23 }, { 24, 24 }, { 100, 100 }, { 0xFFFF, BH_ATT_MTU } };
	for (unsigned k = 0; k < 6; k++) {
		serving();
		bh_att_set_name(&A, name);
		// before the exchange: the default
		GIVE(0x0A, W(3));
		const struct pdu *p = next_pdu();
		CHECK(p && p->len == 23 && !memcmp(p->data + 1, name, 22));
		GIVE(0x02, W(t[k].theirs));
		CHECK(SENT(0x03, W(BH_ATT_MTU)));
		unsigned mtu = t[k].mtu;
		GIVE(0x0A, W(3));
		p = next_pdu();
		CHECK(p && p->len == (mtu - 1 < 248 ? mtu - 1 : 248) + 1);
		GIVE(0x0C, W(3), W(1));
		p = next_pdu();
		CHECK(p && p->len == (mtu - 1 < 247 ? mtu - 1 : 247) + 1 && !memcmp(p->data + 1, name + 1, p->len - 1));
		GIVE(0x08, W(1), 0xFF, 0xFF, W(0x2A00));
		p = next_pdu();
		unsigned v = mtu - 4 < 248 ? mtu - 4 : 248;
		v = v < 253 ? v : 253;
		CHECK(p && p->len == 4 + v && p->data[1] == 2 + v && !memcmp(p->data + 4, name, v));
		// a second exchange changes nothing
		GIVE(0x02, W(200));
		CHECK(SENT(0x03, W(BH_ATT_MTU)));
		GIVE(0x0A, W(3));
		p = next_pdu();
		CHECK(p && p->len == (mtu - 1 < 248 ? mtu - 1 : 248) + 1);
		// longer than the MTU is no PDU
		{
			uint8_t over[BH_ATT_MTU + 1] = { 0x12, 3, 0 };
			CHECK(refuses(over, mtu + 1, 0, 0x04));
		}
		if (mtu < BH_ATT_MTU) {
			uint8_t w[BH_ATT_MTU + 1] = { 0x12, 3, 0 };
			CHECK(refuses(w, mtu, 3, 0x03));
		}
	}
	// while our exchange is out, answers use the default (3.4.2.2)
	serving();
	bh_att_set_name(&A, name);
	CHECK(browse() == 0 && SENT(MTU_REQ));
	GIVE(0x02, W(100));
	CHECK(SENT(0x03, W(BH_ATT_MTU)));
	GIVE(0x0A, W(3));
	const struct pdu *p = next_pdu();
	CHECK(p && p->len == 23);
	GIVE(0x03, W(100));
	CHECK(SENT(SERVICES(1)));
	GIVE(0x0A, W(3));
	p = next_pdu();
	CHECK(p && p->len == 100);
	// items of one size only, and as many as fit
	serving();
	bh_att_set_name(&A, name);
	GIVE(0x04, W(1), 0xFF, 0xFF);
	p = next_pdu();
	CHECK(p && p->len == 22); // five of four bytes
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2803)), 0x09, 7, W(2), 0x02, W(3), W(0x2A00), W(4), 0x02, W(5),
		    W(0x2A01)));
}

// Our name changes while it is being read: nothing outside it is read.
static void server_name(void)
{
	serving();
	bh_att_set_name(&A, "a rather long name, to be read in two parts, or more than that");
	GIVE(0x0A, W(3));
	CHECK(next_pdu() != NULL);
	bh_att_set_name(&A, "ab");
	memset(A.name + 3, 0xA5, sizeof A.name - 3);
	CHECK(REFUSES(3, 0x07, 0x0C, W(3), W(22)));
	CHECK(ASKED(Q(0x0C, W(3), W(2)), 0x0D));
	CHECK(ASKED(Q(0x0C, W(3), W(1)), 0x0D, 'b'));
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B, 'a', 'b'));
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2A00)), 0x09, 4, W(3), 'a', 'b'));
	bh_att_set_name(&A, "");
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B));
	CHECK(REFUSES(3, 0x07, 0x0C, W(3), W(1)));
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2A00)), 0x09, 2, W(3)));
	bh_att_set_name(&A, NULL);
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B));
	// cleaned, and cut to what a name may be
	bh_att_set_name(&A, "a\x01z");
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B, 'a', 0xEF, 0xBF, 0xBD, 'z'));
	char big[400];
	memset(big, 'q', sizeof big - 1);
	big[sizeof big - 1] = 0;
	bh_att_set_name(&A, big);
	GIVE(0x02, W(500));
	CHECK(SENT(0x03, W(BH_ATT_MTU)));
	GIVE(0x0A, W(3));
	const struct pdu *p = next_pdu();
	CHECK(p && p->len == 1 + BH_NAME_MAX);
	// two links, each answered on its own
	rig_le(LE2, true);
	seen = R.n_pdu;
	att_in_on(LE2, "\x0A\x05\x00", 3);
	p = next_pdu();
	CHECK(p && p->handle == LE2 && p->len == 3);
}

// Whether our name may be read is the owner's to say (GAP, Vol 3 Part C 12.1).
static bool name_open;
static int name_asked;
static bool name_guard(void *ctx, uint16_t handle)
{
	CHECK(ctx == &name_open && handle == LEH);
	name_asked++;
	return name_open;
}
static void server_name_guarded(void)
{
	serving();
	bh_att_guard_name(&A, name_guard, &name_open);
	name_open = false;
	name_asked = 0;
	// Insufficient Authentication, however it is asked for
	CHECK(REFUSES(3, 0x05, 0x0A, W(3)));
	CHECK(REFUSES(3, 0x05, 0x0C, W(3), W(1)));
	CHECK(REFUSES(3, 0x05, 0x0E, W(5), W(3)));
	CHECK(REFUSES(3, 0x05, 0x08, W(1), 0xFF, 0xFF, W(0x2A00)));
	CHECK(REFUSES(3, 0x05, 0x06, W(1), 0xFF, 0xFF, W(0x2A00), 'B', 'l', 'u', 'e', 'H', 'e', 'n', ' ', 't', 'e', 's',
		      't'));
	CHECK(name_asked == 5);
	// everything else is as it was
	CHECK(ASKED(Q(0x0A, W(5)), 0x0B, W(OUR_LOOK)));
	CHECK(ASKED(Q(0x08, W(1), 0xFF, 0xFF, W(0x2A01)), 0x09, 4, W(5), W(OUR_LOOK)));
	CHECK(name_asked == 5);
	name_open = true;
	CHECK(ASKED(Q(0x0A, W(3)), 0x0B, 'B', 'l', 'u', 'e', 'H', 'e', 'n', ' ', 't', 'e', 's', 't'));
}

int main(void)
{
	client_browse();
	client_services();
	client_refused();
	client_long_name();
	client_values();
	client_protocol();
	client_stray();
	client_timeout();
	client_idle();
	crossed();
	client_calls();
	blocked();
	server_discovery();
	server_errors();
	server_lengths();
	server_mtu();
	server_name();
	server_name_guarded();
	return check_done();
}
