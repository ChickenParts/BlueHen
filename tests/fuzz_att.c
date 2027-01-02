// libFuzzer: the input is a script of what the other side of ATT sends (as server to our
// client, and as client to our server), what the user does and what the controller does.
// Checked throughout: what we send is well formed and within the MTU, and every browse
// that was started ends exactly once.
//
// build/fuzz_att -max_total_time=60
#include "l2cap_rig.h"
#include "proto/att.h"

static struct bh_att A;
static const uint16_t handles[] = { 0x03, 0x04 };
static unsigned started, finished, seen;

static struct {
	const uint8_t *p;
	size_t n;
} in;
static uint8_t byte(void)
{
	if (!in.n)
		return 0;
	in.n--;
	return *in.p++;
}
static size_t take(uint8_t *out, size_t max)
{
	size_t n = byte();
	if (n > 200)
		n = (n - 200) * 12;
	if (n > max)
		n = max;
	if (n > in.n)
		n = in.n;
	if (n)
		memcpy(out, in.p, n);
	in.p += n;
	in.n -= n;
	return n;
}

static void browse(uint16_t h);
static void done(void *arg, int err, const struct bh_services *r)
{
	(void)arg;
	if (err > 0 || r->n_uuids > BH_DEV_UUIDS || (r->cut && r->n_uuids != BH_DEV_UUIDS) ||
	    (r->has_id && r->id.source != 1 && r->id.source != 2) || strnlen(r->name, sizeof r->name) >= sizeof r->name)
		abort();
	if (++finished > started)
		abort();
	if (byte() % 8 == 1 && started < 1000)
		browse(handles[byte() % 2]);
}
static void browse(uint16_t h)
{
	if (bh_gatt_browse(&A, h, done, NULL, g_now) == 0)
		started++;
}

static void check_sent(void)
{
	while (seen != R.n_pdu) {
		const struct pdu *p = &R.pdu[seen++ % RIG_PDUS];
		if (p->cid == BH_CID_ATT && (p->len == 0 || p->len > BH_ATT_MTU))
			abort();
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	in.p = data;
	in.n = size;
	started = finished = seen = 0;
	g_now = 1000 * SEC;
	rig_boot();
	bh_att_init(&A, &C, &L, "fuzz", 0x80);
	rig_le(handles[0], true);
	rig_le(handles[1], false);
	static uint8_t buf[BH_L2CAP_MTU];
	while (in.n) {
		check_sent();
		if (bh_att_next(&A) <= g_now)
			bh_att_tick(&A, g_now);
		uint8_t op = byte();
		unsigned li = byte() % 2;
		uint16_t h = handles[li];
		switch (op % 12) {
		case 0:
			browse(h);
			rig_run();
			break;
		case 1: { // anything
			size_t n = take(buf, sizeof buf);
			rig_frame(h, BH_CID_ATT, buf, n, byte());
			break;
		}
		case 2:
		case 3: { // an answer to what we asked
			struct bh_att_bearer *b = &A.bearer[byte() % BH_CONN_MAX];
			if (!b->ch || !b->req_len)
				break;
			size_t n;
			if (op % 12 == 2) {
				n = 1 + take(buf + 1, BH_ATT_MTU - 1);
				buf[0] = (uint8_t)(b->req[0] + 1);
			} else {
				const uint8_t codes[] = { 0x0A, 0x05, 0x06, 0x0E, 0x07 };
				buf[0] = 0x01;
				buf[1] = b->req[0];
				buf[2] = byte();
				buf[3] = 0;
				buf[4] = codes[byte() % 5];
				n = 5;
			}
			rig_frame(b->handle, BH_CID_ATT, buf, n, 0);
			break;
		}
		case 4: { // a request, a command or an indication to us
			const uint8_t ops[] = { 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0E, 0x10, 0x12, 0x16, 0x1D };
			size_t n = take(buf + 1, 40);
			buf[0] = ops[byte() % sizeof ops];
			rig_frame(h, BH_CID_ATT, buf, n + 1, 0);
			break;
		}
		case 5: { // a well formed request over small handles
			const uint8_t ops[] = { 0x04, 0x06, 0x08, 0x0C, 0x0E, 0x10 };
			const uint16_t types[] = { 0x2800, 0x2801, 0x2803, 0x2A00, 0x2A01, 0x2A50, 0x1800 };
			uint8_t r[16] = { ops[byte() % sizeof ops], byte() % 9, 0, byte() % 9, 0 };
			size_t n = 5;
			uint16_t t = types[byte() % 7];
			if (r[0] == 0x06 || r[0] == 0x08 || r[0] == 0x10) {
				r[5] = (uint8_t)t, r[6] = (uint8_t)(t >> 8);
				n = 7;
				if (r[0] == 0x06)
					n += take(r + 7, 8);
			} else if (r[0] == 0x0E) {
				n = 5;
			}
			rig_frame(h, BH_CID_ATT, r, n, 0);
			break;
		}
		case 6: {
			char name[300];
			size_t n = take((uint8_t *)name, sizeof name - 1);
			name[n] = 0;
			bh_att_set_name(&A, name);
			break;
		}
		case 7:
			rig_tick((uint64_t)byte() * SEC / 4);
			bh_att_tick(&A, g_now);
			rig_run();
			break;
		case 8:
			if (byte() & 1) {
				if (bh_link_find(&L, h))
					rig_unlink(h);
			} else if (!bh_link_find(&L, h)) {
				rig_le(h, li == 0);
			}
			break;
		case 9:
			R.stall = !R.stall;
			rig_run();
			break;
		case 10: { // an answer of the right shape, to carry the browse further
			struct bh_att_bearer *b = &A.bearer[byte() % BH_CONN_MAX];
			if (!b->ch || !b->req_len)
				break;
			size_t n = 0;
			uint16_t from = (uint16_t)(b->req[1] | b->req[2] << 8);
			if (b->req[0] == 0x02) {
				uint8_t r[3] = { 0x03, byte(), byte() % 3 };
				memcpy(buf, r, n = 3);
			} else if (b->req[0] == 0x10) {
				uint16_t end = (uint16_t)(from + byte() % 8);
				uint8_t r[8] = { 0x11, 6, (uint8_t)from, (uint8_t)(from >> 8), (uint8_t)end, (uint8_t)(end >> 8),
						 byte() % 4 ? 0x0A : byte(), 0x18 };
				memcpy(buf, r, n = 8);
			} else if (b->req[0] == 0x08) {
				size_t v = take(buf + 4, 252);
				if (b->req[5] == 0x50 && byte() % 2) {
					memset(buf + 4, 0, 7);
					buf[4] = byte() % 4;
					v = 7;
				}
				buf[0] = 0x09;
				buf[1] = (uint8_t)(v + 2);
				buf[2] = (uint8_t)from;
				buf[3] = (uint8_t)(from >> 8);
				n = 4 + v;
			} else {
				n = 1 + take(buf + 1, BH_ATT_MTU - 1);
				buf[0] = 0x0D;
			}
			if (byte() % 8 == 0 && n)
				buf[byte() % n] ^= byte();
			rig_frame(b->handle, BH_CID_ATT, buf, n, 0);
			break;
		}
		case 11: { // the controller takes no more, until case 9
			uint8_t junk[27] = { 23, 0, 0x99, 0x09 }; // a frame for no channel, one fragment
			R.stall = true;
			// (not into the middle of a frame of ours that is on its way)
			for (unsigned i = 0; i < 500 && !R.h[h].got && bh_hci_acl_send(&H, h, junk, sizeof junk) == 0; i++)
				;
			break;
		}
		}
		if (R.broken)
			abort();
	}
	R.stall = false;
	rig_run();
	for (unsigned i = 0; i < 2; i++)
		bh_l2cap_link_down(&C, handles[i], g_now);
	bh_att_tick(&A, g_now);
	if (finished != started)
		abort();
	return 0;
}
