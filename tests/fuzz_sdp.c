// libFuzzer: the input is a script of what the other side of SDP sends (as server to our
// client, and as client to our server), what the user does and what the controller does.
// Checked throughout: what we send is well formed and no longer than was allowed, and
// every browse that was started ends exactly once.
//
// build/fuzz_sdp -max_total_time=60
#include "sdp_rig.h"

static const uint16_t handles[] = { 0x41, 0x42 };
static unsigned started, finished;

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
	if (byte() & 1)
		n *= 5;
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

static void done(void *arg, int err, const struct bh_services *r)
{
	(void)arg;
	if (err > 0 || r->n_uuids > BH_DEV_UUIDS || (r->cut && r->n_uuids != BH_DEV_UUIDS) ||
	    (r->has_id && r->id.source != 1 && r->id.source != 2) || r->name[0] || r->has_appearance)
		abort();
	if (++finished > started)
		abort();
	if (byte() % 8 == 1 && started < 1000 && bh_sdp_browse(&S, handles[byte() % 2], done, NULL, g_now) == 0)
		started++;
}

// Our CIDs of the channels that are open or being opened.
static uint16_t some_cid(uint8_t pick) { return C.chan[pick % BH_CHANNELS_MAX].scid; }

// Every frame we sent since the last time: the server's answers keep to their sizes.
static void check_sent(void)
{
	const struct pdu *p;
	while ((p = rig_next_pdu()))
		for (unsigned i = 0; i < BH_CHANNELS_MAX; i++) {
			const struct bh_l2cap_chan *c = &C.chan[i];
			if (c->state && c->incoming && c->dcid == p->cid && c->mtu_out && p->len > c->mtu_out)
				abort();
		}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	in.p = data;
	in.n = size;
	started = finished = 0;
	seen = 0;
	g_now = 1000 * SEC;
	rig_boot();
	const struct bh_device_id id = { 2, 3, 4, 5 };
	bh_sdp_init(&S, &C, byte() & 1 ? &id : NULL);
	rig_classic(handles[0]);
	rig_classic(handles[1]);
	while (in.n) {
		check_sent();
		if (bh_sdp_next(&S) < g_now && bh_sdp_next(&S) != 0) // a deadline that was passed by
			bh_sdp_tick(&S, g_now);
		uint8_t op = byte();
		uint16_t h = handles[byte() % 2];
		static uint8_t buf[BH_L2CAP_MTU];
		switch (op % 15) {
		case 0:
			if (bh_sdp_browse(&S, h, done, NULL, g_now) == 0)
				started++;
			rig_run();
			break;
		case 1:
			seen = R.n_pdu > RIG_PDUS ? R.n_pdu - RIG_PDUS : 0;
			peer_accepts(h, (uint16_t)(48 + byte() * 4));
			break;
		case 2:
			peer_opens(h, (uint16_t)(0x60 + byte() % 24), (uint16_t)(48 + byte() * 4));
			break;
		case 3: { // anything on a channel
			size_t n = take(buf, sizeof buf);
			rig_frame(h, some_cid(byte()), buf, n, byte());
			break;
		}
		case 4:   // an answer to what we asked
		case 5: { // with well formed counts around it
			struct bh_sdp_job *j = &S.job[byte() % (BH_CONN_MAX + 1)];
			if (!j->state || !j->ch)
				break;
			size_t n;
			if (op % 13 == 4) {
				n = take(buf + 5, sizeof buf - 5);
				buf[0] = byte() % 8 == 0 ? byte() : 0x07;
			} else {
				size_t nd = take(buf + 7, 600);
				size_t nc = byte() % 20;
				buf[7 + nd] = (uint8_t)nc;
				memset(buf + 8 + nd, byte() & 3, nc);
				buf[0] = 0x07;
				buf[5] = (uint8_t)(nd >> 8);
				buf[6] = (uint8_t)nd;
				n = nd + nc + 3;
			}
			buf[1] = (uint8_t)(j->tid >> 8);
			buf[2] = (uint8_t)j->tid;
			buf[3] = (uint8_t)(n >> 8);
			buf[4] = (uint8_t)n;
			rig_frame(j->handle, some_cid((uint8_t)(j->ch & 0xFF)), buf, n + 5, 0);
			break;
		}
		case 6:   // a request to our server
		case 7: { // one that carries the continuation state it was given
			size_t n = take(buf + 5, 200);
			buf[0] = byte() % 4 == 0 ? byte() : (uint8_t)(2 + 2 * (byte() % 3));
			buf[1] = 0;
			buf[2] = byte();
			uint8_t pick = byte();
			if (op % 13 == 7) {
				const struct bh_sdp_peer *q = &S.peer[pick % BH_SDP_CHANNELS];
				if (q->ch && q->offset) {
					uint8_t *c = buf + 5 + n;
					c[0] = 6;
					c[1] = (uint8_t)(q->offset >> 8);
					c[2] = (uint8_t)q->offset;
					c[3] = (uint8_t)(q->hash >> 24);
					c[4] = (uint8_t)(q->hash >> 16);
					c[5] = (uint8_t)(q->hash >> 8);
					c[6] = (uint8_t)q->hash;
					n += 7;
				}
			}
			buf[3] = (uint8_t)(n >> 8);
			buf[4] = (uint8_t)n;
			rig_frame(h, some_cid(pick), buf, n + 5, 0);
			break;
		}
		case 8:
			rig_tick((uint64_t)byte() * SEC / 4);
			break;
		case 9:
			if (byte() & 1) {
				if (bh_link_find(&L, h))
					rig_unlink(h);
			} else if (!bh_link_find(&L, h)) {
				rig_classic(h);
			}
			break;
		case 10:
			R.stall = !R.stall;
			rig_run();
			break;
		case 11:
			bh_l2cap_close(&C, C.chan[byte() % BH_CHANNELS_MAX].state
						   ? (int)(C.chan[0].gen << 8)
						   : 0);
			rig_run();
			break;
		case 12: {
			struct el e = { 0 };
			size_t n = take(buf, 300);
			el_raw(&e, "\x35", 1);
			el_byte(&e, (unsigned)(n < 255 ? n : 255));
			el_raw(&e, buf, n < 255 ? n : 255);
			struct bh_sdp_job *j = &S.job[byte() % (BH_CONN_MAX + 1)];
			if (!j->state || !j->ch)
				break;
			static uint8_t f[BH_L2CAP_MTU];
			size_t m = e.n + 3;
			f[0] = 7, f[1] = (uint8_t)(j->tid >> 8), f[2] = (uint8_t)j->tid;
			f[3] = (uint8_t)(m >> 8), f[4] = (uint8_t)m;
			f[5] = (uint8_t)(e.n >> 8), f[6] = (uint8_t)e.n;
			memcpy(f + 7, e.d, e.n);
			f[7 + e.n] = 0;
			rig_frame(j->handle, some_cid((uint8_t)(j->ch & 0xFF)), f, m + 5, 0);
			break;
		}
		case 13: { // a good request, with a few of its bytes changed
			static const uint8_t good[3][20] = {
				{ 2, 0, 1, 0, 8, 0x35, 3, 0x19, 0x10, 0x02, 0, 10, 0 },
				{ 4, 0, 1, 0, 14, 0, 1, 0, 0, 0, 30, 0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF, 0 },
				{ 6, 0, 1, 0, 15, 0x35, 3, 0x19, 0x10, 0x02, 0, 30, 0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF, 0 },
			};
			static const uint8_t len[3] = { 13, 19, 20 };
			unsigned k = byte() % 3;
			size_t n = len[k];
			memcpy(buf, good[k], n);
			for (unsigned i = byte() % 4; i; i--)
				buf[byte() % n] = byte();
			const struct bh_sdp_peer *q = &S.peer[byte() % BH_SDP_CHANNELS];
			if (q->ch && q->offset && byte() & 1) { // the state it gave
				uint8_t *c = buf + n - 1;
				c[0] = 6;
				c[1] = (uint8_t)(q->offset >> 8);
				c[2] = (uint8_t)q->offset;
				c[3] = (uint8_t)(q->hash >> 24);
				c[4] = (uint8_t)(q->hash >> 16);
				c[5] = (uint8_t)(q->hash >> 8);
				c[6] = (uint8_t)q->hash;
				n += 6;
				buf[4] = (uint8_t)(n - 5);
			}
			rig_frame(h, some_cid(byte()), buf, n, 0);
			break;
		}
		case 14: { // the controller takes no more, until case 10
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
	g_now += 2 * BH_SDP_TIMEOUT_NS;
	bh_sdp_tick(&S, g_now);
	rig_run();
	for (unsigned i = 0; i < 2; i++)
		bh_l2cap_link_down(&C, handles[i], g_now);
	bh_sdp_tick(&S, g_now);
	if (finished != started)
		abort();
	return 0;
}
