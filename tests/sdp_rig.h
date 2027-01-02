// The other side of an L2CAP channel on PSM 1, for SDP tests, on top of l2cap_rig.h:
// answering the channel we open, opening one to us, and data elements to fill answers
// with (Core 6.0 Vol 3 Part B 3).
#pragma once
#include "l2cap_rig.h"
#include "core/adv.h"
#include "proto/sdp.h"

#define PEER_CID 0x0070
static struct bh_sdp S;
static unsigned seen; // of R.pdu

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
[[maybe_unused]] static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

static void rig_sig(uint16_t h, uint8_t code, uint8_t ident, const uint8_t *d, size_t n)
{
	uint8_t f[64] = { code, ident, (uint8_t)n, (uint8_t)(n >> 8) };
	memcpy(f + 4, d, n);
	rig_frame(h, 1, f, 4 + n, 0);
}

// The next frame we sent, or NULL.
static const struct pdu *rig_next_pdu(void)
{
	if (seen == R.n_pdu)
		return NULL;
	return &R.pdu[seen++ % RIG_PDUS];
}

// The next signaling command we sent with this code, skipping others: its data.
static const uint8_t *rig_find_sig(uint8_t code, uint8_t *ident)
{
	const struct pdu *p;
	while ((p = rig_next_pdu()))
		if (p->cid == 1 && p->len >= 4 && p->data[0] == code) {
			*ident = p->data[1];
			return p->data + 4;
		}
	return NULL;
}

// Both configurations of the channel we know as `ours`, the peer taking `mtu`.
static bool peer_configures(uint16_t h, uint16_t ours, uint16_t mtu)
{
	uint8_t ident;
	const uint8_t *d = rig_find_sig(0x04, &ident);
	if (!d)
		return false;
	const uint8_t req[8] = { (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0, 1, 2, (uint8_t)mtu, (uint8_t)(mtu >> 8) };
	rig_sig(h, 0x04, 30, req, sizeof req);
	const uint8_t rsp[6] = { (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0, 0, 0 };
	rig_sig(h, 0x05, ident, rsp, sizeof rsp);
	return true;
}

// Answers the Connection Request we sent: our CID, or 0 if there is none.
static uint16_t peer_accepts(uint16_t h, uint16_t mtu)
{
	uint8_t ident;
	const uint8_t *d = rig_find_sig(0x02, &ident);
	if (!d || rd16(d) != BH_PSM_SDP)
		return 0;
	uint16_t ours = rd16(d + 2);
	const uint8_t rsp[8] = { PEER_CID, 0, (uint8_t)ours, (uint8_t)(ours >> 8), 0, 0, 0, 0 };
	rig_sig(h, 0x03, ident, rsp, sizeof rsp);
	return peer_configures(h, ours, mtu) ? ours : 0;
}

// The peer opens a channel to PSM 1: our CID, or 0 if refused.
static uint16_t peer_opens(uint16_t h, uint16_t theirs, uint16_t mtu)
{
	const uint8_t req[4] = { BH_PSM_SDP, 0, (uint8_t)theirs, (uint8_t)(theirs >> 8) };
	seen = R.n_pdu;
	rig_sig(h, 0x02, 9, req, sizeof req);
	uint8_t ident;
	const uint8_t *d = rig_find_sig(0x03, &ident);
	if (!d || rd16(d + 4) != 0)
		return 0;
	uint16_t ours = rd16(d);
	return peer_configures(h, ours, mtu) ? ours : 0;
}

// ---- data elements ----
struct el {
	size_t n;
	uint8_t d[3 * BH_SDP_BYTES_MAX];
};
static void el_raw(struct el *e, const void *p, size_t n)
{
	if (n && e->n + n <= sizeof e->d) {
		memcpy(e->d + e->n, p, n);
		e->n += n;
	}
}
static void el_byte(struct el *e, unsigned v)
{
	uint8_t b = (uint8_t)v;
	el_raw(e, &b, 1);
}
static void el_be16(struct el *e, unsigned v)
{
	el_byte(e, v >> 8);
	el_byte(e, v);
}
[[maybe_unused]] static void el_u16(struct el *e, unsigned v)
{
	el_byte(e, 0x09);
	el_be16(e, v);
}
[[maybe_unused]] static void el_u32(struct el *e, uint32_t v)
{
	el_byte(e, 0x0A);
	el_be16(e, v >> 16);
	el_be16(e, v & 0xFFFF);
}
[[maybe_unused]] static void el_uuid16(struct el *e, unsigned v)
{
	el_byte(e, 0x19);
	el_be16(e, v);
}
// A sequence with a 16 bit length, filled in by el_end().
[[maybe_unused]] static size_t el_seq(struct el *e)
{
	el_byte(e, 0x36);
	el_be16(e, 0);
	return e->n;
}
[[maybe_unused]] static void el_end(struct el *e, size_t at)
{
	e->d[at - 2] = (uint8_t)((e->n - at) >> 8);
	e->d[at - 1] = (uint8_t)(e->n - at);
}
