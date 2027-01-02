// The real controller core, links and L2CAP over a controller that does as it is told:
// every command succeeds, connections and the other side's data are injected as events
// and ACL packets, and what we send is put together again into L2CAP frames. Buffers
// come back only when the rig says so.
#pragma once
#include "core/hci_wire.h"
#include "proto/l2cap.h"
#include <stdlib.h>
#include <string.h>

#define MS UINT64_C(1000000)
#define SEC (1000 * MS)
static uint64_t g_now = 1000 * SEC;

static struct bh_hci H;
static struct bh_links L;
static struct bh_l2cap C;

#define RIG_PDUS 512
#define RIG_HANDLES 0x50
struct pdu {
	uint16_t handle, cid, len;
	uint8_t data[BH_L2CAP_MTU + 4];
};
static struct {
	uint8_t cmd[64][64];
	int n_cmd, answered;
	uint8_t last_update[14]; // LE_Connection_Update's parameters
	int updates, disconnects;
	struct pdu pdu[RIG_PDUS];
	unsigned n_pdu, taken;
	struct {
		uint8_t buf[BH_L2CAP_MTU + 8];
		unsigned got;
		unsigned held; // ACL packets not yet given back
	} h[RIG_HANDLES];
	bool stall; // the controller keeps its buffers
	bool broken; // something we sent was not well formed
	unsigned acl_len, le_len;
	uint16_t fail_op;   // this command is answered with fail_status
	uint8_t fail_status;
	uint16_t break_op;  // the transport breaks when this command is sent
	bool mute;          // commands are not answered
	bool break_acl;     // the transport breaks when data is sent
} R;

// What the layers above L2CAP's owner add; any may be NULL.
static struct {
	void (*cmd_done)(uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len);
	void (*event)(uint8_t code, const uint8_t *p, size_t len);
	void (*state)(enum bh_hci_state);
	void (*down)(uint16_t handle);
	void (*encrypted)(const struct bh_link *, int status);
	void (*ltk)(const struct bh_link *, const uint8_t rand[8], uint16_t ediv); // NULL: no key
} HOOK;

static void rig_feed(const void *pkt, size_t len)
{
	uint8_t *e = malloc(len);
	memcpy(e, pkt, len); // an exact-size copy: a read past it traps
	bh_hci_rx(&H, e, len, g_now);
	free(e);
}
static void rig_event(uint8_t code, const uint8_t *pr, size_t n)
{
	uint8_t p[3 + 255] = { BH_H4_EVENT, code, (uint8_t)n };
	if (n)
		memcpy(p + 3, pr, n);
	rig_feed(p, 3 + n);
}

static int rig_send(void *ctx, const uint8_t *h4, size_t len)
{
	(void)ctx;
	if (h4[0] == BH_H4_COMMAND) {
		if (R.break_op && (h4[1] | h4[2] << 8) == R.break_op)
			return -1;
		if (R.n_cmd - R.answered < 64 && len <= 64)
			memcpy(R.cmd[R.n_cmd++ % 64], h4, len);
		return 0;
	}
	if (h4[0] == BH_H4_ACL && R.break_acl)
		return -1;
	if (h4[0] != BH_H4_ACL || len < 5) {
		R.broken = true;
		return 0;
	}
	unsigned hf = (unsigned)(h4[1] | h4[2] << 8), h = hf & BH_ACL_HANDLE_MASK;
	unsigned n = (unsigned)(h4[3] | h4[4] << 8);
	if (h >= RIG_HANDLES || n != len - 5) {
		R.broken = true;
		return 0;
	}
	R.h[h].held++;
	if ((hf & BH_ACL_PB_MASK) != BH_ACL_PB_CONT) {
		if (R.h[h].got)
			R.broken = true; // the last frame never ended
		R.h[h].got = 0;
	} else if (!R.h[h].got) {
		R.broken = true;
	}
	if (R.h[h].got + n > sizeof R.h[h].buf) {
		R.broken = true;
		R.h[h].got = 0;
		return 0;
	}
	memcpy(R.h[h].buf + R.h[h].got, h4 + 5, n);
	R.h[h].got += n;
	uint8_t *b = R.h[h].buf;
	if (R.h[h].got >= 4 && R.h[h].got >= 4u + (unsigned)(b[0] | b[1] << 8)) {
		struct pdu *p = &R.pdu[R.n_pdu++ % RIG_PDUS];
		p->handle = (uint16_t)h;
		p->cid = (uint16_t)(b[2] | b[3] << 8);
		p->len = (uint16_t)(b[0] | b[1] << 8);
		if (R.h[h].got != 4u + p->len || p->len > sizeof p->data)
			R.broken = true;
		else
			memcpy(p->data, b + 4, p->len);
		R.h[h].got = 0;
	}
	return 0;
}

static bool rig_status_command(uint16_t op)
{
	return op == BH_OP_CREATE_CONNECTION || op == BH_OP_DISCONNECT || op == BH_OP_ACCEPT_CONNECTION_REQUEST ||
	       op == BH_OP_REJECT_CONNECTION_REQUEST || op == BH_OP_LE_CREATE_CONNECTION ||
	       op == BH_OP_LE_ENABLE_ENCRYPTION || op == BH_OP_LE_CONNECTION_UPDATE ||
	       op == BH_OP_AUTHENTICATION_REQUESTED || op == BH_OP_SET_CONNECTION_ENCRYPTION ||
	       op == BH_OP_READ_REMOTE_EXTENDED_FEATURES;
}

static void rig_supported(uint8_t *mask, unsigned octet, unsigned bit) { mask[octet] |= (uint8_t)(1u << bit); }

static void rig_answer(const uint8_t *c)
{
	uint16_t op = (uint16_t)(c[1] | c[2] << 8);
	if (op == BH_OP_LE_CONNECTION_UPDATE) { // 7.8.18
		memcpy(R.last_update, c + 4, sizeof R.last_update);
		R.updates++;
	}
	if (op == BH_OP_DISCONNECT)
		R.disconnects++;
	if (rig_status_command(op)) {
		uint8_t p[4] = { op == R.fail_op ? R.fail_status : 0, 8, (uint8_t)op, (uint8_t)(op >> 8) };
		rig_event(BH_EV_COMMAND_STATUS, p, 4);
		return;
	}
	uint8_t p[4 + 64] = { 8, (uint8_t)op, (uint8_t)(op >> 8), op == R.fail_op ? R.fail_status : 0 };
	uint8_t *r = p + 4;
	size_t n = 0;
	switch (op) {
	case BH_OP_READ_LOCAL_VERSION:
		n = 8;
		break;
	case BH_OP_READ_LOCAL_COMMANDS:
		n = 64;
		rig_supported(r, BH_CMD_SET_EVENT_MASK);
		rig_supported(r, BH_CMD_READ_CLASS_OF_DEVICE);
		rig_supported(r, BH_CMD_READ_BUFFER_SIZE);
		rig_supported(r, BH_CMD_READ_BD_ADDR);
		rig_supported(r, BH_CMD_LE_SET_EVENT_MASK);
		rig_supported(r, BH_CMD_LE_READ_BUFFER_SIZE);
		break;
	case BH_OP_READ_LOCAL_FEATURES:
		r[4] = 0x40; // LE
		n = 8;
		break;
	case BH_OP_READ_BD_ADDR:
		memset(r, 0x11, 6);
		n = 6;
		break;
	case BH_OP_READ_BUFFER_SIZE:
		r[0] = (uint8_t)R.acl_len;
		r[1] = (uint8_t)(R.acl_len >> 8);
		r[3] = 8;
		n = 7;
		break;
	case BH_OP_LE_READ_BUFFER_SIZE:
		r[0] = (uint8_t)R.le_len;
		r[1] = (uint8_t)(R.le_len >> 8);
		r[2] = 8;
		n = 3;
		break;
	case BH_OP_LE_READ_LOCAL_FEATURES:
		n = 8;
		break;
	case BH_OP_LE_READ_ACCEPT_LIST_SIZE:
		n = 1;
		break;
	case BH_OP_READ_CLASS_OF_DEVICE:
		n = 3;
		break;
	case BH_OP_READ_ENCRYPTION_KEY_SIZE: // 7.5.7: handle, key size
		r[0] = c[4];
		r[1] = c[5];
		r[2] = 16;
		n = 3;
		break;
	}
	rig_event(BH_EV_COMMAND_COMPLETE, p, 4 + n);
}

// Gives back what the controller holds for one connection.
static void rig_credit(uint16_t h)
{
	unsigned n = R.h[h].held;
	if (!n)
		return;
	R.h[h].held = 0;
	uint8_t p[5] = { 1, (uint8_t)h, (uint8_t)(h >> 8), (uint8_t)n, (uint8_t)(n >> 8) };
	rig_event(BH_EV_NUM_COMPLETED_PACKETS, p, 5);
}

// Lets everything happen that happens without time passing.
static void rig_run(void)
{
	for (int guard = 0; guard < 4000; guard++) {
		bool did = false;
		while (!R.mute && R.answered < R.n_cmd) {
			rig_answer(R.cmd[R.answered++ % 64]);
			did = true;
		}
		for (unsigned h = 0; h < RIG_HANDLES && !R.stall; h++)
			if (R.h[h].held) {
				rig_credit((uint16_t)h);
				did = true;
			}
		if (bh_l2cap_next(&C) <= g_now) {
			bh_l2cap_tick(&C, g_now);
			did = true;
		}
		if (!did)
			return;
	}
	R.broken = true; // it never came to rest
}

[[maybe_unused]] static void rig_tick(uint64_t after)
{
	g_now += after;
	bh_hci_tick(&H, g_now);
	bh_links_tick(&L, g_now);
	bh_l2cap_tick(&C, g_now);
	rig_run();
}

// ---- the wiring the owner does ----
static void rig_cmd_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	(void)ctx;
	bh_links_cmd_done(&L, cookie, op, status, ret, len, g_now);
	if (HOOK.cmd_done)
		HOOK.cmd_done(cookie, op, status, ret, len);
}
static void rig_hci_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	(void)ctx;
	bh_links_event(&L, code, p, len, g_now);
	if (HOOK.event)
		HOOK.event(code, p, len);
}
static void rig_state(void *ctx, enum bh_hci_state s)
{
	(void)ctx;
	bh_links_hci_state(&L, s, g_now);
	if (HOOK.state)
		HOOK.state(s);
}
static void rig_acl(void *ctx, uint16_t handle, uint16_t flags, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_links_acl(&L, handle, flags, d, n, g_now);
}
static const struct bh_hci_io rig_hio = { .send = rig_send, .cmd_done = rig_cmd_done, .event = rig_hci_event,
					  .state = rig_state, .acl_rx = rig_acl };
static void rig_up(void *ctx, const struct bh_link *l)
{
	(void)ctx;
	bh_l2cap_link_up(&C, l, g_now);
}
static void rig_down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	(void)ctx, (void)reason;
	bh_l2cap_link_down(&C, l->handle, g_now);
	if (HOOK.down)
		HOOK.down(l->handle);
}
static bool rig_accept(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx, (void)addr, (void)cod;
	return true;
}
static void rig_link_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	(void)ctx;
	bh_l2cap_acl(&C, l->handle, first, d, n, g_now);
}
static void rig_encrypted(void *ctx, const struct bh_link *l, int status)
{
	(void)ctx;
	if (HOOK.encrypted)
		HOOK.encrypted(l, status);
}
static void rig_ltk(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	(void)ctx;
	if (HOOK.ltk)
		HOOK.ltk(l, rand, ediv);
	else
		bh_link_ltk_reply(&L, l->handle, NULL);
}
static const struct bh_link_io rig_lio = { .up = rig_up, .down = rig_down, .accept = rig_accept, .acl = rig_link_acl,
					   .encrypted = rig_encrypted, .ltk_wanted = rig_ltk };

static void rig_boot(void)
{
	memset(&R, 0, sizeof R);
	R.acl_len = 251;
	R.le_len = 27;
	bh_hci_init(&H, &rig_hio);
	bh_links_init(&L, &H, &rig_lio);
	bh_l2cap_init(&C, &H, &L);
	bh_hci_link(&H, true, g_now);
	rig_run();
	bh_link_connectable(&L, true, false);
	rig_run();
}

// ---- links, as the controller reports them ----
[[maybe_unused]] static void rig_classic(uint16_t h)
{
	uint8_t q[10] = { (uint8_t)h, 2, 3, 4, 5, 6, 0x04, 0x04, 0x24, 1 }; // 7.7.4
	rig_event(BH_EV_CONNECTION_REQUEST, q, sizeof q);
	rig_run();
	uint8_t c[11] = { 0, (uint8_t)h, (uint8_t)(h >> 8), (uint8_t)h, 2, 3, 4, 5, 6, 1, 0 }; // 7.7.3
	rig_event(BH_EV_CONNECTION_COMPLETE, c, sizeof c);
	rig_run();
}
[[maybe_unused]] static void rig_le(uint16_t h, bool central)
{
	uint8_t addr[6] = { (uint8_t)h, 9, 9, 9, 9, 0xC0 };
	if (central) {
		bh_link_connect(&L, BH_LE, addr, true, g_now);
		rig_run();
	}
	// 7.7.65.1: subevent, status, handle, role, address type, address, interval,
	// latency, timeout, clock accuracy
	uint8_t p[19] = { 1, 0, (uint8_t)h, (uint8_t)(h >> 8), central ? 0 : 1, 1 };
	memcpy(p + 6, addr, 6);
	rig_event(BH_EV_LE_META, p, sizeof p);
	rig_run();
}
static void rig_unlink(uint16_t h)
{
	uint8_t p[4] = { 0, (uint8_t)h, (uint8_t)(h >> 8), 0x13 }; // 7.7.5
	R.h[h].held = 0;
	R.h[h].got = 0;
	rig_event(BH_EV_DISCONNECTION_COMPLETE, p, sizeof p);
	rig_run();
}
[[maybe_unused]] static void rig_encrypt(uint16_t h)
{
	uint8_t p[4] = { 0, (uint8_t)h, (uint8_t)(h >> 8), 1 }; // 7.7.8
	rig_event(BH_EV_ENCRYPTION_CHANGE, p, sizeof p);
	rig_run();
}

// ---- the other side's data ----
// One ACL packet from the controller. Packet boundary flag 2: start, 1: continuation.
static void rig_acl_in(uint16_t h, bool first, const uint8_t *d, size_t n)
{
	uint8_t p[5 + BH_L2CAP_MTU + 64] = { BH_H4_ACL, (uint8_t)h, (uint8_t)((h >> 8) | (first ? 0x20 : 0x10)),
					     (uint8_t)n, (uint8_t)(n >> 8) };
	if (n > sizeof p - 5)
		return;
	if (n)
		memcpy(p + 5, d, n);
	rig_feed(p, 5 + n);
}
// A whole frame, in pieces of `frag` bytes (0: one piece).
[[maybe_unused]] static void rig_frame(uint16_t h, uint16_t cid, const uint8_t *d, size_t n, size_t frag)
{
	uint8_t f[4 + BH_L2CAP_MTU + 32] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)cid, (uint8_t)(cid >> 8) };
	if (n > sizeof f - 4)
		return;
	if (n)
		memcpy(f + 4, d, n);
	size_t all = n + 4, step = frag ? frag : all;
	for (size_t at = 0; at < all; at += step)
		rig_acl_in(h, at == 0, f + at, all - at < step ? all - at : step);
	rig_run();
}
