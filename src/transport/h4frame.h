// Where one H4 packet ends in a byte stream (Vol 4 Part A; headers Vol 4 Part E 5.4).
#pragma once
#include "core/hci_wire.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BH_H4_MAX 4100u // type byte, header and the largest payload accepted

// The length of the packet starting at p, 0 if more bytes are needed to tell, -1 if
// this cannot be a packet from that side. from_host: commands instead of events.
static inline int bh_h4_frame(const uint8_t *p, size_t n, bool from_host)
{
	size_t head, body;
	if (n < 1)
		return 0;
	switch (p[0]) {
	case BH_H4_COMMAND: // opcode (2), length
		if (!from_host)
			return -1;
		head = 4;
		if (n < head)
			return 0;
		body = p[3];
		break;
	case BH_H4_EVENT: // code, length
		if (from_host)
			return -1;
		head = 3;
		if (n < head)
			return 0;
		body = p[2];
		break;
	case BH_H4_ACL: // handle (2), length (2)
		head = 5;
		if (n < head)
			return 0;
		body = (size_t)(p[3] | p[4] << 8);
		break;
	case BH_H4_SCO: // handle (2), length
		head = 4;
		if (n < head)
			return 0;
		body = p[3];
		break;
	case BH_H4_ISO: // handle (2), length (14 bits)
		head = 5;
		if (n < head)
			return 0;
		body = (size_t)(p[3] | (p[4] & 0x3F) << 8);
		break;
	default:
		return -1;
	}
	return head + body > BH_H4_MAX ? -1 : (int)(head + body);
}
