// The air between controllers: who is in range of whom, what is on its way, and the
// table of connections they share.
#include "int.h"

void btsim_air_init(struct btsim_air *air) { memset(air, 0, sizeof *air); }

void btsim_air_join(struct btsim_air *air, struct btsim *s)
{
	if (s->air || air->n >= BTSIM_AIR_MAX) // the caller's mistake, not input
		return;
	s->air = air;
	s->air_index = (uint8_t)air->n;
	air->dev[air->n++] = s;
}

void btsim_air_saw(struct btsim_air *air, uint64_t now)
{
	if (air && now > air->now)
		air->now = now;
}

static bool between(const struct btsim_link *l, const struct btsim *a, const struct btsim *b)
{
	return (l->end[0] == a && l->end[1] == b) || (l->end[0] == b && l->end[1] == a);
}

void btsim_air_cut(struct btsim_air *air, struct btsim *a, struct btsim *b)
{
	if (a->air != air || b->air != air)
		return;
	air->cut[a->air_index][b->air_index] = air->cut[b->air_index][a->air_index] = true;
	for (unsigned i = 0; i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &air->link[i];
		if (l->state == LK_UP && !l->lost_at && between(l, a, b))
			l->lost_at = air->now + l->supervision;
	}
}

void btsim_air_restore(struct btsim_air *air, struct btsim *a, struct btsim *b)
{
	if (a->air != air || b->air != air)
		return;
	air->cut[a->air_index][b->air_index] = air->cut[b->air_index][a->air_index] = false;
	for (unsigned i = 0; i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &air->link[i];
		if (l->state == LK_UP && between(l, a, b) && l->lost_at > air->now)
			l->lost_at = 0;
	}
}

bool btsim_reach(const struct btsim *s, unsigned other)
{
	return s->air && other < s->air->n && !BH_BOUND(BH_B_SIM_CUT, s->air->cut[s->air_index][other]);
}

struct btsim *btsim_other(const struct btsim *s, unsigned i)
{
	if (!s->air || i >= s->air->n || i == s->air_index || !btsim_reach(s, i))
		return NULL;
	return s->air->dev[i];
}

void btsim_post(struct btsim *to, const struct btsim *from, uint32_t link_id, uint8_t kind, uint8_t code,
		const void *data, size_t len, uint64_t at)
{
	if (BH_BOUND(BH_B_SIM_INBOX, to->in_n >= BTSIM_INBOX)) {
		to->st.inbox_full++;
		return;
	}
	// The second cannot happen: events are at most 255 bytes, ACL data is checked.
	if (to->in_n >= BTSIM_INBOX || len > sizeof to->inbox[0].data)
		return;
	struct btsim_msg *m = &to->inbox[to->in_n++];
	m->at = at;
	m->link_id = link_id;
	m->kind = kind;
	m->code = code;
	m->from = from->air_index;
	m->len = (uint16_t)len;
	if (len)
		memcpy(m->data, data, len);
}

struct btsim_link *btsim_link_new(struct btsim_air *air)
{
	for (unsigned i = 0; i < BTSIM_AIR_LINKS; i++) {
		struct btsim_link *l = &air->link[i];
		if (l->state == LK_FREE) {
			memset(l, 0, sizeof *l);
			l->id = ++air->next_id;
			return l;
		}
	}
	return NULL;
}

struct btsim_link *btsim_link_by_id(struct btsim_air *air, uint32_t id)
{
	for (unsigned i = 0; air && i < BTSIM_AIR_LINKS; i++)
		if (air->link[i].state != LK_FREE && air->link[i].id == id)
			return &air->link[i];
	return NULL;
}
