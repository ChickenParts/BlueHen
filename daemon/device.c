// The device manager: see device.h.
//
// The callbacks of the protocol code only record what happened. What follows from it is
// done in bh_dm_pump(), which every entry from outside ends in: connections are made one
// at a time and with discovery quiet, links are encrypted or ended, and discovery's
// pause and watch and whether we can be called are derived from the state, each time
// anew. Nothing is "switched back" anywhere.
//
// Keys are in the device table, in a pairing's pending record and in the scratch bond
// handed to the pairing code; each is wiped when it is no longer needed. Nothing here
// prints one, or a passkey, or a PIN.
#include "bluehen/crypto.h"
#include "core/bound.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include "core/ssp.h"
#include "core/adv.h"
#include "proto/att.h"
#include "proto/l2cap.h"
#include "proto/sdp.h"
#include "proto/smp.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "service_int.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define DEVS (BH_BONDS_MAX + BH_CONN_MAX + BH_DEV_OPS)
#define SAVES (2 * BH_STORE_QUEUE)
#define KINDS 2 // BH_CLASSIC, BH_LE
#define APPEARANCE_COMPUTER 0x0080
#define RETRY_NS (100 * BH_MS)

struct dev_link {
	bool up, incoming, accepting, secured, securing, dropping;
	uint16_t handle;
	uint8_t air[6]; // the address on the link, which for LE may be a private one
	bool air_random;
	uint64_t up_at, deadline; // deadline: to be encrypted, or to pair, by then; 0 none
	uint64_t secure_at;       // not before this; 0 at once
};

struct dev {
	bool used, on_disk, removing;
	bool user_disc; // the user disconnected it
	bool lost;      // classic: to be called back
	bool told;      // a failure nobody asked for has been reported
	bool irk_skip;  // another bond has the same IRK and this one's key did not fit
	unsigned fails;
	uint64_t not_before;
	uint8_t air[6]; // LE: as last heard
	bool air_random, connectable;
	uint64_t heard_at; // 0: not, or used up
	struct dev_link link[KINDS];
	struct bh_record rec; // rec.bond.addr and .random name the device
};

enum op_kind { OP_NONE, OP_PAIR, OP_CONNECT, OP_DISCONNECT, OP_REMOVE, OP_SET };
enum op_stage {
	AT_LINK,   // wants a link
	AT_SECURE, // the link is being encrypted
	AT_PAIR,   // the pairing is this one's
	AT_SAVE,   // the key store has it
	AT_DROP,   // waits for the links to go
	AT_END,    // the result waits to be given
};

struct op {
	enum op_kind kind;
	enum op_stage stage;
	struct dev *dev;
	enum bh_link_kind radio;
	struct bh_asker asker;
	bh_result_fn fn;
	void *arg;
	uint64_t order, deadline; // deadline: to be heard by then; 0 none
	int err;
	enum bh_pair_result result;
};

struct pairing {
	bool active, saving, asking;
	struct dev *dev;
	struct op *op; // NULL: started by the other side
	struct bh_asker asker;
	uint16_t handle;
	enum bh_link_kind radio;
	int cancel_err; // why we gave it up
	struct bh_record pending;
};

struct attempt {
	bool active, by_user, linking, cancelled;
	struct dev *dev;
	enum bh_link_kind radio;
	uint8_t air[6];
	bool air_random;
};

enum save_for { SAVE_PAIR = 1, SAVE_SET, SAVE_SERVICES, SAVE_REMOVE, SAVE_OWN };
struct save {
	enum save_for what; // 0: free
	struct bh_dm *dm;
	struct op *op;
	unsigned table; // which controller's table it belongs to
	uint8_t addr[6];
	bool random;
};

struct browse {
	struct bh_dm *dm;
	bool used;
	uint8_t addr[6];
	bool random;
	enum bh_link_kind radio;
};

struct rpa {
	bool used, pending, matched, submitting, answered, hit;
	uint8_t addr[6];
	uint8_t id[6]; // of the bond that matched, or that is being tried
	bool id_random;
	unsigned next, irks; // where the search is; the set of IRKs it is over
	uint64_t used_at;
	struct bh_dm *dm;
	struct bh_crypto_req req;
};

struct bh_dm {
	struct bh_service *sv;
	struct bh_links links;
	struct bh_l2cap l2cap;
	struct bh_ssp ssp;
	struct bh_smp smp;
	struct bh_sdp sdp;
	struct bh_att att;
	struct bh_crypto crypto;
	struct bh_store *store;
	bool store_ok; // it has a controller chosen and can be written
	bool ready, ended, downing, no_pin;
	unsigned in_ask, table, irks;
	uint8_t controller[6];
	bool have_controller;
	uint8_t own[6];
	bool need_own, have_own, own_set;
	bool visible_d, visible_p;
	uint64_t visible_until;
	uint64_t retry_at, order;
	int results_timer;
	struct bh_asker asker; // for pairing the other side starts; ask NULL: nobody
	struct dev dev[DEVS];
	struct op op[BH_DEV_OPS];
	struct pairing pairing;
	struct attempt attempt;
	struct save save[SAVES];
	struct browse browse[BH_CONN_MAX];
	struct rpa rpa[BH_RPA_CACHE];
	struct bh_bond view; // scratch for the pairing code's question about a bond
};

// ---- small things ----
static bool classic_bond(const struct dev *d) { return d->rec.bond.has_link_key; }
static bool le_bond(const struct dev *d) { return d->rec.bond.has_ltk || d->rec.bond.has_local_ltk; }
static bool bonded(const struct dev *d) { return classic_bond(d) || le_bond(d); }
static bool bonded_on(const struct dev *d, enum bh_link_kind k) { return k == BH_LE ? le_bond(d) : classic_bond(d); }
// What is worth a file of its own.
static bool keepable(const struct bh_record *r)
{
	return r->bond.has_link_key || r->bond.has_ltk || r->bond.has_local_ltk || r->trusted || r->blocked ||
	       r->alias[0];
}
static bool has_links(const struct dev *d)
{
	return d->link[0].up || d->link[1].up || d->link[0].accepting || d->link[1].accepting;
}
static bool secured(const struct dev *d)
{
	return (d->link[0].up && d->link[0].secured) || (d->link[1].up && d->link[1].secured);
}
static bool same_id(const struct dev *d, const uint8_t addr[6], bool random)
{
	return d->used && d->rec.bond.random == random && !memcmp(d->rec.bond.addr, addr, 6);
}

static int err_of(int rc)
{
	switch (rc) {
	case -BH_E_NOENT: return -ENOENT;
	case -BH_E_AGAIN: return -EAGAIN;
	case -BH_E_EXIST: return -EEXIST;
	case -BH_E_NODEV: return -ENODEV;
	case -BH_E_INVAL: return -EINVAL;
	case -BH_E_NOBUFS: return -ENOBUFS;
	default: return rc ? -EIO : 0;
	}
}

static struct dev *dev_find(struct bh_dm *m, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < DEVS; i++)
		if (same_id(&m->dev[i], addr, random))
			return &m->dev[i];
	return NULL;
}
static struct dev *dev_by_handle(struct bh_dm *m, uint16_t handle, enum bh_link_kind *k)
{
	for (unsigned i = 0; i < DEVS; i++)
		for (unsigned j = 0; j < KINDS; j++)
			if (m->dev[i].used && m->dev[i].link[j].up && m->dev[i].link[j].handle == handle) {
				*k = j;
				return &m->dev[i];
			}
	return NULL;
}

// The entry for this address, made if need be. NULL: the table is full.
static struct dev *dev_get(struct bh_dm *m, const uint8_t addr[6], bool random)
{
	struct dev *d = dev_find(m, addr, random);
	for (unsigned i = 0; !d && i < DEVS; i++)
		if (!m->dev[i].used) {
			d = &m->dev[i];
			bh_wipe(d, sizeof *d);
			d->used = true;
			memcpy(d->rec.bond.addr, addr, 6);
			d->rec.bond.random = random;
			const struct bh_device *seen = bh_disc_find(&m->sv->disc, addr, random);
			if (seen) {
				d->rec.classic = seen->classic;
				d->rec.le = seen->le;
			}
		}
	return d;
}

// What discovery knows of it, into a record.
static void take_seen(struct bh_dm *m, struct bh_record *r)
{
	const struct bh_device *s = bh_disc_find(&m->sv->disc, r->bond.addr, r->bond.random);
	if (!s)
		return;
	r->classic |= s->classic;
	r->le |= s->le;
	if (s->name[0])
		memcpy(r->name, s->name, sizeof r->name);
	if (s->has_cod)
		r->cod = s->cod;
	if (s->has_appearance)
		r->appearance = s->appearance;
}

// ---- what discovery's table is told ----
static void edit_entry(void *ctx, struct bh_device *e)
{
	const struct dev *d = ctx;
	const struct bh_record *r = &d->rec;
	e->bonded = bonded(d);
	e->connected = secured(d);
	e->classic |= r->classic || d->link[BH_CLASSIC].up;
	e->le |= r->le || d->link[BH_LE].up;
	if (!e->name[0])
		memcpy(e->name, r->name, sizeof e->name);
	if (!e->has_cod && r->cod) {
		e->cod = r->cod;
		e->has_cod = true;
	}
	if (!e->has_appearance && r->appearance) {
		e->appearance = r->appearance;
		e->has_appearance = true;
	}
	if (r->n_uuids > e->n_uuids) {
		memcpy(e->uuids, r->uuids, sizeof r->uuids);
		e->n_uuids = r->n_uuids;
	}
}
// `always`: the device is to be in the table, whatever is known of it.
static void publish_entry(struct bh_dm *m, struct dev *d, bool always)
{
	// While the controller is not there or going, its table is not ours to fill.
	if (!m->ready || m->downing)
		return;
	const struct bh_device *e = bh_disc_find(&m->sv->disc, d->rec.bond.addr, d->rec.bond.random);
	if (!e && !always && !keepable(&d->rec) && !secured(d))
		return;
	bh_disc_put(&m->sv->disc, d->rec.bond.addr, d->rec.bond.random, edit_entry, d, bh_now_ns());
}
static void publish(struct bh_dm *m, struct dev *d) { publish_entry(m, d, false); }

// ---- results ----
static void on_results(void *arg);
static void results_soon(struct bh_dm *m)
{
	if (!m->results_timer && !m->ended)
		m->results_timer = bh_loop_timer(m->sv->loop, bh_now_ns(), on_results, m);
}
static void complete(struct bh_dm *m, struct op *o, int err, enum bh_pair_result result)
{
	if (o->stage == AT_END)
		return;
	o->stage = AT_END;
	o->dev = NULL;
	o->err = err;
	o->result = result;
	o->order = ++m->order; // given in the order they were decided
	results_soon(m);
}
static void deliver(struct bh_dm *m)
{
	for (;;) {
		struct op *first = NULL;
		for (unsigned i = 0; i < BH_DEV_OPS; i++) {
			struct op *o = &m->op[i];
			if (o->kind && o->stage == AT_END && (!first || o->order < first->order))
				first = o;
		}
		if (!first)
			return;
		struct op o = *first;
		memset(first, 0, sizeof *first);
		if (o.fn)
			o.fn(o.arg, o.err, o.result);
	}
}
static void on_results(void *arg)
{
	struct bh_dm *m = arg;
	struct bh_service *sv = m->sv;
	m->results_timer = 0;
	deliver(m);
	bh_sv_settle(sv);
}

static struct op *op_of(struct bh_dm *m, const struct dev *d, enum op_kind kind)
{
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		if (m->op[i].kind == kind && m->op[i].stage != AT_END && m->op[i].dev == d)
			return &m->op[i];
	return NULL;
}
static struct op *op_new(struct bh_dm *m, enum op_kind kind, struct dev *d, bh_result_fn fn, void *arg)
{
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		if (!m->op[i].kind) {
			m->op[i] = (struct op){ .kind = kind, .stage = AT_LINK, .dev = d, .fn = fn, .arg = arg,
						.order = ++m->order };
			return &m->op[i];
		}
	return NULL;
}

// ---- links ----
static void drop(struct bh_dm *m, struct dev *d, enum bh_link_kind k, uint8_t reason)
{
	struct dev_link *l = &d->link[k];
	if (!l->up || l->dropping)
		return;
	l->dropping = true;
	bh_link_disconnect(&m->links, l->handle, reason, bh_now_ns());
}
static void drop_all(struct bh_dm *m, struct dev *d)
{
	drop(m, d, BH_CLASSIC, BH_ST_REMOTE_USER_TERMINATED);
	drop(m, d, BH_LE, BH_ST_REMOTE_USER_TERMINATED);
}
static void stop_attempt(struct bh_dm *m)
{
	struct attempt *a = &m->attempt;
	if (!a->active || a->cancelled)
		return;
	if (a->linking) {
		a->cancelled = true;
		bh_link_cancel(&m->links, bh_now_ns());
	} else {
		a->active = false;
	}
}

static uint64_t back_off(unsigned fails)
{
	uint64_t ns = BH_SEC;
	for (unsigned i = 1; i < fails && ns < BH_RECONNECT_MAX_NS; i++)
		ns *= 2;
	return ns < BH_RECONNECT_MAX_NS ? ns : BH_RECONNECT_MAX_NS;
}
static void failed_once(struct dev *d)
{
	d->fails++;
	d->not_before = bh_now_ns() + back_off(d->fails);
	// A lost classic device is not called for ever.
	if (BH_BOUND(BH_B_DEV_TRIES, d->lost && d->fails >= BH_RECONNECT_TRIES))
		d->lost = false;
}

static void tell_failed(struct bh_dm *m, struct dev *d, enum bh_pair_result result)
{
	struct bh_device out = { .random = d->rec.bond.random };
	memcpy(out.addr, d->rec.bond.addr, 6);
	const struct bh_device *e = bh_disc_find(&m->sv->disc, out.addr, out.random);
	if (e)
		out = *e;
	for (unsigned i = 0; i < m->sv->n_cb; i++)
		if (m->sv->cb[i].failed)
			m->sv->cb[i].failed(m->sv->cb[i].ctx, &out, result);
}

// ---- who may pair ----
static unsigned kept(const struct bh_dm *m)
{
	unsigned n = 0;
	for (unsigned i = 0; i < DEVS; i++)
		n += m->dev[i].used && m->dev[i].on_disk;
	return n;
}
static bool full_for(const struct bh_dm *m, const struct dev *d)
{
	return !(d && d->on_disk) && kept(m) >= BH_BONDS_MAX;
}
// Whether a device may start a pairing now.
static bool open_to_pairing(const struct bh_dm *m)
{
	if (!m->visible_p || !m->store_ok)
		return false;
	return !BH_BOUND(BH_B_DEV_NO_ASKER, !m->asker.ask);
}

// ---- encrypting with the key we have ----
static void secure_failed(struct bh_dm *m, struct dev *d, enum bh_link_kind k, enum bh_pair_result result)
{
	struct dev_link *l = &d->link[k];
	if (!l->securing)
		return;
	l->securing = false;
	l->deadline = 0;
	failed_once(d);
	// It was reached: calling it again would fail the same way.
	if (BH_BOUND(BH_B_DEV_LOST_KEY, result == BH_PAIR_NO_KEY_THERE))
		d->lost = false;
	if (result == BH_PAIR_NO_KEY_THERE && d->rec.bond.has_irk) {
		d->irk_skip = true;
		m->irks++;
	}
	struct op *o = op_of(m, d, OP_CONNECT);
	if (o) {
		complete(m, o, result == BH_PAIR_NO_KEY_THERE ? -EKEYREJECTED : -EACCES, result);
	} else if (!d->told && !m->downing) {
		d->told = true;
		tell_failed(m, d, result);
	}
	drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
}
static void secure(struct bh_dm *m, struct dev *d, enum bh_link_kind k)
{
	struct dev_link *l = &d->link[k];
	uint16_t handle = l->handle;
	l->securing = true;
	l->deadline = bh_now_ns() + BH_PAIR_TIMEOUT_NS;
	int rc = k == BH_LE ? bh_smp_secure(&m->smp, handle, bh_now_ns())
			    : bh_ssp_secure(&m->ssp, handle, bh_now_ns());
	if (rc == -BH_E_EXIST) {
		l->securing = false;
		l->secured = true;
		l->deadline = 0;
		publish(m, d);
	} else if (rc && rc != -BH_E_AGAIN) { // AGAIN: one is running already
		secure_failed(m, d, k, BH_PAIR_FAILED);
	}
}

// ---- pairing ----
static void end_pairing(struct bh_dm *m, int err, enum bh_pair_result result)
{
	struct pairing *p = &m->pairing;
	if (!p->active)
		return;
	struct op *o = p->op;
	struct dev *d = p->dev;
	struct bh_asker asker = p->asker;
	bool asking = p->asking;
	bh_wipe(p, sizeof *p);
	if (asking && asker.cancel)
		asker.cancel(asker.ctx);
	if (o)
		complete(m, o, err, result);
	else if (err && !m->downing)
		tell_failed(m, d, result);
}

static struct save *save_new(struct bh_dm *m, enum save_for what, const struct dev *d, struct op *o)
{
	for (unsigned i = 0; i < SAVES; i++)
		if (!m->save[i].what) {
			struct save *s = &m->save[i];
			*s = (struct save){ .what = what, .dm = m, .op = o, .table = m->table };
			if (d) {
				memcpy(s->addr, d->rec.bond.addr, 6);
				s->random = d->rec.bond.random;
			}
			return s;
		}
	return NULL;
}
static void save_done(void *arg, int err);
// Writes the record, for the purpose given. 0, or why not; done() follows only with 0.
static int store_record(struct bh_dm *m, enum save_for what, const struct dev *d, const struct bh_record *r,
			struct op *o)
{
	if (!m->store_ok)
		return -EROFS;
	struct save *s = save_new(m, what, d, o);
	if (!s)
		return -EAGAIN;
	int rc = keepable(r) ? bh_store_save(m->store, r, save_done, s)
			     : bh_store_remove(m->store, r->bond.addr, r->bond.random, save_done, s);
	if (rc)
		s->what = 0;
	return rc == -ENOBUFS ? -ENOSPC : rc;
}

// The record as it will be with this bond.
static void merge(struct bh_record *r, const struct bh_bond *b, enum bh_link_kind radio)
{
	struct bh_bond *k = &r->bond;
	memcpy(k->addr, b->addr, 6);
	k->random = b->random;
	if (radio == BH_CLASSIC) {
		r->classic = true;
		k->has_link_key = b->has_link_key;
		memcpy(k->link_key, b->link_key, 16);
		k->link_key_type = b->link_key_type;
		if (!k->has_ltk) {
			k->sc = b->sc;
			k->authenticated = b->authenticated;
		}
		return;
	}
	r->le = true;
	k->has_ltk = b->has_ltk;
	memcpy(k->ltk, b->ltk, 16);
	memcpy(k->rand, b->rand, 8);
	k->ediv = b->ediv;
	k->has_local_ltk = b->has_local_ltk;
	memcpy(k->local_ltk, b->local_ltk, 16);
	memcpy(k->local_rand, b->local_rand, 8);
	k->local_ediv = b->local_ediv;
	k->sc = b->sc;
	k->authenticated = b->authenticated;
	k->has_irk = b->has_irk;
	memcpy(k->irk, b->irk, 16);
}

static void paired(struct bh_dm *m, enum bh_pair_result result, const struct bh_bond *b)
{
	struct pairing *p = &m->pairing;
	struct dev *d = p->dev;
	enum bh_link_kind k = p->radio;
	if (result != BH_PAIR_OK || !b) {
		int err = p->cancel_err			       ? p->cancel_err
			  : result == BH_PAIR_NO_KEY_THERE     ? -EKEYREJECTED
			  : result == BH_PAIR_OK		       ? -ENOKEY
							       : -EACCES;
		drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
		end_pairing(m, err, result == BH_PAIR_OK ? BH_PAIR_FAILED : result);
		return;
	}
	// The identity the device gave may be another address than the one on the link.
	struct dev *id = dev_find(m, b->addr, b->random);
	// A device does not take the place of one that is kept, nor one that is kept another
	// name, by what it says of itself: that takes a removal first, by a person.
	if (BH_BOUND(BH_B_DEV_IDENTITY_TAKEN, id && id != d && (bonded(id) || id->rec.blocked)) ||
	    BH_BOUND(BH_B_DEV_IDENTITY_CHANGED, id != d && bonded(d))) {
		drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
		end_pairing(m, -EEXIST, BH_PAIR_FAILED);
		return;
	}
	p->pending = (id ? id : d)->rec;
	take_seen(m, &p->pending);
	merge(&p->pending, b, k);
	int rc = full_for(m, id ? id : d) ? -ENOSPC : store_record(m, SAVE_PAIR, d, &p->pending, p->op);
	if (rc) {
		drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
		end_pairing(m, rc, BH_PAIR_FAILED);
		return;
	}
	p->saving = true;
	if (p->asking && p->asker.cancel)
		p->asker.cancel(p->asker.ctx);
	p->asking = false;
	if (p->op)
		p->op->stage = AT_SAVE;
}

// What is on disk for one device, into the table.
struct reload {
	struct bh_dm *m;
	struct dev *d;
};
static void reload_one(void *ctx, const struct bh_record *r)
{
	struct reload *u = ctx;
	if (same_id(u->d, r->bond.addr, r->bond.random)) {
		u->d->rec = *r;
		u->d->on_disk = true;
	}
}
static void reload(struct bh_dm *m, struct dev *d)
{
	d->on_disk = false;
	struct reload u = { m, d };
	bh_store_each(m->store, reload_one, &u);
	m->irks++;
}

static void browse_start(struct bh_dm *m, struct dev *d, enum bh_link_kind k);


static void tell_identified(struct bh_dm *m, const struct dev *d, const struct bh_record *r)
{
	struct bh_device was = { .random = d->rec.bond.random, .le = true };
	memcpy(was.addr, d->rec.bond.addr, 6);
	const struct bh_device *e = bh_disc_find(&m->sv->disc, was.addr, was.random);
	if (e)
		was = *e;
	struct bh_device is = was;
	memcpy(is.addr, r->bond.addr, 6);
	is.random = r->bond.random;
	is.bonded = true;
	for (unsigned i = 0; i < m->sv->n_cb; i++)
		if (m->sv->cb[i].identified)
			m->sv->cb[i].identified(m->sv->cb[i].ctx, &was, &is);
}

static void pair_saved(struct bh_dm *m, struct dev *d, int err)
{
	struct pairing *p = &m->pairing;
	enum bh_link_kind k = p->radio;
	if (BH_BOUND(BH_B_DEV_SAVE_FAILED, err != 0)) {
		// Not bonded; what was kept before is as it was.
		drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
		end_pairing(m, err, BH_PAIR_FAILED);
		return;
	}
	struct dev *id = dev_get(m, p->pending.bond.addr, p->pending.bond.random);
	if (!id) {
		end_pairing(m, -ENOBUFS, BH_PAIR_FAILED);
		return;
	}
	if (id != d) { // it is known by its identity from now on
		id->link[k] = d->link[k];
		d->link[k] = (struct dev_link){ 0 };
		tell_identified(m, d, &p->pending);
		bh_disc_remove(&m->sv->disc, d->rec.bond.addr, d->rec.bond.random);
		p->dev = id;
	}
	id->rec = p->pending;
	id->on_disk = true;
	id->irk_skip = false;
	id->fails = 0;
	id->told = false;
	m->irks++;
	publish(m, id);
	end_pairing(m, 0, BH_PAIR_OK);
	browse_start(m, id, k);
}

struct look {
	const struct dev *d;
	bool found;
};
static void look_one(void *ctx, const struct bh_record *r)
{
	struct look *l = ctx;
	l->found |= same_id(l->d, r->bond.addr, r->bond.random);
}
static bool on_store(struct bh_dm *m, const struct dev *d)
{
	struct look l = { d, false };
	bh_store_each(m->store, look_one, &l);
	return l.found;
}
static void save_done(void *arg, int err)
{
	struct save *s = arg;
	struct bh_dm *m = s->dm;
	struct save was = *s;
	s->what = 0;
	bool ours = was.table == m->table; // still the same controller's table
	struct dev *d = ours && was.what != SAVE_OWN ? dev_find(m, was.addr, was.random) : NULL;
	switch (was.what) {
	case SAVE_PAIR:
		if (m->pairing.active && m->pairing.saving && d)
			pair_saved(m, d, err);
		break;
	case SAVE_SET:
		if (d && !err)
			d->on_disk = keepable(&d->rec);
		else if (d)
			d->on_disk = on_store(m, d); // the change stays in memory all the same
		if (was.op)
			complete(m, was.op, err, err ? BH_PAIR_FAILED : BH_PAIR_OK);
		break;
	case SAVE_SERVICES:
		break;
	case SAVE_REMOVE:
		if (d) {
			d->removing = false;
			if (err) {
				reload(m, d);
				publish(m, d);
			} else {
				if (m->ready && !m->downing)
					bh_disc_remove(&m->sv->disc, was.addr, was.random);
				bh_wipe(&d->rec.bond, sizeof d->rec.bond);
				d->used = false;
				m->irks++;
			}
		}
		if (was.op)
			complete(m, was.op, err, err ? BH_PAIR_FAILED : BH_PAIR_OK);
		break;
	case SAVE_OWN:
		if (ours && !err)
			m->have_own = true;
		break;
	}
	// The loop's next turn looks at what follows.
	results_soon(m);
}

// ---- service lists ----
static void browsed(void *arg, int err, const struct bh_services *found)
{
	struct browse *b = arg;
	struct bh_dm *m = b->dm;
	b->used = false;
	(void)err; // what was found is kept; nothing found changes nothing
	struct dev *d = dev_find(m, b->addr, b->random);
	if (!d || !bonded(d) || m->downing)
		return;
	struct bh_record *r = &d->rec;
	bool news = false;
	if (found->n_uuids) {
		memcpy(r->uuids, found->uuids, sizeof r->uuids);
		r->n_uuids = found->n_uuids;
		news = true;
	}
	if (found->name[0] && !r->name[0]) {
		memcpy(r->name, found->name, sizeof r->name);
		news = true;
	}
	if (found->has_appearance) {
		r->appearance = found->appearance;
		news = true;
	}
	if (!news)
		return;
	publish(m, d);
	// While a new bond is on its way to the disk this record still has the old one, and
	// would be written over it. The new bond's own reading follows.
	const struct pairing *p = &m->pairing;
	if (!BH_BOUND(BH_B_DEV_BROWSE_SAVING, p->active && p->saving && p->dev == d))
		store_record(m, SAVE_SERVICES, d, r, NULL);
}
static void browse_start(struct bh_dm *m, struct dev *d, enum bh_link_kind k)
{
	if (!d->link[k].up || d->link[k].dropping)
		return;
	for (unsigned i = 0; i < BH_CONN_MAX; i++) {
		struct browse *b = &m->browse[i];
		if (b->used)
			continue;
		*b = (struct browse){ .dm = m, .used = true, .random = d->rec.bond.random, .radio = k };
		memcpy(b->addr, d->rec.bond.addr, 6);
		int rc = k == BH_LE ? bh_gatt_browse(&m->att, d->link[k].handle, browsed, b, bh_now_ns())
				    : bh_sdp_browse(&m->sdp, d->link[k].handle, browsed, b, bh_now_ns());
		if (rc)
			b->used = false;
		return;
	}
}

// ---- the pairing code's questions ----
static const struct bh_bond *bond_of(struct bh_dm *m, const uint8_t addr[6], bool random, enum bh_link_kind k)
{
	struct dev *d = NULL;
	for (unsigned i = 0; !d && i < DEVS; i++) {
		const struct dev_link *l = &m->dev[i].link[k];
		if (m->dev[i].used && l->up && l->air_random == random && !memcmp(l->air, addr, 6))
			d = &m->dev[i];
	}
	if (!d)
		d = dev_find(m, addr, random);
	if (!d || !bonded(d) || (k == BH_CLASSIC && !classic_bond(d)))
		return NULL;
	m->view = d->rec.bond;
	if (k == BH_CLASSIC) { // what the link key is, whatever the LE keys are
		uint8_t type = m->view.link_key_type;
		m->view.sc = type == 7 || type == 8;
		m->view.authenticated = type == 5 || type == 8;
	}
	return &m->view;
}
static const struct bh_bond *ssp_bond(void *ctx, const uint8_t addr[6], bool random)
{
	return bond_of(ctx, addr, random, BH_CLASSIC);
}
static const struct bh_bond *smp_bond(void *ctx, const uint8_t addr[6], bool random)
{
	return bond_of(ctx, addr, random, BH_LE);
}
static uint32_t pio_cod(void *ctx, const uint8_t addr[6])
{
	struct bh_dm *m = ctx;
	const struct bh_device *e = bh_disc_find(&m->sv->disc, addr, false);
	if (e && e->has_cod)
		return e->cod;
	const struct dev *d = dev_find(m, addr, false);
	return d ? d->rec.cod : 0;
}

static void refuse(struct bh_dm *m, uint16_t handle, enum bh_link_kind k)
{
	if (k == BH_LE)
		bh_smp_answer(&m->smp, handle, false, 0, bh_now_ns());
	else
		bh_ssp_answer(&m->ssp, handle, false, 0, bh_now_ns());
}

static void pio_ask(void *ctx, uint16_t handle, enum bh_ask what, uint32_t value)
{
	struct bh_dm *m = ctx;
	struct pairing *p = &m->pairing;
	enum bh_link_kind k;
	struct dev *d = dev_by_handle(m, handle, &k);
	if (!d)
		return;
	if (BH_BOUND(BH_B_DEV_SECOND_PAIRING, p->active && (p->handle != handle || p->saving))) {
		refuse(m, handle, k);
		return;
	}
	if (!p->active) { // the other side began it
		if (!open_to_pairing(m) || full_for(m, d) || d->rec.blocked) {
			refuse(m, handle, k);
			return;
		}
		*p = (struct pairing){ .active = true, .dev = d, .handle = handle, .radio = k, .asker = m->asker };
		d->link[k].securing = false;
		if (!m->attempt.by_user)
			stop_attempt(m);
	}
	publish_entry(m, d, true); // the front end names it by its entry
	// Of the device only what is no secret.
	struct bh_record view = { .cod = d->rec.cod, .appearance = d->rec.appearance, .classic = d->rec.classic,
				  .le = d->rec.le, .trusted = d->rec.trusted };
	memcpy(view.bond.addr, d->rec.bond.addr, 6);
	view.bond.random = d->rec.bond.random;
	memcpy(view.name, d->rec.name, sizeof view.name);
	memcpy(view.alias, d->rec.alias, sizeof view.alias);
	take_seen(m, &view);
	struct bh_asker asker = p->asker;
	if (!asker.ask) {
		refuse(m, handle, k);
		return;
	}
	p->asking = true;
	m->in_ask++;
	asker.ask(asker.ctx, &view, what, value);
	m->in_ask--;
}

static void pio_done(void *ctx, uint16_t handle, enum bh_pair_result result, const struct bh_bond *b)
{
	struct bh_dm *m = ctx;
	struct pairing *p = &m->pairing;
	enum bh_link_kind k;
	struct dev *d = dev_by_handle(m, handle, &k);
	if (p->active && !p->saving && p->handle == handle) {
		paired(m, result, b);
		return;
	}
	if (d && result != BH_PAIR_OK)
		secure_failed(m, d, k, result);
}

// ---- the links' callbacks ----
static void link_up(void *ctx, const struct bh_link *l)
{
	struct bh_dm *m = ctx;
	bh_l2cap_link_up(&m->l2cap, l, bh_now_ns());
	struct attempt *a = &m->attempt;
	struct dev *d = NULL;
	bool ours = l->outgoing && a->active && a->linking && a->radio == l->kind && !memcmp(a->air, l->addr, 6);
	bool cancelled = ours && a->cancelled;
	if (ours) {
		d = a->dev;
		a->active = false;
	} else if (BH_BOUND(BH_B_DEV_LE_INCOMING, l->kind == BH_LE && !l->outgoing)) {
		// We do not advertise: nobody is to connect to us by LE.
	} else {
		d = dev_get(m, l->addr, l->random);
	}
	if (!d) {
		bh_link_disconnect(&m->links, l->handle, BH_ST_REMOTE_USER_TERMINATED, bh_now_ns());
		return;
	}
	d->link[l->kind] = (struct dev_link){ .up = true, .incoming = !l->outgoing, .handle = l->handle,
					      .air_random = l->random, .up_at = bh_now_ns() };
	memcpy(d->link[l->kind].air, l->addr, 6);
	if (l->kind == BH_CLASSIC)
		d->rec.classic = true;
	else
		d->rec.le = true;
	if (!l->outgoing && !bonded(d))
		d->link[l->kind].deadline = bh_now_ns() + BH_STRANGER_NS;
	// A device we have a bond with that calls while we are pairable may have forgotten us
	// and be about to pair: it gets a moment to say so, and a person is then asked.
	if (!l->outgoing && bonded(d) && open_to_pairing(m)) {
		d->link[l->kind].secure_at = bh_now_ns() + BH_SECURE_GRACE_NS;
		d->link[l->kind].deadline = bh_now_ns() + BH_PAIR_TIMEOUT_NS;
	}
	if (cancelled)
		drop(m, d, l->kind, BH_ST_REMOTE_USER_TERMINATED);
}

static void link_failed(void *ctx, enum bh_link_kind kind, const uint8_t addr[6], int status)
{
	struct bh_dm *m = ctx;
	struct attempt *a = &m->attempt;
	struct dev *d = kind == BH_CLASSIC ? dev_find(m, addr, false) : NULL;
	if (d)
		d->link[kind].accepting = false;
	if (!a->active || !a->linking || a->radio != kind || memcmp(a->air, addr, 6))
		return;
	a->active = false;
	if (a->cancelled)
		return;
	d = a->dev;
	failed_once(d);
	int err = status == BH_ST_PAGE_TIMEOUT || status == BH_R_TIMEOUT ? -EHOSTDOWN : -ECONNREFUSED;
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		struct op *o = &m->op[i];
		if ((o->kind == OP_PAIR || o->kind == OP_CONNECT) && o->stage == AT_LINK && o->dev == d)
			complete(m, o, err, BH_PAIR_LOST);
	}
}

static bool auth_reason(uint8_t r)
{
	return r == BH_ST_AUTHENTICATION_FAILURE || r == BH_ST_PIN_OR_KEY_MISSING || r == 0x3D; // MIC failure
}

static void link_down(void *ctx, const struct bh_link *bl, uint8_t reason)
{
	struct bh_dm *m = ctx;
	enum bh_link_kind k;
	struct dev *d = dev_by_handle(m, bl->handle, &k);
	// A key that fails shows as the reason, before the pairing code says "lost".
	if (d && d->link[k].securing && auth_reason(reason))
		secure_failed(m, d, k, BH_PAIR_NO_KEY_THERE);
	bh_ssp_link_down(&m->ssp, bl->handle, bh_now_ns());
	bh_l2cap_link_down(&m->l2cap, bl->handle, bh_now_ns());
	d = dev_by_handle(m, bl->handle, &k);
	if (!d)
		return;
	struct dev_link was = d->link[k];
	d->link[k] = (struct dev_link){ 0 };
	if (m->pairing.active && !m->pairing.saving && m->pairing.handle == was.handle)
		end_pairing(m, m->pairing.cancel_err ? m->pairing.cancel_err : -EACCES, BH_PAIR_LOST);
	if (was.secured) {
		if (bh_now_ns() - was.up_at >= BH_LINK_STABLE_NS) {
			d->fails = 0;
			d->not_before = bh_now_ns() + BH_SEC;
		} else {
			failed_once(d);
		}
		// Out of range or silent; a goodbye, ours or theirs, is none of that.
		if (k == BH_CLASSIC && (reason == BH_ST_CONNECTION_TIMEOUT || reason == BH_ST_LMP_RESPONSE_TIMEOUT))
			d->lost = true;
	} else if (!was.dropping && !was.incoming) {
		failed_once(d);
	}
	struct op *o = op_of(m, d, OP_CONNECT);
	if (o && o->stage == AT_SECURE && o->radio == k)
		complete(m, o, -ECONNRESET, BH_PAIR_LOST);
	publish(m, d);
}

static bool link_accept(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	struct bh_dm *m = ctx;
	struct dev *d = dev_find(m, addr, false);
	if (BH_BOUND(BH_B_DEV_ACCEPT_BLOCKED, d && d->rec.blocked))
		return false;
	if (BH_BOUND(BH_B_DEV_ACCEPT_USER_DISC, d && d->user_disc))
		return false;
	if (!d || !classic_bond(d)) {
		if (BH_BOUND(BH_B_DEV_ACCEPT_STRANGER, !open_to_pairing(m) || full_for(m, d)))
			return false;
		unsigned n = 0;
		for (unsigned i = 0; i < DEVS; i++) {
			const struct dev *o = &m->dev[i];
			const struct dev_link *l = &o->link[BH_CLASSIC];
			n += o->used && !bonded(o) && (l->accepting || (l->up && l->incoming));
		}
		if (BH_BOUND(BH_B_DEV_STRANGERS, n >= BH_STRANGERS_MAX))
			return false;
	}
	d = dev_get(m, addr, false);
	if (!d)
		return false;
	d->link[BH_CLASSIC].accepting = true;
	if (!d->rec.cod)
		d->rec.cod = cod;
	return true;
}

static void link_encrypted(void *ctx, const struct bh_link *bl, int status)
{
	struct bh_dm *m = ctx;
	if (bl->kind == BH_CLASSIC)
		bh_ssp_encrypted(&m->ssp, bl, status, bh_now_ns());
	else
		bh_smp_encrypted(&m->smp, bl, status, bh_now_ns());
	enum bh_link_kind k;
	struct dev *d = dev_by_handle(m, bl->handle, &k);
	if (!d || status)
		return;
	d->link[k].secured = true;
	d->link[k].securing = false;
	d->link[k].deadline = !bonded(d) && d->link[k].incoming ? d->link[k].up_at + BH_STRANGER_NS : 0;
	d->lost = false;
	d->told = false;
	d->irk_skip = false;
	publish(m, d);
}

static void link_ltk(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	struct bh_dm *m = ctx;
	bh_smp_ltk_wanted(&m->smp, l, rand, ediv, bh_now_ns());
}

static void link_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *data, size_t len)
{
	struct bh_dm *m = ctx;
	bh_l2cap_acl(&m->l2cap, l->handle, first, data, len, bh_now_ns());
}

// A service asked for on a link that is not encrypted (GAP, Vol 3 Part C 5.2.2.2).
static void unencrypted(void *ctx, uint16_t handle)
{
	struct bh_dm *m = ctx;
	if (BH_BOUND(BH_B_DEV_UNENCRYPTED, true))
		bh_link_disconnect(&m->links, handle, BH_ST_AUTHENTICATION_FAILURE, bh_now_ns());
}

// Our name over GATT (GAP, Vol 3 Part C 12.1).
static bool name_readable(void *ctx, uint16_t handle)
{
	struct bh_dm *m = ctx;
	enum bh_link_kind k;
	const struct dev *d = dev_by_handle(m, handle, &k);
	return m->visible_d || !BH_BOUND(BH_B_DEV_NAME_HIDDEN, !d || !d->link[k].secured || !bonded(d));
}

// ---- private addresses ----
// The next bond whose IRK is worth trying: first those whose key has not failed.
static struct dev *next_irk(struct bh_dm *m, unsigned *at)
{
	while (*at < 2 * DEVS) {
		unsigned i = (*at)++;
		struct dev *d = &m->dev[i % DEVS];
		if (d->used && le_bond(d) && d->rec.bond.has_irk && d->irk_skip == (i >= DEVS))
			return d;
	}
	return NULL;
}
static void rpa_done(struct bh_crypto_req *r, bool ok);
static void rpa_step(struct bh_dm *m, struct rpa *e)
{
	for (;;) {
		struct dev *d = next_irk(m, &e->next);
		if (!d || !bh_rpa_prepare(&e->req, d->rec.bond.irk, e->addr)) {
			e->pending = false;
			e->matched = false;
			break;
		}
		memcpy(e->id, d->rec.bond.addr, 6);
		e->id_random = d->rec.bond.random;
		e->req.done = rpa_done;
		e->req.arg = e;
		e->submitting = true;
		e->answered = false;
		m->crypto.submit(m->crypto.ctx, &e->req);
		e->submitting = false;
		if (!e->answered)
			return; // later
		if (e->hit) {
			e->pending = false;
			e->matched = true;
			break;
		}
	}
	bh_wipe(e->req.key, sizeof e->req.key);
}
static void rpa_done(struct bh_crypto_req *r, bool ok)
{
	struct rpa *e = r->arg;
	struct bh_dm *m = e->dm;
	e->answered = true;
	e->hit = ok && bh_rpa_matched(r, e->addr);
	if (e->submitting)
		return;
	if (e->irks != m->irks) { // asked of a set of keys that is gone
		e->used = false;
		bh_wipe(r->key, sizeof r->key);
	} else if (e->hit) {
		e->pending = false;
		e->matched = true;
		bh_wipe(r->key, sizeof r->key);
	} else {
		rpa_step(m, e);
	}
	bh_sv_settle(m->sv);
}

enum { RPA_LATER = -1, RPA_NO, RPA_YES };
// Whose private address this is.
static int resolve(struct bh_dm *m, const uint8_t addr[6], bool random, struct dev **out)
{
	if (!random || addr[5] >> 6 != 1)
		return RPA_NO;
	unsigned at = 0;
	if (!next_irk(m, &at))
		return RPA_NO;
	struct rpa *e = NULL, *spare = NULL;
	unsigned pending = 0;
	for (unsigned i = 0; i < BH_RPA_CACHE; i++) {
		struct rpa *c = &m->rpa[i];
		pending += c->used && c->pending;
		if (c->used && !memcmp(c->addr, addr, 6))
			e = c;
		else if (!(c->used && c->pending) && (!spare || !c->used || (spare->used && c->used_at < spare->used_at)))
			spare = c;
	}
	if (e && !e->pending && e->irks != m->irks) {
		e->used = false;
		spare = e;
		e = NULL;
	}
	if (!e) {
		if (!spare || BH_BOUND(BH_B_DEV_RPA_LOOKUPS, pending >= BH_RPA_LOOKUPS) || spare->req.busy)
			return RPA_LATER;
		e = spare;
		bh_wipe(e, sizeof *e);
		e->used = e->pending = true;
		e->dm = m;
		e->irks = m->irks;
		memcpy(e->addr, addr, 6);
		rpa_step(m, e);
	}
	e->used_at = bh_now_ns();
	if (e->pending)
		return RPA_LATER;
	if (!e->matched)
		return RPA_NO;
	*out = dev_find(m, e->id, e->id_random);
	return *out ? RPA_YES : RPA_NO;
}

bool bh_dm_identity(struct bh_dm *m, uint8_t addr[6], bool *random)
{
	struct dev *d;
	int rc = resolve(m, addr, *random, &d);
	if (rc == RPA_LATER)
		return false;
	if (rc == RPA_YES) {
		memcpy(addr, d->rec.bond.addr, 6);
		*random = d->rec.bond.random;
	}
	return true;
}

void bh_dm_heard(struct bh_dm *m, const uint8_t addr[6], bool random, bool connectable)
{
	struct dev *d = dev_find(m, addr, random);
	if ((!d || !le_bond(d)) && resolve(m, addr, random, &d) != RPA_YES)
		return;
	memcpy(d->air, addr, 6);
	d->air_random = random;
	d->connectable = connectable;
	d->heard_at = bh_now_ns();
}

// ---- reconnecting ----
// Whether the device is one we connect to by ourselves, now or at some time.
static bool wanted(const struct bh_dm *m, const struct dev *d, enum bh_link_kind k)
{
	if (!d->used || d->removing || has_links(d) || !bonded_on(d, k) || (k == BH_LE && !d->rec.bond.has_ltk))
		return false;
	if (k == BH_LE && m->need_own && !m->own_set)
		return false;
	if (BH_BOUND(BH_B_DEV_AUTO_TRUSTED, !d->rec.trusted))
		return false;
	if (BH_BOUND(BH_B_DEV_AUTO_BLOCKED, d->rec.blocked))
		return false;
	if (BH_BOUND(BH_B_DEV_AUTO_USER_DISC, d->user_disc))
		return false;
	return k == BH_LE || d->lost;
}
static bool due(const struct bh_dm *m, const struct dev *d, enum bh_link_kind k, uint64_t now)
{
	if (!wanted(m, d, k) || BH_BOUND(BH_B_DEV_AUTO_WAIT, now < d->not_before))
		return false;
	return k == BH_CLASSIC || (d->heard_at && d->connectable && now - d->heard_at < BH_HEARD_NS);
}

// ---- making connections ----
static bool wants_link(const struct op *o)
{
	return (o->kind == OP_PAIR || o->kind == OP_CONNECT) && o->stage == AT_LINK && !o->dev->link[o->radio].up;
}
// The address to call an LE device by. False: it has a private one, not heard lately.
static bool air_of(const struct dev *d, uint8_t air[6], bool *random, uint64_t now)
{
	if (d->heard_at && now - d->heard_at < BH_HEARD_NS && d->connectable) {
		memcpy(air, d->air, 6);
		*random = d->air_random;
		return true;
	}
	memcpy(air, d->rec.bond.addr, 6);
	*random = d->rec.bond.random;
	return !d->rec.bond.has_irk;
}
static void start_attempt(struct bh_dm *m, struct dev *d, enum bh_link_kind k, bool by_user, const uint8_t air[6],
			  bool random)
{
	struct attempt *a = &m->attempt;
	*a = (struct attempt){ .active = true, .by_user = by_user, .dev = d, .radio = k, .air_random = random };
	memcpy(a->air, air, 6);
}

static void schedule(struct bh_dm *m, uint64_t now)
{
	struct attempt *a = &m->attempt;
	// The user's requests, oldest first.
	struct op *first = NULL;
	uint8_t air[6];
	bool random;
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		struct op *o = &m->op[i];
		if (!o->kind || o->stage == AT_END || !wants_link(o))
			continue;
		if (o->radio == BH_LE && !air_of(o->dev, air, &random, now)) {
			if (!o->deadline)
				o->deadline = now + BH_HEAR_WAIT_NS;
			else if (now >= o->deadline)
				complete(m, o, -EHOSTDOWN, BH_PAIR_LOST);
			continue;
		}
		if (!first || o->order < first->order)
			first = o;
	}
	if (a->active && !a->cancelled) {
		if (first && first->dev == a->dev && first->radio == a->radio)
			a->by_user = true; // the same device: this attempt is the request's now
		else if (first && !a->by_user)
			stop_attempt(m);
		else if (a->by_user && !op_of(m, a->dev, OP_PAIR) && !op_of(m, a->dev, OP_CONNECT))
			stop_attempt(m); // nobody wants it any more
	}
	if (a->active)
		return;
	if (first) {
		if (m->pairing.active)
			return;
		struct dev *d = first->dev;
		if (first->radio == BH_LE) {
			air_of(d, air, &random, now);
			d->heard_at = 0;
		} else {
			memcpy(air, d->rec.bond.addr, 6);
			random = false;
		}
		start_attempt(m, d, first->radio, true, air, random);
		return;
	}
	if (m->pairing.active)
		return;
	for (unsigned i = 0; i < DEVS; i++)
		for (unsigned k = 0; k < KINDS; k++) {
			struct dev *d = &m->dev[i];
			if (!due(m, d, k, now))
				continue;
			if (k == BH_LE) {
				air_of(d, air, &random, now);
				d->heard_at = 0; // one attempt for each time it is heard
			} else {
				memcpy(air, d->rec.bond.addr, 6);
				random = false;
			}
			start_attempt(m, d, k, false, air, random);
			return;
		}
}

static void connect_now(struct bh_dm *m, uint64_t now)
{
	struct attempt *a = &m->attempt;
	if (!a->active || a->linking || !bh_disc_quiet(&m->sv->disc))
		return;
	int rc = bh_link_connect(&m->links, a->radio, a->air, a->air_random, now);
	if (!rc) {
		a->linking = true;
	} else if (rc == -BH_E_AGAIN) {
		m->retry_at = now + RETRY_NS;
	} else if (rc == -BH_E_EXIST) { // the link is there or on its way
		a->active = false;
		m->retry_at = now + RETRY_NS;
	} else {
		a->active = false;
		failed_once(a->dev);
		for (unsigned i = 0; i < BH_DEV_OPS; i++)
			if (m->op[i].kind && m->op[i].stage == AT_LINK && m->op[i].dev == a->dev)
				complete(m, &m->op[i], err_of(rc), BH_PAIR_FAILED);
	}
}

// ---- what the state asks for ----
static void start_pairing(struct bh_dm *m, struct op *o)
{
	struct dev *d = o->dev;
	enum bh_link_kind k = o->radio;
	struct dev_link *l = &d->link[k];
	m->pairing = (struct pairing){ .active = true, .dev = d, .op = o, .asker = o->asker, .handle = l->handle,
				       .radio = k };
	o->stage = AT_PAIR;
	l->deadline = 0;
	int rc = k == BH_LE ? bh_smp_pair(&m->smp, l->handle, o->asker.cap, bh_now_ns())
			    : bh_ssp_pair(&m->ssp, l->handle, o->asker.cap, bh_now_ns());
	if (rc && m->pairing.active && m->pairing.op == o) {
		drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
		end_pairing(m, err_of(rc), BH_PAIR_FAILED);
	}
}

static void do_remove(struct bh_dm *m, struct op *o)
{
	struct dev *d = o->dev;
	if (!d->on_disk) {
		bh_disc_remove(&m->sv->disc, d->rec.bond.addr, d->rec.bond.random);
		bh_wipe(&d->rec.bond, sizeof d->rec.bond);
		d->used = false;
		m->irks++;
		complete(m, o, 0, BH_PAIR_OK);
		return;
	}
	struct save *s = m->store_ok ? save_new(m, SAVE_REMOVE, d, o) : NULL;
	int rc = !m->store_ok ? -EROFS : !s ? -EAGAIN : bh_store_remove(m->store, d->rec.bond.addr, d->rec.bond.random,
									  save_done, s);
	if (rc) {
		if (s)
			s->what = 0;
		d->removing = false;
		complete(m, o, rc, BH_PAIR_FAILED);
		return;
	}
	o->stage = AT_SAVE;
}

static void progress_ops(struct bh_dm *m)
{
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		struct op *o = &m->op[i];
		if (!o->kind || o->stage == AT_END || !o->dev)
			continue;
		struct dev *d = o->dev;
		struct dev_link *l = &d->link[o->radio];
		bool busy = m->attempt.active && m->attempt.dev == d;
		switch (o->kind) {
		case OP_PAIR:
			if (o->stage == AT_DROP && !l->up)
				o->stage = AT_LINK;
			if (o->stage != AT_LINK || !l->up || l->dropping || m->pairing.active)
				break;
			if (l->secured || l->securing) { // a fresh link for a fresh bond
				drop(m, d, o->radio, BH_ST_REMOTE_USER_TERMINATED);
				o->stage = AT_DROP;
			} else {
				start_pairing(m, o);
			}
			break;
		case OP_CONNECT:
			if (o->stage == AT_LINK && l->up && !l->dropping)
				o->stage = AT_SECURE;
			if (o->stage == AT_SECURE && l->up && l->secured)
				complete(m, o, 0, BH_PAIR_OK);
			break;
		case OP_DISCONNECT:
			if (!has_links(d) && !busy)
				complete(m, o, 0, BH_PAIR_OK);
			break;
		case OP_REMOVE:
			if (o->stage == AT_DROP && !has_links(d) && !busy &&
			    !(m->pairing.active && m->pairing.dev == d))
				do_remove(m, o);
			break;
		default:
			break;
		}
	}
}

static void police_links(struct bh_dm *m, uint64_t now)
{
	for (unsigned i = 0; i < DEVS; i++)
		for (unsigned k = 0; k < KINDS; k++) {
			struct dev *d = &m->dev[i];
			struct dev_link *l = &d->link[k];
			if (!d->used || !l->up || l->dropping)
				continue;
			if (BH_BOUND(BH_B_DEV_LINK_BLOCKED, d->rec.blocked) || d->removing) {
				drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
				continue;
			}
			if (m->pairing.active && m->pairing.dev == d)
				continue;
			if (l->deadline && now >= l->deadline && BH_BOUND(BH_B_DEV_DEADLINE, true)) {
				if (l->securing)
					secure_failed(m, d, k, BH_PAIR_TIMEOUT);
				drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
				continue;
			}
			if (op_of(m, d, OP_PAIR))
				continue; // it is about to be paired
			if (!bonded(d)) {
				if (l->incoming) {
					if (BH_BOUND(BH_B_DEV_WINDOW, !m->visible_p))
						drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
				} else if (!op_of(m, d, OP_CONNECT)) {
					drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
				}
				continue;
			}
			if (!l->secured && !l->securing && bonded_on(d, k) && now >= l->secure_at &&
			    BH_BOUND(BH_B_DEV_SECURE, true))
				secure(m, d, k);
		}
}

static void collect(struct bh_dm *m)
{
	for (unsigned i = 0; i < DEVS; i++) {
		struct dev *d = &m->dev[i];
		if (!d->used || d->on_disk || has_links(d) || keepable(&d->rec) || d->user_disc ||
		    (m->attempt.active && m->attempt.dev == d) || (m->pairing.active && m->pairing.dev == d))
			continue;
		bool used = false;
		for (unsigned j = 0; j < BH_DEV_OPS; j++)
			used |= m->op[j].kind && m->op[j].dev == d;
		if (!used) {
			bh_wipe(d, sizeof *d);
			d->used = false;
		}
	}
}

void bh_dm_pump(struct bh_dm *m)
{
	struct bh_service *sv = m->sv;
	uint64_t now = bh_now_ns();
	m->retry_at = 0;
	if (m->in_ask || m->ended)
		return;
	bh_wipe(&m->view, sizeof m->view); // the pairing code keeps no pointer to it
	if (!m->ready) { // what waits for the key store goes on without the controller
		progress_ops(m);
		return;
	}
	if (m->need_own && m->have_own && !m->own_set)
		m->own_set = !bh_link_own_address(&m->links, m->own);
	if (m->visible_until && BH_BOUND(BH_B_DEV_VISIBLE_END, now >= m->visible_until)) {
		m->visible_d = m->visible_p = false;
		m->visible_until = 0;
	}
	police_links(m, now);
	progress_ops(m);
	schedule(m, now);
	// No inquiry and no scan while a connection is made or a pairing runs.
	bool pause = m->attempt.active || (m->pairing.active && !m->pairing.saving);
	bh_disc_pause(&sv->disc, pause, now);
	connect_now(m, now);
	bool watch = false, call_us = false;
	for (unsigned i = 0; i < DEVS; i++) {
		const struct dev *d = &m->dev[i];
		watch |= wanted(m, d, BH_LE);
		call_us |= d->used && classic_bond(d) && !d->rec.blocked;
	}
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		watch |= m->op[i].kind && m->op[i].stage == AT_LINK && m->op[i].deadline;
	bh_disc_watch(&sv->disc, watch && (!m->need_own || m->own_set), now);
	bh_link_connectable(&m->links, call_us || m->visible_p || m->visible_d, m->visible_d);
	bool pairable = open_to_pairing(m); // a second pairing is refused when it asks
	bh_ssp_pairable(&m->ssp, pairable, m->asker.cap);
	bh_smp_pairable(&m->smp, pairable, m->asker.cap);
	collect(m);
}

static void earlier(uint64_t *best, uint64_t at)
{
	if (at < *best)
		*best = at;
}
uint64_t bh_dm_next(const struct bh_dm *m)
{
	uint64_t now = bh_now_ns(), best = UINT64_MAX;
	if (!m->ready || m->ended)
		return best;
	earlier(&best, bh_links_next(&m->links));
	earlier(&best, bh_l2cap_next(&m->l2cap));
	earlier(&best, bh_ssp_next(&m->ssp));
	earlier(&best, bh_smp_next(&m->smp));
	earlier(&best, bh_sdp_next(&m->sdp));
	earlier(&best, bh_att_next(&m->att));
	if (m->visible_until > now)
		earlier(&best, m->visible_until);
	if (m->retry_at > now)
		earlier(&best, m->retry_at);
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		if (m->op[i].kind && m->op[i].stage == AT_LINK && m->op[i].deadline > now)
			earlier(&best, m->op[i].deadline);
	for (unsigned i = 0; i < DEVS; i++) {
		const struct dev *d = &m->dev[i];
		if (!d->used)
			continue;
		for (unsigned k = 0; k < KINDS; k++)
			if (d->link[k].up && d->link[k].deadline > now)
				earlier(&best, d->link[k].deadline);
		for (unsigned k = 0; k < KINDS; k++)
			if (d->link[k].up && d->link[k].secure_at > now)
				earlier(&best, d->link[k].secure_at);
		if (d->not_before > now && (wanted(m, d, BH_CLASSIC) || wanted(m, d, BH_LE)))
			earlier(&best, d->not_before);
	}
	return best;
}

void bh_dm_tick(struct bh_dm *m)
{
	uint64_t now = bh_now_ns();
	if (!m->ready)
		return;
	bh_links_tick(&m->links, now);
	bh_l2cap_tick(&m->l2cap, now);
	bh_ssp_tick(&m->ssp, now);
	bh_smp_tick(&m->smp, now);
	bh_sdp_tick(&m->sdp, now);
	bh_att_tick(&m->att, now);
}

// ---- the controller ----
void bh_dm_cmd_done(struct bh_dm *m, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	bh_links_cmd_done(&m->links, cookie, op, status, ret, len, bh_now_ns());
	bh_ssp_cmd_done(&m->ssp, cookie, op, status, ret, len, bh_now_ns());
}
void bh_dm_event(struct bh_dm *m, uint8_t code, const uint8_t *p, size_t len)
{
	bh_links_event(&m->links, code, p, len, bh_now_ns());
	bh_ssp_event(&m->ssp, code, p, len, bh_now_ns());
}
void bh_dm_acl(struct bh_dm *m, uint16_t handle, uint16_t flags, const uint8_t *data, size_t len)
{
	bh_links_acl(&m->links, handle, flags, data, len, bh_now_ns());
}

void bh_dm_down(struct bh_dm *m, int err)
{
	bool was = m->downing;
	m->downing = true;
	m->visible_d = m->visible_p = false;
	m->visible_until = 0;
	if (m->ready)
		bh_link_connectable(&m->links, false, false);
	if (m->pairing.active && !m->pairing.saving)
		end_pairing(m, err, BH_PAIR_LOST);
	m->attempt.active = false;
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		struct op *o = &m->op[i];
		if (o->kind && o->stage != AT_END && o->stage != AT_SAVE) {
			if (o->kind == OP_REMOVE)
				o->dev->removing = false;
			complete(m, o, err, BH_PAIR_LOST);
		}
	}
	for (unsigned i = 0; i < DEVS; i++) {
		struct dev *d = &m->dev[i];
		if (!d->used)
			continue;
		// A link lost with the controller is one to have again; not so one that the user
		// switches off.
		if (err == -ENODEV && d->link[BH_CLASSIC].up && d->link[BH_CLASSIC].secured)
			d->lost = true;
		else if (err == -ENETDOWN)
			d->lost = false;
		d->heard_at = 0;
		d->fails = 0;
		d->not_before = 0;
		d->link[0].securing = d->link[1].securing = false;
	}
	m->downing = was;
}

static void load_one(void *ctx, const struct bh_record *r)
{
	struct bh_dm *m = ctx;
	struct dev *d = dev_get(m, r->bond.addr, r->bond.random);
	// What we have had from the disk before may have been changed since, and the change
	// not be written yet, or have failed to be.
	if (d && !BH_BOUND(BH_B_DEV_LOAD_KNOWN, d->on_disk)) {
		d->rec = *r;
		d->on_disk = true;
	}
}

// The controller is ready: its bonds, and the address it goes by.
static void load(struct bh_dm *m)
{
	const struct bh_hci *h = &m->sv->hci;
	uint8_t addr[6] = { 0 };
	if (h->have_bdaddr)
		memcpy(addr, h->bdaddr, 6);
	if (!m->have_controller || memcmp(addr, m->controller, 6)) {
		// What still waits for the disk is about the other controller's devices.
		end_pairing(m, -ENODEV, BH_PAIR_LOST);
		for (unsigned i = 0; i < BH_DEV_OPS; i++) {
			struct op *o = &m->op[i];
			if (o->kind && o->stage == AT_SAVE)
				o->dev = NULL; // save_done() answers it
			else if (o->kind)
				complete(m, o, -ENODEV, BH_PAIR_LOST);
		}
		bh_wipe(m->dev, sizeof m->dev);
		// A lookup that is out is the cryptography's until it answers; its answer is
		// then found to be about keys that are gone.
		for (unsigned i = 0; i < BH_RPA_CACHE; i++)
			if (!m->rpa[i].req.busy)
				bh_wipe(&m->rpa[i], sizeof m->rpa[i]);
		m->table++;
		memcpy(m->controller, addr, 6);
		m->have_controller = true;
		m->have_own = false;
	}
	m->need_own = !h->have_bdaddr;
	m->own_set = false;
	m->irks++;
	m->store_ok = false;
	if (!m->store)
		return;
	int rc = bh_store_use(m->store, addr);
	if (rc) {
		fprintf(stderr, "bluehend: key store: %s: nothing can be bonded\n", strerror(-rc));
		return;
	}
	m->store_ok = true;
	bh_store_each(m->store, load_one, m);
	for (unsigned i = 0; i < DEVS; i++)
		if (m->dev[i].used)
			publish(m, &m->dev[i]);
	if (!m->need_own || m->have_own)
		return;
	if (!bh_store_own_address(m->store, m->own)) {
		m->have_own = true;
		return;
	}
	// Made once: a static random address (Vol 6 Part B 1.3.2.1).
	if (getrandom(m->own, 6, GRND_NONBLOCK) != 6)
		return;
	m->own[5] |= 0xC0;
	struct save *s = save_new(m, SAVE_OWN, NULL, NULL);
	if (s && bh_store_set_own_address(m->store, m->own, save_done, s))
		s->what = 0;
}

void bh_dm_state(struct bh_dm *m, enum bh_hci_state state)
{
	bool ready = state == BH_HCI_READY;
	if (!ready && m->ready)
		bh_dm_down(m, m->sv->stopping			     ? -ESHUTDOWN
			      : m->sv->user_off || m->sv->rfkill     ? -ENETDOWN
								     : -ENODEV);
	m->ready = ready;
	bool was = m->downing;
	m->downing = !ready;
	bh_links_hci_state(&m->links, state, bh_now_ns());
	bh_ssp_hci_state(&m->ssp, state, bh_now_ns());
	m->downing = was;
	if (ready)
		load(m);
}

// ---- the front ends' requests ----
static int usable(const struct bh_service *sv)
{
	const struct bh_dm *m = sv->dm;
	if (m->ended || sv->stopping)
		return -ESHUTDOWN;
	if (!sv->present)
		return -ENODEV;
	return m->ready ? 0 : -ENETDOWN;
}
// The entry for a device of discovery's table or of ours. NULL: there is none.
static struct dev *known(struct bh_dm *m, const struct bh_device *d)
{
	struct dev *e = dev_find(m, d->addr, d->random);
	if (!e && bh_disc_find(&m->sv->disc, d->addr, d->random))
		e = dev_get(m, d->addr, d->random);
	return e;
}

int bh_service_setup(struct bh_service *sv, const struct bh_service_config *c)
{
	struct bh_dm *m = sv->dm;
	m->no_pin = c->no_pin;
	if (c->crypto)
		m->crypto = *c->crypto;
	if (!c->state_dir)
		return 0;
	int err = 0;
	m->store = bh_store_open_sys(sv->loop, c->state_dir, c->store_sys ? c->store_sys : &bh_store_posix, &err);
	return m->store ? 0 : err;
}

int bh_dev_info(struct bh_service *sv, const struct bh_device *d, struct bh_dev_info *out)
{
	struct bh_dm *m = sv->dm;
	const struct dev *e = dev_find(m, d->addr, d->random);
	*out = (struct bh_dev_info){ 0 };
	if (!e)
		return bh_disc_find(&sv->disc, d->addr, d->random) ? 0 : -ENOENT;
	out->bonded = bonded(e);
	out->trusted = e->rec.trusted;
	out->blocked = e->rec.blocked;
	out->connected = secured(e);
	out->authenticated = bonded(e) && e->rec.bond.authenticated;
	memcpy(out->alias, e->rec.alias, sizeof out->alias);
	return 0;
}

int bh_dev_pair(struct bh_service *sv, const struct bh_device *d, const struct bh_asker *asker, bh_result_fn fn,
		void *arg)
{
	struct bh_dm *m = sv->dm;
	int rc = usable(sv);
	if (rc)
		return rc;
	if (BH_BOUND(BH_B_DEV_PAIR_ASKER, !asker || !asker->ask))
		return -EINVAL;
	struct dev *e = known(m, d);
	if (!e)
		return -ENOENT;
	if (BH_BOUND(BH_B_DEV_PAIR_BLOCKED, e->rec.blocked))
		return -EPERM;
	bool other = false;
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		const struct op *o = &m->op[i];
		other |= o->kind && o->stage != AT_END && (o->kind == OP_PAIR || (o->dev == e && o->kind != OP_SET));
	}
	if (BH_BOUND(BH_B_DEV_PAIR_BUSY, other || m->pairing.active))
		return -EBUSY;
	if (BH_BOUND(BH_B_DEV_PAIR_STORE, !m->store_ok))
		return -EROFS;
	if (BH_BOUND(BH_B_DEV_PAIR_FULL, full_for(m, e)))
		return -ENOSPC;
	const struct bh_device *seen = bh_disc_find(&sv->disc, d->addr, d->random);
	enum bh_link_kind k = (seen ? seen->classic : e->rec.classic) ? BH_CLASSIC : BH_LE;
	if (!(k == BH_LE ? sv->hci.le : sv->hci.bredr))
		return -ENOTSUP;
	if (BH_BOUND(BH_B_DEV_PAIR_ADDRESS, k == BH_LE && m->need_own && !m->own_set))
		return -EADDRNOTAVAIL;
	struct op *o = op_new(m, OP_PAIR, e, fn, arg);
	if (!o)
		return -ENOBUFS;
	o->radio = k;
	o->asker = *asker;
	take_seen(m, &e->rec);
	e->user_disc = false;
	if (e->link[k].up && (e->link[k].secured || e->link[k].securing)) {
		drop(m, e, k, BH_ST_REMOTE_USER_TERMINATED);
		o->stage = AT_DROP;
	}
	bh_sv_settle(sv);
	return 0;
}

// Ends the pairing under way with this device, whoever began it.
static void give_up_pairing(struct bh_dm *m, int err)
{
	struct pairing *p = &m->pairing;
	struct dev *d = p->dev;
	enum bh_link_kind k = p->radio;
	uint16_t handle = p->handle;
	struct op *o = p->op;
	p->cancel_err = err;
	if (k == BH_LE)
		bh_smp_cancel(&m->smp, handle, bh_now_ns());
	else
		bh_ssp_cancel(&m->ssp, handle, bh_now_ns());
	if (p->active && !p->saving && p->handle == handle && p->op == o)
		end_pairing(m, err, BH_PAIR_REFUSED_HERE);
	drop(m, d, k, BH_ST_REMOTE_USER_TERMINATED);
}

// Gives up what waits for a link with this device or for one to be encrypted.
static void give_up_ops(struct bh_dm *m, struct dev *d, int err)
{
	if (m->pairing.active && !m->pairing.saving && m->pairing.dev == d)
		give_up_pairing(m, err);
	for (unsigned i = 0; i < BH_DEV_OPS; i++) {
		struct op *o = &m->op[i];
		if (o->dev == d && (o->kind == OP_PAIR || o->kind == OP_CONNECT) && o->stage != AT_END &&
		    o->stage != AT_SAVE)
			complete(m, o, err, BH_PAIR_REFUSED_HERE);
	}
	if (m->attempt.active && m->attempt.dev == d)
		stop_attempt(m);
}

int bh_dev_cancel_pair(struct bh_service *sv, const struct bh_device *d)
{
	struct bh_dm *m = sv->dm;
	struct dev *e = dev_find(m, d->addr, d->random);
	if (!e)
		return -ENOENT;
	struct pairing *p = &m->pairing;
	struct op *o = op_of(m, e, OP_PAIR);
	if (p->active && p->dev == e) {
		if (p->saving)
			return -EALREADY;
		give_up_pairing(m, -ECANCELED);
	} else if (o) {
		complete(m, o, -ECANCELED, BH_PAIR_REFUSED_HERE);
		if (m->attempt.active && m->attempt.dev == e)
			stop_attempt(m);
		drop(m, e, o->radio, BH_ST_REMOTE_USER_TERMINATED);
	} else {
		return -ENOENT;
	}
	bh_sv_settle(sv);
	return 0;
}

int bh_dev_connect(struct bh_service *sv, const struct bh_device *d, bh_result_fn fn, void *arg)
{
	struct bh_dm *m = sv->dm;
	int rc = usable(sv);
	if (rc)
		return rc;
	struct dev *e = known(m, d);
	if (!e)
		return -ENOENT;
	if (BH_BOUND(BH_B_DEV_CONNECT_BLOCKED, e->rec.blocked))
		return -EPERM;
	if (BH_BOUND(BH_B_DEV_CONNECT_BONDED, !bonded(e)))
		return -ENOKEY;
	if (op_of(m, e, OP_PAIR) || op_of(m, e, OP_CONNECT) || op_of(m, e, OP_DISCONNECT) ||
	    op_of(m, e, OP_REMOVE) || (m->pairing.active && m->pairing.dev == e))
		return -EBUSY;
	enum bh_link_kind k = classic_bond(e) ? BH_CLASSIC : BH_LE;
	if (!(k == BH_LE ? sv->hci.le : sv->hci.bredr))
		return -ENOTSUP;
	if (k == BH_LE && m->need_own && !m->own_set)
		return -EADDRNOTAVAIL;
	struct op *o = op_new(m, OP_CONNECT, e, fn, arg);
	if (!o)
		return -ENOBUFS;
	o->radio = k;
	e->user_disc = false;
	e->fails = 0;
	e->not_before = 0;
	e->told = false;
	bh_sv_settle(sv);
	return 0;
}

int bh_dev_disconnect(struct bh_service *sv, const struct bh_device *d, bh_result_fn fn, void *arg)
{
	struct bh_dm *m = sv->dm;
	if (m->ended || sv->stopping)
		return -ESHUTDOWN;
	struct dev *e = known(m, d);
	if (!e)
		return -ENOENT;
	if (op_of(m, e, OP_DISCONNECT) || op_of(m, e, OP_REMOVE))
		return -EBUSY;
	bool something = has_links(e) || (m->attempt.active && m->attempt.dev == e) || op_of(m, e, OP_PAIR) ||
			 op_of(m, e, OP_CONNECT);
	e->user_disc = true;
	e->lost = false;
	if (!something) {
		bh_sv_settle(sv);
		return -ENOTCONN;
	}
	struct op *o = op_new(m, OP_DISCONNECT, e, fn, arg);
	if (!o)
		return -ENOBUFS;
	o->stage = AT_DROP;
	give_up_ops(m, e, -ECANCELED);
	drop_all(m, e);
	bh_sv_settle(sv);
	return 0;
}

int bh_dev_remove(struct bh_service *sv, const struct bh_device *d, bh_result_fn fn, void *arg)
{
	struct bh_dm *m = sv->dm;
	if (m->ended || sv->stopping)
		return -ESHUTDOWN;
	struct dev *e = known(m, d);
	if (!e)
		return -ENOENT;
	if (op_of(m, e, OP_REMOVE))
		return -EBUSY;
	struct op *o = op_new(m, OP_REMOVE, e, fn, arg);
	if (!o)
		return -ENOBUFS;
	o->stage = AT_DROP;
	e->removing = true;
	e->user_disc = true; // it does not come back by itself, also if the store cannot delete it
	e->lost = false;
	give_up_ops(m, e, -ECANCELED);
	struct op *dis = op_of(m, e, OP_DISCONNECT);
	if (dis)
		complete(m, dis, -ECANCELED, BH_PAIR_REFUSED_HERE);
	drop_all(m, e);
	// With nothing to wait for it is gone at once.
	if (!has_links(e) && !(m->attempt.active && m->attempt.dev == e) && !(m->pairing.active && m->pairing.dev == e))
		do_remove(m, o);
	bh_sv_settle(sv);
	return 0;
}

static struct dev *asked_of(struct bh_dm *m, const struct bh_device *d)
{
	struct pairing *p = &m->pairing;
	if (!p->active || !p->asking || !same_id(p->dev, d->addr, d->random))
		return NULL;
	return p->dev;
}

int bh_dev_answer(struct bh_service *sv, const struct bh_device *d, bool yes, uint32_t passkey)
{
	struct bh_dm *m = sv->dm;
	struct pairing *p = &m->pairing;
	if (!asked_of(m, d))
		return -ENOENT;
	int rc = p->radio == BH_LE ? bh_smp_answer(&m->smp, p->handle, yes, passkey, bh_now_ns())
				   : bh_ssp_answer(&m->ssp, p->handle, yes, passkey, bh_now_ns());
	bh_sv_settle(sv);
	return err_of(rc);
}

int bh_dev_answer_pin(struct bh_service *sv, const struct bh_device *d, const char *pin)
{
	struct bh_dm *m = sv->dm;
	struct pairing *p = &m->pairing;
	if (!asked_of(m, d))
		return -ENOENT;
	if (p->radio == BH_LE)
		return -EINVAL;
	int rc = pin ? bh_ssp_answer_pin(&m->ssp, p->handle, pin, strnlen(pin, 17), bh_now_ns())
		     : bh_ssp_answer(&m->ssp, p->handle, false, 0, bh_now_ns());
	bh_sv_settle(sv);
	return err_of(rc);
}

int bh_dev_set(struct bh_service *sv, const struct bh_device *d, const char *alias, int trusted, int blocked,
	       bh_result_fn fn, void *arg)
{
	struct bh_dm *m = sv->dm;
	if (m->ended || sv->stopping)
		return -ESHUTDOWN;
	struct dev *e = known(m, d);
	if (!e)
		return -ENOENT;
	if ((m->pairing.active && m->pairing.saving && m->pairing.dev == e) || op_of(m, e, OP_REMOVE))
		return -EBUSY;
	struct bh_record r = e->rec;
	take_seen(m, &r);
	if (alias)
		bh_utf8_clean(r.alias, sizeof r.alias, (const uint8_t *)alias, strlen(alias));
	if (trusted >= 0)
		r.trusted = trusted;
	if (blocked >= 0)
		r.blocked = blocked;
	int rc = 0;
	if (keepable(&r) && m->store_ok && full_for(m, e))
		rc = -ENOSPC;
	if (rc) {
		bh_wipe(&r, sizeof r);
		return rc;
	}
	struct op *o = NULL;
	if (fn) {
		o = op_new(m, OP_SET, e, fn, arg);
		if (!o) {
			bh_wipe(&r, sizeof r);
			return -ENOBUFS;
		}
		o->stage = AT_SAVE;
	}
	e->rec = r;
	bh_wipe(&r, sizeof r);
	if (e->rec.blocked) {
		e->lost = false;
		give_up_ops(m, e, -EPERM); // its links are ended by police_links()
	}
	if (keepable(&e->rec) || e->on_disk) {
		int w = store_record(m, SAVE_SET, e, &e->rec, o);
		if (!w && keepable(&e->rec))
			e->on_disk = true; // its place is taken
		else if (w && o)
			complete(m, o, w, BH_PAIR_FAILED);
	} else if (o) {
		complete(m, o, 0, BH_PAIR_OK);
	}
	publish(m, e);
	bh_sv_settle(sv);
	return 0;
}

int bh_service_visible(struct bh_service *sv, bool discoverable, bool pairable, unsigned seconds)
{
	struct bh_dm *m = sv->dm;
	if (m->ended || sv->stopping)
		return -ESHUTDOWN;
	if (discoverable || pairable) {
		int rc = usable(sv);
		if (rc)
			return rc;
		if (pairable && !m->store_ok)
			return -EROFS;
	}
	uint64_t ns = seconds * BH_SEC;
	if (BH_BOUND(BH_B_DEV_VISIBLE_MAX, !seconds || ns > BH_VISIBLE_NS))
		ns = BH_VISIBLE_NS;
	m->visible_d = discoverable;
	m->visible_p = pairable;
	m->visible_until = discoverable || pairable ? bh_now_ns() + ns : 0;
	bh_sv_settle(sv);
	return 0;
}

void bh_service_asker(struct bh_service *sv, const struct bh_asker *asker)
{
	struct bh_dm *m = sv->dm;
	m->asker = asker ? *asker : (struct bh_asker){ 0 };
	bh_sv_settle(sv);
}

void bh_dm_visible_flags(const struct bh_dm *m, bool *discoverable, bool *pairable)
{
	*discoverable = m && m->visible_d;
	*pairable = m && m->visible_p;
}

unsigned bh_service_saving(const struct bh_service *sv)
{
	unsigned n = 0;
	for (unsigned i = 0; i < SAVES; i++)
		n += sv->dm->save[i].what != 0;
	return n;
}

bool bh_dm_idle(const struct bh_dm *m)
{
	for (unsigned i = 0; i < SAVES; i++)
		if (m->save[i].what)
			return false;
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		if (m->op[i].kind)
			return false;
	return true;
}

void bh_service_end(struct bh_service *sv)
{
	struct bh_dm *m = sv->dm;
	if (m->ended)
		return;
	m->ended = true;
	m->downing = true;
	if (m->results_timer > 0)
		bh_loop_cancel(sv->loop, m->results_timer);
	m->results_timer = 0;
	bh_dm_down(m, -ESHUTDOWN);
	m->ready = false;
	if (m->store)
		bh_store_close(m->store); // calls every done() owed
	m->store = NULL;
	m->store_ok = false;
	for (unsigned i = 0; i < BH_DEV_OPS; i++)
		if (m->op[i].kind && m->op[i].stage != AT_END)
			complete(m, &m->op[i], -ESHUTDOWN, BH_PAIR_LOST);
	deliver(m);
}

struct bh_dm *bh_dm_new(struct bh_service *sv)
{
	struct bh_dm *m = calloc(1, sizeof *m);
	if (!m)
		return NULL;
	m->sv = sv;
	m->crypto = *bh_crypto_openssl();
	return m;
}

void bh_dm_start(struct bh_dm *m)
{
	struct bh_service *sv = m->sv;
	const struct bh_link_io lio = { .ctx = m, .up = link_up, .failed = link_failed, .down = link_down,
					.accept = link_accept, .encrypted = link_encrypted, .ltk_wanted = link_ltk,
					.acl = link_acl };
	bh_links_init(&m->links, &sv->hci, &lio);
	bh_l2cap_init(&m->l2cap, &sv->hci, &m->links);
	bh_l2cap_on_unencrypted(&m->l2cap, unencrypted, m);
	struct bh_pair_io pio = { .ctx = m, .ask = pio_ask, .done = pio_done, .bond = ssp_bond, .cod = pio_cod };
	bh_ssp_init(&m->ssp, &m->links, &pio, &m->crypto);
	bh_ssp_allow_pin(&m->ssp, !BH_BOUND(BH_B_DEV_NO_PIN, m->no_pin));
	pio.bond = smp_bond;
	bh_smp_init(&m->smp, &m->l2cap, &m->links, &m->crypto, &pio);
	bh_sdp_init(&m->sdp, &m->l2cap, NULL);
	bh_att_init(&m->att, &m->l2cap, &m->links, sv->adapter.name, APPEARANCE_COMPUTER);
	bh_att_guard_name(&m->att, name_readable, m);
}

void bh_dm_free(struct bh_dm *m)
{
	bh_wipe(m, sizeof *m);
	free(m);
}
