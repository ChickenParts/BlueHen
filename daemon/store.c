// The key store: see store.h.
//
// A file is replaced like this: the new text goes into ".NAME.tmp" and is synced, the old
// file gets a second name ".NAME.old", the new one is renamed over it and the directory is
// synced. Whatever stops us, NAME is the old file or the new one. The second name is there
// to put the old one back if the directory cannot be synced; where there are no hard links
// that is all that is lost.
//
// The loop's thread owns the records. The queue of changes is shared with the storage
// thread: it takes them in order, and done() is called from the loop, woken by a pipe so
// that nothing has to be allocated to report a change.
#include "store.h"
#include "core/adv.h"
#include "core/secret.h"
#include "rt/loop.h"
#include "rt/thread.h"
#include "rt/wake_pipe.h"
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(BH_BONDS_MAX <= BH_DEVICES_MAX, "every bonded device needs a place in the device table");
_Static_assert(BH_STORE_FILE_MAX >= 640 + 2 * BH_NAME_MAX + 33 * BH_DEV_UUIDS, "the longest record must fit");

#define DEVICE_LINE "bluehen-device 1\n"
#define ADDRESS_LINE "bluehen-address 1\n"
#define OWN "own-address"
#define NAME_BYTES 32 // of a file, also ".AA:BB:CC:DD:EE:FF-public.tmp"
#define KEY_TYPE_MAX 8u // link key types, Core 6.0 Vol 4 Part E 7.7.24

// ---- the text ----
struct out {
	char *p;
	size_t cap, n;
	bool over;
};

static void put(struct out *o, const char *s, size_t n)
{
	if (o->over || n > o->cap - o->n) {
		o->over = true;
		return;
	}
	memcpy(o->p + o->n, s, n);
	o->n += n;
}
static void text(struct out *o, const char *s) { put(o, s, strlen(s)); }
static void hex(struct out *o, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		char two[2] = { "0123456789abcdef"[p[i] >> 4], "0123456789abcdef"[p[i] & 15] };
		put(o, two, 2);
	}
}
static void number(struct out *o, uint32_t v, unsigned bytes) // most significant digit first
{
	while (bytes--) {
		uint8_t b = (uint8_t)(v >> 8 * bytes);
		hex(o, &b, 1);
	}
}
// "AA:BB:CC:DD:EE:FF", the most significant byte first; 17 characters.
static void addr_text(char out[18], const uint8_t a[6])
{
	snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", a[5], a[4], a[3], a[2], a[1], a[0]);
}
static void device_name(char out[NAME_BYTES], const uint8_t addr[6], bool random)
{
	char a[18];
	addr_text(a, addr);
	snprintf(out, NAME_BYTES, "%s-%s", a, random ? "random" : "public");
}
static void line_text(struct out *o, const char *key, const char *value)
{
	text(o, key);
	text(o, value);
	text(o, "\n");
}
static void line_flag(struct out *o, const char *key, bool v) { line_text(o, key, v ? "1" : "0"); }
static void line_hex(struct out *o, const char *key, const uint8_t *p, size_t n)
{
	text(o, key);
	hex(o, p, n);
	text(o, "\n");
}
static void line_number(struct out *o, const char *key, uint32_t v, unsigned bytes)
{
	text(o, key);
	number(o, v, bytes);
	text(o, "\n");
}

// A name as the rest of BlueHen has it: UTF-8 without control characters, and it ends. No
// line break can be in one, so it is written as it is.
static bool name_ok(const char *s)
{
	const char *end = memchr(s, 0, BH_NAME_MAX + 1);
	if (!end)
		return false;
	char clean[BH_NAME_MAX + 1];
	size_t n = (size_t)(end - s);
	return bh_utf8_clean(clean, sizeof clean, (const uint8_t *)s, n) == n && !memcmp(clean, s, n);
}
static bool zero(const uint8_t *p, size_t n)
{
	uint8_t any = 0;
	while (n--)
		any |= *p++;
	return !any;
}

// Why a record cannot be kept, or NULL.
static const char *problem(const struct bh_record *r)
{
	const struct bh_bond *b = &r->bond;
	if (!name_ok(r->name) || !name_ok(r->alias))
		return "a name that is not text";
	if (r->cod > 0xFFFFFF || r->n_uuids > BH_DEV_UUIDS || (b->has_link_key && b->link_key_type > KEY_TYPE_MAX))
		return "a value out of range";
	if ((b->has_link_key && zero(b->link_key, 16)) || (b->has_ltk && zero(b->ltk, 16)) ||
	    (b->has_local_ltk && zero(b->local_ltk, 16)) || (b->has_irk && zero(b->irk, 16)))
		return "a key that is all zero";
	return NULL;
}

int bh_record_format(const struct bh_record *r, char *buf, size_t cap)
{
	if (problem(r))
		return -EINVAL;
	const struct bh_bond *b = &r->bond;
	struct out o = { buf, cap, 0, false };
	char addr[18];
	addr_text(addr, b->addr);
	text(&o, DEVICE_LINE);
	line_text(&o, "address=", addr);
	line_text(&o, "type=", b->random ? "random" : "public");
	line_flag(&o, "classic=", r->classic);
	line_flag(&o, "le=", r->le);
	line_flag(&o, "trusted=", r->trusted);
	line_flag(&o, "blocked=", r->blocked);
	line_number(&o, "cod=", r->cod, 3);
	line_number(&o, "appearance=", r->appearance, 2);
	line_text(&o, "name=", r->name);
	line_text(&o, "alias=", r->alias);
	line_flag(&o, "authenticated=", b->authenticated);
	line_flag(&o, "sc=", b->sc);
	line_flag(&o, "has_link_key=", b->has_link_key);
	if (b->has_link_key) {
		char type[2] = { (char)('0' + b->link_key_type), 0 };
		line_hex(&o, "link_key=", b->link_key, 16);
		line_text(&o, "link_key_type=", type);
	}
	line_flag(&o, "has_ltk=", b->has_ltk);
	if (b->has_ltk) {
		line_hex(&o, "ltk=", b->ltk, 16);
		line_hex(&o, "ltk_rand=", b->rand, 8);
		line_number(&o, "ltk_ediv=", b->ediv, 2);
	}
	line_flag(&o, "has_local_ltk=", b->has_local_ltk);
	if (b->has_local_ltk) {
		line_hex(&o, "local_ltk=", b->local_ltk, 16);
		line_hex(&o, "local_ltk_rand=", b->local_rand, 8);
		line_number(&o, "local_ltk_ediv=", b->local_ediv, 2);
	}
	line_flag(&o, "has_irk=", b->has_irk);
	if (b->has_irk)
		line_hex(&o, "irk=", b->irk, 16);
	text(&o, "uuids=");
	for (unsigned i = 0; i < r->n_uuids; i++) {
		if (i)
			text(&o, ",");
		hex(&o, r->uuids[i], 16);
	}
	text(&o, "\nend\n");
	return o.over ? -EINVAL : (int)o.n;
}

// The lines come in the order they are written: each call takes the next one.
struct in {
	const char *p, *end;
	const char *why; // the first thing that was wrong
};

static bool literal(struct in *in, const char *s)
{
	size_t n = strlen(s);
	if ((size_t)(in->end - in->p) < n || memcmp(in->p, s, n))
		return false;
	in->p += n;
	return true;
}
// The value of the next line if that is "key=...". A line ends with a newline.
static bool line(struct in *in, const char *key, const char *why, const char **v, size_t *n)
{
	const char *nl;
	if (in->why)
		return false;
	if (!literal(in, key) || !(nl = memchr(in->p, '\n', (size_t)(in->end - in->p)))) {
		in->why = why;
		return false;
	}
	*v = in->p;
	*n = (size_t)(nl - in->p);
	in->p = nl + 1;
	return true;
}
static int digit(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
static bool unhex(const char *v, uint8_t *out, size_t bytes)
{
	for (size_t i = 0; i < bytes; i++) {
		int hi = digit(v[2 * i]), lo = digit(v[2 * i + 1]);
		if (hi < 0 || lo < 0)
			return false;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return true;
}
static void get_hex(struct in *in, const char *key, const char *why, uint8_t *out, size_t bytes)
{
	const char *v;
	size_t n;
	if (line(in, key, why, &v, &n) && (n != 2 * bytes || !unhex(v, out, bytes)))
		in->why = why;
}
static uint32_t get_number(struct in *in, const char *key, const char *why, unsigned bytes)
{
	uint8_t p[4] = { 0 };
	uint32_t v = 0;
	get_hex(in, key, why, p, bytes);
	for (unsigned i = 0; i < bytes; i++)
		v = v << 8 | p[i];
	return v;
}
// One of two words.
static bool get_choice(struct in *in, const char *key, const char *why, const char *no, const char *yes)
{
	const char *v;
	size_t n;
	if (!line(in, key, why, &v, &n))
		return false;
	if (n == strlen(yes) && !memcmp(v, yes, n))
		return true;
	if (n != strlen(no) || memcmp(v, no, n))
		in->why = why;
	return false;
}
static void get_name(struct in *in, const char *key, const char *why, char out[BH_NAME_MAX + 1])
{
	const char *v;
	size_t n;
	if (!line(in, key, why, &v, &n))
		return;
	if (n > BH_NAME_MAX) {
		in->why = why;
		return;
	}
	memcpy(out, v, n);
	if (!name_ok(out))
		in->why = why;
}
#define WHY(key) key, "bad or missing line: " key
#define FLAG(key) get_choice(&in, WHY(key), "0", "1")

static int addr_parse(const char *v, uint8_t addr[6])
{
	for (int i = 0; i < 6; i++) {
		const char *p = v + 3 * i;
		int value = 0;
		for (int k = 0; k < 2; k++) {
			int d = p[k] >= '0' && p[k] <= '9' ? p[k] - '0' : p[k] >= 'A' && p[k] <= 'F' ? p[k] - 'A' + 10 : -1;
			if (d < 0)
				return -1;
			value = value * 16 + d;
		}
		if (i < 5 && p[2] != ':')
			return -1;
		addr[5 - i] = (uint8_t)value;
	}
	return 0;
}
static void get_addr(struct in *in, uint8_t addr[6])
{
	const char *v;
	size_t n;
	if (line(in, WHY("address="), &v, &n) && (n != 17 || addr_parse(v, addr)))
		in->why = "bad or missing line: address=";
}

static const char *read_record(struct in in, struct bh_record *r)
{
	struct bh_bond *b = &r->bond;
	const char *v;
	size_t n;
	if (!literal(&in, DEVICE_LINE))
		return "not a device file of this version";
	get_addr(&in, b->addr);
	b->random = get_choice(&in, WHY("type="), "public", "random");
	r->classic = FLAG("classic=");
	r->le = FLAG("le=");
	r->trusted = FLAG("trusted=");
	r->blocked = FLAG("blocked=");
	r->cod = get_number(&in, WHY("cod="), 3);
	r->appearance = (uint16_t)get_number(&in, WHY("appearance="), 2);
	get_name(&in, WHY("name="), r->name);
	get_name(&in, WHY("alias="), r->alias);
	b->authenticated = FLAG("authenticated=");
	b->sc = FLAG("sc=");
	if ((b->has_link_key = FLAG("has_link_key="))) {
		get_hex(&in, WHY("link_key="), b->link_key, 16);
		if (line(&in, WHY("link_key_type="), &v, &n)) {
			if (n != 1 || v[0] < '0') // above KEY_TYPE_MAX: problem() says so
				in.why = "bad or missing line: link_key_type=";
			else
				b->link_key_type = (uint8_t)(v[0] - '0');
		}
	}
	if ((b->has_ltk = FLAG("has_ltk="))) {
		get_hex(&in, WHY("ltk="), b->ltk, 16);
		get_hex(&in, WHY("ltk_rand="), b->rand, 8);
		b->ediv = (uint16_t)get_number(&in, WHY("ltk_ediv="), 2);
	}
	if ((b->has_local_ltk = FLAG("has_local_ltk="))) {
		get_hex(&in, WHY("local_ltk="), b->local_ltk, 16);
		get_hex(&in, WHY("local_ltk_rand="), b->local_rand, 8);
		b->local_ediv = (uint16_t)get_number(&in, WHY("local_ltk_ediv="), 2);
	}
	if ((b->has_irk = FLAG("has_irk=")))
		get_hex(&in, WHY("irk="), b->irk, 16);
	if (line(&in, WHY("uuids="), &v, &n) && n) {
		// 32 digits each, with a comma between.
		bool bad = (n + 1) % 33 || (n + 1) / 33 > BH_DEV_UUIDS;
		for (size_t i = 0; !bad && i < (n + 1) / 33; i++) {
			bad = !unhex(v + 33 * i, r->uuids[i], 16) || (33 * i + 32 < n && v[33 * i + 32] != ',');
			r->n_uuids++;
		}
		if (bad)
			in.why = "bad or missing line: uuids=";
	}
	if (in.why)
		return in.why;
	if (!literal(&in, "end\n") || in.p != in.end)
		return "cut short, or more after the end";
	return problem(r);
}

int bh_record_parse(const void *buf, size_t len, struct bh_record *r, const char **why)
{
	memset(r, 0, sizeof *r);
	if (memchr(buf, 0, len))
		*why = "a NUL byte";
	else
		*why = read_record((struct in){ buf, (const char *)buf + len, NULL }, r);
	if (!*why)
		return 0;
	bh_wipe(r, sizeof *r);
	return -EINVAL;
}

// A static random address: the two top bits set, and the rest neither all zero nor all one
// (Core 6.0 Vol 6 Part B 1.3.2.1).
static bool static_address(const uint8_t a[6])
{
	unsigned ones = 0;
	for (int i = 0; i < 6; i++)
		for (int bit = 0; bit < (i == 5 ? 6 : 8); bit++)
			ones += a[i] >> bit & 1;
	return (a[5] & 0xC0) == 0xC0 && ones != 0 && ones != 46;
}
static int address_format(const uint8_t a[6], char *buf, size_t cap)
{
	struct out o = { buf, cap, 0, false };
	char addr[18];
	addr_text(addr, a);
	text(&o, ADDRESS_LINE);
	line_text(&o, "address=", addr);
	text(&o, "end\n");
	return o.over ? -EINVAL : (int)o.n;
}
static const char *address_read(const void *buf, size_t len, uint8_t addr[6])
{
	struct in in = { buf, (const char *)buf + len, NULL };
	if (!literal(&in, ADDRESS_LINE))
		return "not an address file of this version";
	get_addr(&in, addr);
	if (in.why)
		return in.why;
	if (!literal(&in, "end\n") || in.p != in.end)
		return "cut short, or more after the end";
	return static_address(addr) ? NULL : "not a static random address";
}

// ---- the store ----
enum kind { SAVE, REMOVE, OWN_ADDRESS };

struct job {
	enum kind kind;
	unsigned generation; // of the controller it was asked for
	bh_store_done_fn done;
	void *arg;
	struct bh_record r; // REMOVE: the device; OWN_ADDRESS: the address
	int err;            // from the storage thread, as `changed`
	bool changed;       // what is on disk is what was asked, even if err says it may not last
};

struct bh_store {
	struct bh_loop *loop;
	const struct bh_store_sys *sys;
	int root, dir; // dir -1: no controller. The storage thread uses dir while changes wait.
	uint8_t controller[6];
	unsigned generation;
	struct bh_record records[BH_BONDS_MAX];
	unsigned n_records;
	bool have_own;
	uint8_t own[6];
	// From head: n_finished changes that wait for their done(), then n_waiting for the disk.
	struct job jobs[BH_STORE_QUEUE];
	unsigned head, n_finished, n_waiting;
	mtx_t lock;       // the three counts and `stopping`
	cnd_t work, idle; // something to write; one thing written
	bool stopping;
	thrd_t thread;
	int wake[2];
	bool closing;
	unsigned delivering;
	char written[BH_STORE_FILE_MAX];     // the storage thread's
	char reading[BH_STORE_FILE_MAX + 1]; // the loop's
};

// ---- system calls: 0 or a descriptor, or -errno; an interrupted one is made again ----
static int sys_open(struct bh_store *s, int dir, const char *path, int flags)
{
	int fd;
	do
		fd = s->sys->open_at(dir, path, flags | O_CLOEXEC, 0600);
	while (fd < 0 && errno == EINTR);
	return fd < 0 ? -errno : fd;
}
#define AGAIN(call)                                                                                                    \
	do {                                                                                                           \
		int rc_;                                                                                               \
		do                                                                                                     \
			rc_ = (call);                                                                                  \
		while (rc_ && errno == EINTR);                                                                         \
		return rc_ ? -errno : 0;                                                                               \
	} while (0)
static int sys_mkdir(struct bh_store *s, int dir, const char *path) { AGAIN(s->sys->mkdir_at(dir, path, 0700)); }
static int sys_stat(struct bh_store *s, int fd, struct stat *st) { AGAIN(s->sys->stat_fd(fd, st)); }
static int sys_chmod(struct bh_store *s, int fd, mode_t mode) { AGAIN(s->sys->chmod_fd(fd, mode)); }
static int sys_sync(struct bh_store *s, int fd) { AGAIN(s->sys->sync_fd(fd)); }
static int sys_link(struct bh_store *s, const char *from, const char *to)
{
	AGAIN(s->sys->link_at(s->dir, from, s->dir, to, 0));
}
static int sys_rename(struct bh_store *s, const char *from, const char *to)
{
	AGAIN(s->sys->rename_at(s->dir, from, s->dir, to));
}
static int sys_unlink(struct bh_store *s, const char *name) { AGAIN(s->sys->unlink_at(s->dir, name, 0)); }
// Not made again: the descriptor is gone whatever close says. What was written is synced
// before, so an interrupted close loses nothing.
static int sys_close(struct bh_store *s, int fd) { return s->sys->close_fd(fd) && errno != EINTR ? -errno : 0; }

static int write_all(struct bh_store *s, int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t k = s->sys->write_fd(fd, p, n);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return k ? -errno : -EIO;
		p += k;
		n -= (size_t)k;
	}
	return 0;
}

// ---- writing, on the storage thread ----
static void spare_names(const char *name, char tmp[NAME_BYTES], char old[NAME_BYTES])
{
	snprintf(tmp, NAME_BYTES, ".%.26s.tmp", name);
	snprintf(old, NAME_BYTES, ".%.26s.old", name);
}

// Puts s->written[0..n) in the place of the file `name`.
static int replace(struct bh_store *s, const char *name, size_t n, bool *changed)
{
	char tmp[NAME_BYTES], old[NAME_BYTES];
	spare_names(name, tmp, old);
	sys_unlink(s, tmp); // left by a removal that failed, if by anything
	sys_unlink(s, old);
	int fd = sys_open(s, s->dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW);
	if (fd < 0)
		return fd;
	int rc = sys_chmod(s, fd, 0600); // whatever the umask took away
	if (!rc)
		rc = write_all(s, fd, s->written, n);
	if (!rc)
		rc = sys_sync(s, fd);
	int closed = sys_close(s, fd);
	if (!rc)
		rc = closed;
	bool had = false, fresh = false; // the old file has its second name; there is none
	if (!rc) {
		int linked = sys_link(s, name, old);
		had = !linked;
		fresh = linked == -ENOENT;
		rc = sys_rename(s, tmp, name);
	}
	if (rc) {
		sys_unlink(s, tmp);
		if (had)
			sys_unlink(s, old);
		return rc;
	}
	rc = sys_sync(s, s->dir);
	if (rc) {
		// The new file may not last, and the caller hears of a failure: back to the old one.
		if (had ? sys_rename(s, old, name) : !fresh || sys_unlink(s, name)) {
			*changed = true; // it cannot be taken back
			if (had)
				sys_unlink(s, old);
		} else {
			sys_sync(s, s->dir);
		}
		return rc;
	}
	*changed = true;
	if (had)
		sys_unlink(s, old);
	return 0;
}

static int erase(struct bh_store *s, const char *name, bool *changed)
{
	char tmp[NAME_BYTES], old[NAME_BYTES];
	int rc = sys_unlink(s, name);
	if (rc && rc != -ENOENT)
		return rc;
	*changed = true;
	spare_names(name, tmp, old); // no second name keeps the keys
	sys_unlink(s, tmp);
	sys_unlink(s, old);
	return sys_sync(s, s->dir); // also when it was gone: an earlier sync may have failed
}

static void run(struct bh_store *s, struct job *j)
{
	char name[NAME_BYTES];
	device_name(name, j->r.bond.addr, j->r.bond.random);
	j->changed = false;
	if (j->kind == REMOVE) {
		j->err = erase(s, name, &j->changed);
		return;
	}
	int n = j->kind == SAVE ? bh_record_format(&j->r, s->written, sizeof s->written)
				: address_format(j->r.bond.addr, s->written, sizeof s->written);
	j->err = n < 0 ? n : replace(s, j->kind == SAVE ? name : OWN, (size_t)n, &j->changed);
	bh_wipe(s->written, sizeof s->written);
}

static int storage_thread(void *arg)
{
	struct bh_store *s = arg;
	mtx_lock(&s->lock);
	for (;;) {
		while (!s->n_waiting && !s->stopping)
			cnd_wait(&s->work, &s->lock);
		if (!s->n_waiting)
			break;
		struct job *j = &s->jobs[(s->head + s->n_finished) % BH_STORE_QUEUE];
		mtx_unlock(&s->lock);
		run(s, j);
		mtx_lock(&s->lock);
		s->n_finished++;
		s->n_waiting--;
		cnd_signal(&s->idle);
		bh_wake_write(s->wake[1]);
	}
	mtx_unlock(&s->lock);
	return 0;
}

// ---- the records, on the loop's thread ----
static int find(const struct bh_store *s, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < s->n_records; i++)
		if (s->records[i].bond.random == random && !memcmp(s->records[i].bond.addr, addr, 6))
			return (int)i;
	return -1;
}
static bool same_device(const struct bh_record *a, const struct bh_record *b)
{
	return a->bond.random == b->bond.random && !memcmp(a->bond.addr, b->bond.addr, 6);
}

// Shows what a finished change has done to the disk.
static void apply(struct bh_store *s, const struct job *j)
{
	if (j->generation != s->generation || !j->changed)
		return;
	if (j->kind == OWN_ADDRESS) {
		memcpy(s->own, j->r.bond.addr, 6);
		s->have_own = true;
		return;
	}
	int i = find(s, j->r.bond.addr, j->r.bond.random);
	if (j->kind == SAVE) {
		if (i < 0 && s->n_records < BH_BONDS_MAX) // room() saw to it
			i = (int)s->n_records++;
		if (i >= 0)
			s->records[i] = j->r;
	} else if (i >= 0) {
		s->records[i] = s->records[--s->n_records];
		bh_wipe(&s->records[s->n_records], sizeof s->records[0]);
	}
}

static bool deliver_one(struct bh_store *s)
{
	mtx_lock(&s->lock);
	bool any = s->n_finished;
	struct job *j = &s->jobs[s->head];
	mtx_unlock(&s->lock);
	if (!any)
		return false;
	apply(s, j);
	bh_store_done_fn done = j->done;
	void *arg = j->arg;
	int err = j->err;
	bh_wipe(j, sizeof *j);
	mtx_lock(&s->lock);
	s->head = (s->head + 1) % BH_STORE_QUEUE;
	s->n_finished--;
	mtx_unlock(&s->lock);
	if (done)
		done(arg, err);
	return true;
}

static void destroy(struct bh_store *s)
{
	if (s->dir >= 0)
		close(s->dir);
	close(s->root);
	close(s->wake[0]);
	close(s->wake[1]);
	cnd_destroy(&s->work);
	cnd_destroy(&s->idle);
	mtx_destroy(&s->lock);
	bh_wipe(s, sizeof *s);
	free(s);
}

static void on_wake(void *arg, unsigned events)
{
	struct bh_store *s = arg;
	(void)events;
	bh_wake_drain(s->wake[0]);
	mtx_lock(&s->lock);
	unsigned n = s->n_finished; // what a done() asks for waits for the next turn
	mtx_unlock(&s->lock);
	s->delivering++;
	while (n-- && !s->closing)
		deliver_one(s);
	if (!--s->delivering && s->closing)
		destroy(s);
}

// ---- opening ----
// A directory of ours under `parent`, made if need be: its descriptor or -errno.
static int own_directory(struct bh_store *s, int parent, const char *name)
{
	int rc = sys_mkdir(s, parent, name);
	bool made = !rc;
	if (rc && rc != -EEXIST)
		return rc;
	if (made && fchmodat(parent, name, 0700, 0)) // whatever the umask took away
		return -errno;
	int fd = sys_open(s, parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	if (fd < 0)
		return fd;
	struct stat st;
	rc = sys_stat(s, fd, &st);
	if (!rc && (st.st_uid != geteuid() || (st.st_mode & 022)))
		rc = -EACCES;
	// Synced also when it was there: whoever made it may have died before doing so.
	int synced = sys_sync(s, parent);
	if (!rc && made)
		rc = synced;
	if (rc) {
		sys_close(s, fd);
		return rc;
	}
	return fd;
}

static int open_root(struct bh_store *s, const char *dir)
{
	size_t n = strlen(dir);
	while (n > 1 && dir[n - 1] == '/')
		n--;
	char *path = strndup(dir, n);
	if (!path)
		return -ENOMEM;
	char *slash = strrchr(path, '/');
	const char *parent = ".", *name = path;
	if (slash) {
		*slash = 0;
		parent = slash == path ? "/" : path;
		name = slash + 1;
	}
	int rc = -EINVAL;
	if (*name) {
		rc = sys_open(s, AT_FDCWD, parent, O_RDONLY | O_DIRECTORY);
		if (rc >= 0) {
			int pfd = rc;
			rc = own_directory(s, pfd, name);
			sys_close(s, pfd);
		}
	}
	free(path);
	return rc;
}

static int posix_open(int dir, const char *path, int flags, mode_t mode) { return openat(dir, path, flags, mode); }
const struct bh_store_sys bh_store_posix = { posix_open, mkdirat, fstat, fchmod,   read,    write,
					     fsync,      close,   linkat, renameat, unlinkat };

struct bh_store *bh_store_open_sys(struct bh_loop *loop, const char *dir, const struct bh_store_sys *sys, int *err)
{
	struct bh_store *s = calloc(1, sizeof *s);
	*err = -ENOMEM;
	if (!s)
		return NULL;
	s->loop = loop;
	s->sys = sys;
	s->dir = s->wake[0] = s->wake[1] = -1;
	s->root = open_root(s, dir);
	if (s->root < 0) {
		*err = s->root;
		free(s);
		return NULL;
	}
	*err = bh_wake_open(s->wake);
	if (*err)
		goto no_pipe;
	*err = -ENOMEM;
	if (mtx_init(&s->lock, mtx_plain) != thrd_success)
		goto no_lock;
	if (cnd_init(&s->work) != thrd_success)
		goto no_work;
	if (cnd_init(&s->idle) != thrd_success)
		goto no_idle;
	*err = bh_loop_fd(loop, s->wake[0], BH_IN, on_wake, s);
	if (*err)
		goto no_watch;
	// Signals are the loop thread's: the storage thread is made with all of them blocked.
	sigset_t all, before;
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &before);
	int made = thrd_create(&s->thread, storage_thread, s);
	pthread_sigmask(SIG_SETMASK, &before, NULL);
	if (made == thrd_success)
		return s;
	*err = -EAGAIN;
	bh_loop_fd(loop, s->wake[0], 0, NULL, NULL);
no_watch:
	cnd_destroy(&s->idle);
no_idle:
	cnd_destroy(&s->work);
no_work:
	mtx_destroy(&s->lock);
no_lock:
	close(s->wake[0]);
	close(s->wake[1]);
no_pipe:
	close(s->root);
	free(s);
	return NULL;
}

struct bh_store *bh_store_open(struct bh_loop *loop, const char *dir, int *err)
{
	return bh_store_open_sys(loop, dir, &bh_store_posix, err);
}

// ---- reading ----
static void report(const char *name, const char *why) { fprintf(stderr, "bluehend: key store: %s: %s\n", name, why); }

// The whole of a file of ours into s->reading. NULL, or why it is not to be trusted.
static const char *read_file(struct bh_store *s, const char *name, size_t *len)
{
	// Not blocking: a pipe put in a file's place must not hang us.
	int fd = sys_open(s, s->dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return fd == -ELOOP ? "a symbolic link" : "cannot be opened";
	struct stat st;
	const char *why = NULL;
	if (sys_stat(s, fd, &st))
		why = "cannot be examined";
	else if (!S_ISREG(st.st_mode))
		why = "not a regular file";
	else if (st.st_uid != geteuid())
		why = "belongs to someone else";
	else if (st.st_mode & 077)
		why = "open to others";
	size_t n = 0;
	while (!why) {
		ssize_t k = s->sys->read_fd(fd, s->reading + n, sizeof s->reading - n);
		if (!k)
			break;
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			why = "cannot be read";
		else if ((n += (size_t)k) > BH_STORE_FILE_MAX)
			why = "too large";
	}
	sys_close(s, fd);
	*len = n;
	return why;
}

static void load_device(struct bh_store *s, const char *name)
{
	struct bh_record r;
	size_t n;
	const char *why = read_file(s, name, &n);
	if (!why && !bh_record_parse(s->reading, n, &r, &why)) {
		char own[NAME_BYTES];
		device_name(own, r.bond.addr, r.bond.random);
		if (strcmp(own, name))
			why = "holds the record of another device";
		else if (s->n_records == BH_BONDS_MAX)
			why = "not loaded: as many devices as can be are loaded";
		else
			s->records[s->n_records++] = r;
		bh_wipe(&r, sizeof r);
	}
	bh_wipe(s->reading, sizeof s->reading);
	if (why)
		report(name, why);
}

static void load_own(struct bh_store *s)
{
	size_t n;
	const char *why = read_file(s, OWN, &n);
	if (!why && !(why = address_read(s->reading, n, s->own)))
		s->have_own = true;
	bh_wipe(s->reading, sizeof s->reading);
	if (why)
		report(OWN, why);
}

// "AA:BB:CC:DD:EE:FF-public" or "-random".
static bool is_device_name(const char *name)
{
	uint8_t addr[6];
	return strlen(name) == 24 && !addr_parse(name, addr) &&
	       (!strcmp(name + 17, "-public") || !strcmp(name + 17, "-random"));
}
// ".NAME.tmp" or ".NAME.old" of a name we write.
static bool is_leftover(const char *name)
{
	size_t n = strlen(name);
	char base[NAME_BYTES];
	if (name[0] != '.' || n < 6 || n - 5 >= sizeof base ||
	    (strcmp(name + n - 4, ".tmp") && strcmp(name + n - 4, ".old")))
		return false;
	memcpy(base, name + 1, n - 5);
	base[n - 5] = 0;
	return !strcmp(base, OWN) || is_device_name(base);
}

static int load(struct bh_store *s)
{
	int fd = sys_open(s, s->dir, ".", O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return fd;
	DIR *d = fdopendir(fd);
	if (!d) {
		int rc = -errno;
		sys_close(s, fd);
		return rc;
	}
	struct dirent *e;
	while ((errno = 0, e = readdir(d))) {
		if (is_leftover(e->d_name))
			sys_unlink(s, e->d_name);
		else if (!strcmp(e->d_name, OWN))
			load_own(s);
		else if (is_device_name(e->d_name))
			load_device(s, e->d_name);
	}
	int rc = -errno;
	closedir(d);
	return rc;
}

static void unload(struct bh_store *s)
{
	if (s->dir >= 0)
		sys_close(s, s->dir);
	s->dir = -1;
	s->generation++;
	bh_wipe(s->records, sizeof s->records);
	s->n_records = 0;
	s->have_own = false;
}

int bh_store_use(struct bh_store *s, const uint8_t controller[6])
{
	if (s->closing)
		return -ESHUTDOWN;
	if (s->dir >= 0 && !memcmp(controller, s->controller, 6))
		return 0;
	// The storage thread writes into the directory it is about to lose.
	mtx_lock(&s->lock);
	while (s->n_waiting)
		cnd_wait(&s->idle, &s->lock);
	mtx_unlock(&s->lock);
	unload(s);
	char name[18];
	addr_text(name, controller);
	int rc = own_directory(s, s->root, name);
	if (rc < 0)
		return rc;
	s->dir = rc;
	memcpy(s->controller, controller, 6);
	rc = load(s);
	if (rc)
		unload(s);
	return rc;
}

void bh_store_each(struct bh_store *s, void (*fn)(void *, const struct bh_record *), void *ctx)
{
	for (unsigned i = 0; i < s->n_records; i++)
		fn(ctx, &s->records[i]);
}

int bh_store_own_address(const struct bh_store *s, uint8_t addr[6])
{
	if (s->dir < 0)
		return -ENODEV;
	if (!s->have_own)
		return -ENOENT;
	memcpy(addr, s->own, 6);
	return 0;
}

// ---- asking for changes ----
// Whether a save of r leaves no more devices than can be loaded, with what still waits.
static bool room(const struct bh_store *s, const struct bh_record *r)
{
	if (find(s, r->bond.addr, r->bond.random) >= 0)
		return true;
	unsigned count = s->n_records, pending = s->n_finished + s->n_waiting;
	for (unsigned i = 0; i < pending; i++) {
		const struct job *j = &s->jobs[(s->head + i) % BH_STORE_QUEUE];
		if (j->kind != SAVE || j->generation != s->generation ||
		    find(s, j->r.bond.addr, j->r.bond.random) >= 0)
			continue;
		if (same_device(&j->r, r))
			return true;
		bool counted = false;
		for (unsigned k = 0; k < i; k++) {
			const struct job *before = &s->jobs[(s->head + k) % BH_STORE_QUEUE];
			counted |= before->kind == SAVE && before->generation == s->generation &&
				   same_device(&before->r, &j->r);
		}
		count += !counted;
	}
	return count < BH_BONDS_MAX;
}

static int ask(struct bh_store *s, enum kind kind, const struct bh_record *r, bh_store_done_fn done, void *arg)
{
	if (s->closing)
		return -ESHUTDOWN;
	if (s->dir < 0)
		return -ENODEV;
	int rc = 0;
	mtx_lock(&s->lock);
	unsigned pending = s->n_finished + s->n_waiting;
	if (pending == BH_STORE_QUEUE) {
		rc = -EAGAIN;
	} else if (kind == SAVE && !room(s, r)) {
		rc = -ENOBUFS;
	} else {
		struct job *j = &s->jobs[(s->head + pending) % BH_STORE_QUEUE];
		// Member by member: a whole job made elsewhere would leave the keys on the stack.
		j->kind = kind;
		j->generation = s->generation;
		j->done = done;
		j->arg = arg;
		j->r = *r;
		s->n_waiting++;
		cnd_signal(&s->work);
	}
	mtx_unlock(&s->lock);
	return rc;
}

int bh_store_save(struct bh_store *s, const struct bh_record *r, bh_store_done_fn done, void *arg)
{
	if (problem(r))
		return -EINVAL;
	// What is shown afterwards must be what would be read back: through the text and back.
	char buf[BH_STORE_FILE_MAX];
	struct bh_record clean;
	const char *why;
	int n = bh_record_format(r, buf, sizeof buf);
	int rc = n < 0 ? n : bh_record_parse(buf, (size_t)n, &clean, &why);
	if (!rc) {
		rc = ask(s, SAVE, &clean, done, arg);
		bh_wipe(&clean, sizeof clean);
	}
	bh_wipe(buf, sizeof buf);
	return rc;
}

int bh_store_remove(struct bh_store *s, const uint8_t addr[6], bool random, bh_store_done_fn done, void *arg)
{
	struct bh_record r = { .bond.random = random };
	memcpy(r.bond.addr, addr, 6);
	return ask(s, REMOVE, &r, done, arg);
}

int bh_store_set_own_address(struct bh_store *s, const uint8_t addr[6], bh_store_done_fn done, void *arg)
{
	if (s->dir >= 0 && !static_address(addr))
		return -EINVAL;
	struct bh_record r = { 0 };
	memcpy(r.bond.addr, addr, 6);
	return ask(s, OWN_ADDRESS, &r, done, arg);
}

void bh_store_close(struct bh_store *s)
{
	if (!s || s->closing)
		return;
	s->closing = true;
	mtx_lock(&s->lock);
	s->stopping = true;
	cnd_signal(&s->work);
	mtx_unlock(&s->lock);
	thrd_join(s->thread, NULL); // it writes all that waits before it ends
	bh_loop_fd(s->loop, s->wake[0], 0, NULL, NULL);
	s->delivering++;
	while (deliver_one(s))
		;
	if (!--s->delivering)
		destroy(s);
}
