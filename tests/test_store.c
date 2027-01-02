// The key store: what is saved comes back, what cannot be trusted does not load, and no
// failure or crash leaves anything but the old file or the new one. Failures are made with
// the store's table of system calls; every key here is made up.
#include "check.h"
#include "core/secret.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "store.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const uint8_t CTL[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, CTL2[6] = { 1, 2, 3, 4, 5, 6 };
#define CTL_DIR "66:55:44:33:22:11"
#define DEV1 "AA:00:00:00:00:01-public"

static struct bh_loop *L;
static char base[200];

// ---- a table of system calls that can fail, stop and wait ----
enum call { C_OPEN, C_MKDIR, C_STAT, C_CHMOD, C_READ, C_WRITE, C_SYNC, C_CLOSE, C_LINK, C_RENAME, C_UNLINK, C_N };
static pthread_mutex_t sys_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	int nth[C_N];    // the call (from 1, counted since arm()) that fails; 0 none
	int times[C_N];  // and how many from there
	int error[C_N];  // with this errno
	int seen[C_N];
	bool short_io;   // one byte at a time
	long crash_after; // _exit after this many calls; 0 never
	long calls;
	int gate;        // a descriptor the next write of a new file waits for; 0 none
	int foreign;     // fstat says someone else owns everything (1) or every file (2)
	char log[512];
} F;
static const void *last_write, *last_read; // the store's own buffers
static size_t last_write_n, last_read_n;

static void arm(void)
{
	pthread_mutex_lock(&sys_lock);
	memset(&F, 0, sizeof F);
	pthread_mutex_unlock(&sys_lock);
}
static void fail(enum call c, int nth, int error, int times)
{
	F.nth[c] = nth;
	F.error[c] = error;
	F.times[c] = times;
}
static bool fails_now(enum call c, const char *what)
{
	pthread_mutex_lock(&sys_lock);
	int n = ++F.seen[c];
	bool bad = F.nth[c] && n >= F.nth[c] && n < F.nth[c] + F.times[c];
	size_t used = strlen(F.log);
	if (what && used + strlen(what) + 2 < sizeof F.log) {
		strcat(F.log, what);
		strcat(F.log, " ");
	}
	pthread_mutex_unlock(&sys_lock);
	if (bad)
		errno = F.error[c];
	return bad;
}
static void after(void)
{
	if (F.crash_after && ++F.calls >= F.crash_after)
		_exit(42);
}
#define SEAM(c, what, call)                                                                                            \
	do {                                                                                                           \
		long r_ = fails_now(c, what) ? -1 : (long)(call);                                                      \
		after();                                                                                               \
		return r_;                                                                                             \
	} while (0)

static bool is_dir_fd(int fd)
{
	struct stat st;
	return !fstat(fd, &st) && S_ISDIR(st.st_mode);
}
static int f_open(int dir, const char *path, int flags, mode_t mode)
{
	SEAM(C_OPEN, flags & O_CREAT ? "create" : NULL, bh_store_posix.open_at(dir, path, flags, mode));
}
static int f_mkdir(int dir, const char *path, mode_t mode) { SEAM(C_MKDIR, NULL, bh_store_posix.mkdir_at(dir, path, mode)); }
static int f_stat(int fd, struct stat *st)
{
	if (fails_now(C_STAT, NULL))
		return -1;
	int rc = bh_store_posix.stat_fd(fd, st);
	if (!rc && (F.foreign == 1 || (F.foreign == 2 && S_ISREG(st->st_mode))))
		st->st_uid = geteuid() + 1;
	after();
	return rc;
}
static int f_chmod(int fd, mode_t mode) { SEAM(C_CHMOD, NULL, bh_store_posix.chmod_fd(fd, mode)); }
static ssize_t f_read(int fd, void *p, size_t n)
{
	if (!last_read || (const char *)p < (const char *)last_read)
		last_read = p; // where the buffer starts
	if (n > last_read_n)
		last_read_n = n;
	SEAM(C_READ, NULL, bh_store_posix.read_fd(fd, p, F.short_io && n ? 1 : n));
}
static ssize_t f_write(int fd, const void *p, size_t n)
{
	if (F.gate) {
		char c;
		ssize_t got = read(F.gate, &c, 1);
		(void)got;
		F.gate = 0;
	}
	if (!last_write || (const char *)p < (const char *)last_write ||
	    (const char *)p >= (const char *)last_write + last_write_n) {
		last_write = p;
		last_write_n = n;
	}
	SEAM(C_WRITE, "write", bh_store_posix.write_fd(fd, p, F.short_io && n ? 1 : n));
}
static int f_sync(int fd)
{
	SEAM(C_SYNC, is_dir_fd(fd) ? "syncdir" : "syncfile", bh_store_posix.sync_fd(fd));
}
static int f_close(int fd)
{
	bool file = !is_dir_fd(fd);
	if (fails_now(C_CLOSE, file ? "close" : NULL)) {
		int keep = errno;
		bh_store_posix.close_fd(fd); // as the real one: gone whatever it says
		errno = keep;
		after();
		return -1;
	}
	int rc = bh_store_posix.close_fd(fd);
	after();
	return rc;
}
static int f_link(int a, const char *from, int b, const char *to, int flags)
{
	SEAM(C_LINK, "link", bh_store_posix.link_at(a, from, b, to, flags));
}
static int f_rename(int a, const char *from, int b, const char *to)
{
	SEAM(C_RENAME, "rename", bh_store_posix.rename_at(a, from, b, to));
}
static int f_unlink(int dir, const char *path, int flags) { SEAM(C_UNLINK, "unlink", bh_store_posix.unlink_at(dir, path, flags)); }
static const struct bh_store_sys FAULTY = { f_open, f_mkdir, f_stat,   f_chmod,  f_read, f_write,
					    f_sync, f_close, f_link, f_rename, f_unlink };

// ---- freed memory ----
// With -Wl,--wrap=free: while watching, no block given back may hold a key.
static bool watch_free;
static int freed_with_key, freed_stores; // a store is the only block as large as its records
static bool has_key_bytes(const uint8_t *p, size_t n)
{
	static const uint8_t marks[] = { 0xC5, 0xD6, 0xE7, 0xB8 };
	for (size_t i = 0, run = 0; i < n; i++) {
		run = i && p[i] == p[i - 1] ? run + 1 : 1;
		if (run >= 8 && memchr(marks, p[i], sizeof marks))
			return true;
	}
	char text[9] = "c5c5c5c5";
	return memmem(p, n, text, 8) != NULL;
}
void __real_free(void *);
void __wrap_free(void *p);
void __wrap_free(void *p)
{
	if (watch_free && p) {
		freed_with_key += has_key_bytes(p, malloc_usable_size(p));
		freed_stores += malloc_usable_size(p) >= BH_BONDS_MAX * sizeof(struct bh_record);
	}
	__real_free(p);
}

// ---- files ----
static const char *at(const char *store, const char *file)
{
	static char path[4][512];
	static unsigned i;
	char *p = path[i++ % 4];
	snprintf(p, sizeof path[0], "%s/%s%s%s", base, store, file ? "/" : "", file ? file : "");
	return p;
}
static void put(const char *path, const void *data, size_t n, mode_t mode)
{
	unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	CHECK(fd >= 0);
	CHECK(write(fd, data, n) == (ssize_t)n);
	CHECK(fchmod(fd, mode) == 0);
	close(fd);
}
static long get(const char *path, char *out, size_t cap)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	long n = read(fd, out, cap - 1);
	close(fd);
	out[n > 0 ? n : 0] = 0;
	return n;
}
static int mode_of(const char *path)
{
	struct stat st;
	return lstat(path, &st) ? -1 : (int)(st.st_mode & 07777);
}
static bool exists(const char *path) { return mode_of(path) >= 0; }
static int count_files(const char *path)
{
	DIR *d = opendir(path);
	int n = 0;
	struct dirent *e;
	while (d && (e = readdir(d)))
		n += strcmp(e->d_name, ".") && strcmp(e->d_name, "..");
	if (d)
		closedir(d);
	return n;
}
// Removes what a test made under its own temporary directory, one entry at a time.
static void remove_tree(const char *path)
{
	struct stat st;
	if (lstat(path, &st))
		return;
	if (!S_ISDIR(st.st_mode)) {
		unlink(path);
		return;
	}
	chmod(path, 0700);
	DIR *d = opendir(path);
	struct dirent *e;
	while (d && (e = readdir(d))) {
		char sub[1024];
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
		remove_tree(sub);
	}
	if (d)
		closedir(d);
	rmdir(path);
}

// ---- stderr ----
static FILE *captured;
static int real_stderr;
static void capture(void)
{
	captured = tmpfile();
	fflush(stderr);
	real_stderr = dup(2);
	dup2(fileno(captured), 2);
}
static const char *captured_text(void)
{
	static char out[65536];
	fflush(stderr);
	dup2(real_stderr, 2);
	close(real_stderr);
	rewind(captured);
	size_t n = fread(out, 1, sizeof out - 1, captured);
	out[n] = 0;
	fclose(captured);
	return out;
}
static int times_in(const char *text, const char *what)
{
	int n = 0;
	for (const char *p = text; (p = strstr(p, what)); p += strlen(what))
		n++;
	return n;
}
static bool shows_a_key(const char *text)
{
	return strstr(text, "c5c5") || strstr(text, "d6d6") || strstr(text, "e7e7") || strstr(text, "b8b8") ||
	       strstr(text, "C5C5");
}

// ---- records ----
static struct bh_record rec(unsigned n)
{
	struct bh_record r;
	memset(&r, 0, sizeof r);
	r.bond.addr[0] = (uint8_t)n;
	r.bond.addr[1] = (uint8_t)(n >> 8);
	r.bond.addr[5] = 0xAA;
	r.bond.has_link_key = true;
	memset(r.bond.link_key, 0xC5, 16);
	r.bond.link_key_type = 4;
	r.classic = true;
	snprintf(r.name, sizeof r.name, "device %u", n);
	return r;
}
static struct bh_record full(unsigned n)
{
	struct bh_record r = rec(n);
	r.bond.random = true;
	r.bond.link_key_type = 8;
	r.bond.has_ltk = r.bond.has_local_ltk = r.bond.has_irk = r.bond.sc = r.bond.authenticated = true;
	memset(r.bond.ltk, 0xD6, 16);
	memset(r.bond.local_ltk, 0xE7, 16);
	memset(r.bond.irk, 0xB8, 16);
	for (int i = 0; i < 8; i++) {
		r.bond.rand[i] = (uint8_t)(i + 1);
		r.bond.local_rand[i] = (uint8_t)(0xF0 + i);
	}
	r.bond.ediv = 0x1234;
	r.bond.local_ediv = 0xFFFF;
	r.le = r.trusted = r.blocked = true;
	// The longest name, of what a name may hold: also '=', '\', spaces and other scripts.
	memset(r.name, 'n', BH_NAME_MAX);
	memcpy(r.name, " a=b\\n end\\ \xC3\xA9 \xF0\x9F\x8E\xA7 \xEF\xBF\xBD \xE2\x80\xA8", 27);
	strcpy(r.alias, "name=x");
	r.cod = 0xFFFFFF;
	r.appearance = 0x03C1;
	r.n_uuids = BH_DEV_UUIDS;
	for (unsigned u = 0; u < BH_DEV_UUIDS; u++)
		for (int i = 0; i < 16; i++)
			r.uuids[u][i] = (uint8_t)(u * 16 + (unsigned)i);
	return r;
}
static bool same(const struct bh_record *a, const struct bh_record *b)
{
	const struct bh_bond *x = &a->bond, *y = &b->bond;
	return !memcmp(x->addr, y->addr, 6) && x->random == y->random && x->has_link_key == y->has_link_key &&
	       !memcmp(x->link_key, y->link_key, 16) && x->link_key_type == y->link_key_type && x->has_ltk == y->has_ltk &&
	       !memcmp(x->ltk, y->ltk, 16) && !memcmp(x->rand, y->rand, 8) && x->ediv == y->ediv &&
	       x->has_local_ltk == y->has_local_ltk && !memcmp(x->local_ltk, y->local_ltk, 16) &&
	       !memcmp(x->local_rand, y->local_rand, 8) && x->local_ediv == y->local_ediv && x->sc == y->sc &&
	       x->has_irk == y->has_irk && !memcmp(x->irk, y->irk, 16) && x->authenticated == y->authenticated &&
	       !strcmp(a->name, b->name) && !strcmp(a->alias, b->alias) && a->cod == b->cod &&
	       a->appearance == b->appearance && a->classic == b->classic && a->le == b->le && a->trusted == b->trusted &&
	       a->blocked == b->blocked && a->n_uuids == b->n_uuids && !memcmp(a->uuids, b->uuids, a->n_uuids * 16);
}

// ---- what is loaded ----
static struct bh_record got[BH_BONDS_MAX + 4];
static unsigned n_got;
static void collect(void *ctx, const struct bh_record *r)
{
	(void)ctx;
	if (n_got < BH_BONDS_MAX + 4)
		got[n_got++] = *r;
}
static unsigned loaded(struct bh_store *s)
{
	n_got = 0;
	bh_store_each(s, collect, NULL);
	return n_got;
}
static const struct bh_record *find(struct bh_store *s, unsigned n)
{
	loaded(s);
	for (unsigned i = 0; i < n_got; i++)
		if (got[i].bond.addr[0] == (uint8_t)n && got[i].bond.addr[1] == (uint8_t)(n >> 8))
			return &got[i];
	return NULL;
}
static bool holds(struct bh_store *s, const struct bh_record *r)
{
	const struct bh_record *f = find(s, r->bond.addr[0] | (unsigned)r->bond.addr[1] << 8);
	return f && same(f, r);
}

// ---- done() ----
struct op {
	int called, err, order;
};
static int n_done;
static pthread_t loop_thread;
static bool wrong_thread, timed_out;
static void done(void *arg, int err)
{
	struct op *o = arg;
	o->called++;
	o->err = err;
	o->order = ++n_done;
	wrong_thread |= !pthread_equal(pthread_self(), loop_thread);
	bh_loop_quit(L);
}
static void too_long(void *arg)
{
	(void)arg;
	timed_out = true;
	bh_loop_quit(L);
}
// Runs the loop until so many done() calls came in all; 30 s only against a hang.
static void wait_done(int n)
{
	timed_out = false;
	int t = bh_loop_timer(L, bh_now_ns() + 30 * BH_SEC, too_long, NULL);
	while (n_done < n && !timed_out)
		bh_loop_run(L);
	bh_loop_cancel(L, t);
	CHECK(!timed_out);
}
static int save(struct bh_store *s, const struct bh_record *r)
{
	struct op o = { 0 };
	int rc = bh_store_save(s, r, done, &o);
	if (rc)
		return rc;
	CHECK(!o.called); // never from inside
	wait_done(n_done + 1);
	CHECK(o.called == 1);
	return o.err;
}
static int forget(struct bh_store *s, const struct bh_record *r)
{
	struct op o = { 0 };
	int rc = bh_store_remove(s, r->bond.addr, r->bond.random, done, &o);
	if (rc)
		return rc;
	CHECK(!o.called);
	wait_done(n_done + 1);
	CHECK(o.called == 1);
	return o.err;
}
static struct bh_store *store_of(const char *name, const uint8_t ctl[6])
{
	int err = 0;
	struct bh_store *s = bh_store_open_sys(L, at(name, NULL), &FAULTY, &err);
	CHECK(s && !err);
	if (s && ctl)
		CHECK(bh_store_use(s, ctl) == 0);
	return s;
}
static struct bh_store *store(const char *name) { return store_of(name, CTL); }

// ---- the tests ----
static void round_trip(void)
{
	arm();
	struct bh_store *s = store("round");
	CHECK(loaded(s) == 0);
	struct bh_record a = full(1), b = rec(2), c;
	memset(&c, 0, sizeof c); // nothing but an address: blocked, say
	c.bond.addr[0] = 3;
	c.blocked = true;
	CHECK(save(s, &a) == 0);
	CHECK(loaded(s) == 1 && holds(s, &a));
	CHECK(save(s, &b) == 0);
	CHECK(save(s, &c) == 0);
	CHECK(loaded(s) == 3 && holds(s, &a) && holds(s, &b) && holds(s, &c));
	bh_store_close(s);
	s = store("round");
	CHECK(loaded(s) == 3 && holds(s, &a) && holds(s, &b) && holds(s, &c));
	// A dual-mode device: the whole record is saved, and nothing of the old one is kept.
	struct bh_record two = rec(2);
	two.bond.has_ltk = true;
	memset(two.bond.ltk, 0xD6, 16);
	two.le = true;
	CHECK(save(s, &two) == 0);
	CHECK(holds(s, &two));
	struct bh_record less = rec(2);
	less.bond.has_link_key = false;
	memset(less.bond.link_key, 0, 16);
	less.bond.link_key_type = 0;
	CHECK(save(s, &less) == 0);
	// Bytes under a flag that is off are not kept, on disk or here.
	struct bh_record stale = less;
	memset(stale.bond.link_key, 0xC5, 16);
	memset(stale.bond.ltk, 0xD6, 16);
	memset(stale.bond.irk, 0xB8, 16);
	stale.bond.ediv = 7;
	stale.bond.link_key_type = 5;
	CHECK(save(s, &stale) == 0);
	CHECK(holds(s, &less));
	bh_store_close(s);
	s = store("round");
	CHECK(loaded(s) == 3 && holds(s, &less) && holds(s, &a) && holds(s, &c));
	CHECK(count_files(at("round", CTL_DIR)) == 3);
	bh_store_close(s);
	CHECK(!wrong_thread);
}

static void backends(void)
{
	struct bh_loop *keep = L;
	const char *name;
	for (unsigned i = 0; (name = bh_loop_backend_name(i)); i++) {
		arm();
		L = bh_loop_new(name);
		struct bh_store *s = store("backends");
		struct bh_record r = rec(10 + i);
		CHECK(save(s, &r) == 0);
		CHECK(holds(s, &r));
		CHECK(forget(s, &r) == 0);
		CHECK(loaded(s) == 0);
		bh_store_close(s);
		bh_loop_free(L);
	}
	L = keep;
}

static void modes(void)
{
	static const mode_t masks[] = { 0, 0777 };
	for (int i = 0; i < 2; i++) {
		arm();
		char name[32];
		snprintf(name, sizeof name, "modes%d", i);
		mode_t old = umask(masks[i]);
		struct bh_store *s = store(name);
		struct bh_record r = rec(1);
		CHECK(save(s, &r) == 0);
		CHECK(bh_store_set_own_address(s, (const uint8_t[]){ 1, 2, 3, 4, 5, 0xC0 }, NULL, NULL) == 0);
		bh_store_close(s);
		umask(old);
		CHECK(mode_of(at(name, NULL)) == 0700);
		CHECK(mode_of(at(name, CTL_DIR)) == 0700);
		CHECK(mode_of(at(name, CTL_DIR "/" DEV1)) == 0600);
		CHECK(mode_of(at(name, CTL_DIR "/own-address")) == 0600);
	}
}

static void refused_directories(void)
{
	int err = 0;
	arm();
	struct bh_store *s = store("dirs");
	struct bh_record r = rec(1);
	CHECK(save(s, &r) == 0);
	bh_store_close(s);

	static const mode_t wide[] = { 0720, 0702, 0777, 01777 };
	for (int i = 0; i < 4; i++) {
		CHECK(chmod(at("dirs", NULL), wide[i]) == 0);
		CHECK(!bh_store_open(L, at("dirs", NULL), &err) && err == -EACCES);
		CHECK(chmod(at("dirs", NULL), 0700) == 0);
		CHECK(chmod(at("dirs", CTL_DIR), wide[i]) == 0);
		s = bh_store_open(L, at("dirs", NULL), &err);
		CHECK(s && bh_store_use(s, CTL) == -EACCES);
		CHECK(loaded(s) == 0 && bh_store_save(s, &r, NULL, NULL) == -ENODEV);
		bh_store_close(s);
		CHECK(chmod(at("dirs", CTL_DIR), 0700) == 0);
	}
	CHECK(chmod(at("dirs", NULL), 0755) == 0); // others may look, the files are closed to them
	s = store("dirs");
	CHECK(holds(s, &r));
	bh_store_close(s);
	CHECK(chmod(at("dirs", NULL), 0700) == 0);

	arm();
	F.foreign = 1;
	CHECK(!bh_store_open_sys(L, at("dirs", NULL), &FAULTY, &err) && err == -EACCES);
	arm();

	CHECK(symlink(at("dirs", NULL), at("dirlink", NULL)) == 0);
	CHECK(!bh_store_open(L, at("dirlink", NULL), &err) && err < 0);
	CHECK(!bh_store_open(L, at("dirlink/", NULL), &err) && err < 0);
	CHECK(mkdir(at("linked", NULL), 0700) == 0);
	CHECK(symlink(at("dirs", CTL_DIR), at("linked", CTL_DIR)) == 0);
	s = bh_store_open(L, at("linked", NULL), &err);
	CHECK(s && bh_store_use(s, CTL) < 0);
	CHECK(loaded(s) == 0);
	bh_store_close(s);

	put(at("file", NULL), "x", 1, 0600);
	CHECK(!bh_store_open(L, at("file", NULL), &err) && err == -ENOTDIR);
	CHECK(!bh_store_open(L, at("no/parent", NULL), &err) && err == -ENOENT);
	CHECK(!bh_store_open(L, "", &err) && err < 0);
	s = bh_store_open(L, at("slash/", NULL), &err);
	CHECK(s && mode_of(at("slash", NULL)) == 0700);
	bh_store_close(s);
}

// ---- the text ----
static char good[BH_STORE_FILE_MAX]; // rec(1), with all its keys
static size_t good_n;

static bool refused(const void *text, size_t n)
{
	struct bh_record r;
	const char *why = NULL;
	memset(&r, 0x5A, sizeof r);
	int rc = bh_record_parse(text, n, &r, &why);
	static const struct bh_record zero;
	return rc == -EINVAL && why && *why && !shows_a_key(why) && !memcmp(&r, &zero, sizeof r);
}
// good with the first `from` replaced; true if that is refused.
static bool refused_with(const char *from, const char *to, size_t to_n)
{
	static char text[BH_STORE_FILE_MAX * 2];
	const char *p = strstr(good, from);
	if (!p) {
		printf("no '%s' in the example\n", from);
		return false;
	}
	size_t head = (size_t)(p - good), tail = good_n - head - strlen(from);
	memcpy(text, good, head);
	memcpy(text + head, to, to_n);
	memcpy(text + head + to_n, p + strlen(from), tail);
	return refused(text, head + to_n + tail);
}
#define BAD(from, to) CHECK(refused_with(from, to, sizeof(to) - 1))

static void format(void)
{
	struct bh_record r = full(1), back;
	strcpy(r.name, "Headphones");
	r.n_uuids = 2;
	int n = bh_record_format(&r, good, sizeof good);
	CHECK(n > 0);
	good_n = (size_t)n;
	good[good_n] = 0;
	static const char want[] = "bluehen-device 1\n"
				   "address=AA:00:00:00:00:01\n"
				   "type=random\n"
				   "classic=1\nle=1\ntrusted=1\nblocked=1\n"
				   "cod=ffffff\n"
				   "appearance=03c1\n"
				   "name=Headphones\n"
				   "alias=name=x\n"
				   "authenticated=1\nsc=1\n"
				   "has_link_key=1\n"
				   "link_key=c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5\n"
				   "link_key_type=8\n"
				   "has_ltk=1\n"
				   "ltk=d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6\n"
				   "ltk_rand=0102030405060708\n"
				   "ltk_ediv=1234\n"
				   "has_local_ltk=1\n"
				   "local_ltk=e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7\n"
				   "local_ltk_rand=f0f1f2f3f4f5f6f7\n"
				   "local_ltk_ediv=ffff\n"
				   "has_irk=1\n"
				   "irk=b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8\n"
				   "uuids=000102030405060708090a0b0c0d0e0f,101112131415161718191a1b1c1d1e1f\n"
				   "end\n";
	CHECK(!strcmp(good, want));
	const char *why = NULL;
	CHECK(bh_record_parse(good, good_n, &back, &why) == 0 && same(&r, &back));
	// The longest record fits, and every shorter buffer is refused, not overrun.
	struct bh_record big = full(2);
	memset(big.alias, '=', BH_NAME_MAX);
	static char text[BH_STORE_FILE_MAX];
	int m = bh_record_format(&big, text, sizeof text);
	CHECK(m > 0 && bh_record_parse(text, (size_t)m, &back, &why) == 0 && same(&big, &back));
	bool short_refused = true;
	for (int cap = 0; cap < m; cap++) {
		char *exact = malloc(cap ? (size_t)cap : 1); // so that an overrun is seen
		short_refused &= bh_record_format(&big, exact, (size_t)cap) == -EINVAL;
		free(exact);
	}
	CHECK(short_refused);

	// Cut anywhere, also at the end of a line.
	bool all = true;
	for (size_t cut = 0; cut < good_n; cut++)
		all &= refused(good, cut);
	CHECK(all);
	// Every line left out, and every line twice.
	for (const char *p = good; *p;) {
		const char *next = strchr(p, '\n') + 1;
		static char t[BH_STORE_FILE_MAX * 2];
		size_t head = (size_t)(p - good), line = (size_t)(next - p), rest = good_n - head - line;
		memcpy(t, good, head);
		memcpy(t + head, next, rest);
		CHECK(refused(t, head + rest));
		memcpy(t + head, p, line);
		memcpy(t + head + line, p, line + rest);
		CHECK(refused(t, good_n + line));
		p = next;
	}
	BAD("device 1", "device 2");
	BAD("bluehen-device", "bluehen-Device");
	BAD("type=random", "color=blue\ntype=random");
	BAD("type=random", "type=static");
	BAD("address=AA", "address=aa");
	BAD("address=AA", "address=A");
	BAD("address=AA:", "address=AA-");
	BAD("address=AA", "address=AG");
	BAD("classic=1", "classic=2");
	BAD("classic=1", "classic=");
	BAD("classic=1", "classic=01");
	BAD("cod=ffffff", "cod=fffff");
	BAD("cod=ffffff", "cod=1000000");
	BAD("cod=ffffff", "cod=FFFFFF");
	BAD("appearance=03c1", "appearance=3c1");
	BAD("appearance=03c1", "appearance=03cg");
	BAD("link_key=c5", "link_key=C5");
	BAD("link_key=c5", "link_key=c");
	BAD("link_key=c5", "link_key=c5c5");
	BAD("link_key=c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5", "link_key=00000000000000000000000000000000");
	BAD("ltk=d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6", "ltk=00000000000000000000000000000000");
	BAD("local_ltk=e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7", "local_ltk=00000000000000000000000000000000");
	BAD("irk=b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8", "irk=00000000000000000000000000000000");
	BAD("link_key_type=8", "link_key_type=9");
	BAD("link_key_type=8", "link_key_type=80");
	BAD("has_link_key=1", "has_link_key=0"); // a key without its flag
	BAD("has_ltk=1", "has_ltk=0");
	BAD("has_irk=1", "has_irk=0");
	BAD("link_key=c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5\n", ""); // a flag without its key
	BAD("ltk=d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6\n", "");
	BAD("name=Head", "name=He\0ad");
	BAD("name=Head", "name=He\tad");
	BAD("name=Head", "name=He\rad");
	BAD("name=Head", "name=He\x1B[2Jad");
	BAD("name=Head", "name=He\x7F");
	BAD("name=Head", "name=He\xC2\x85");     // a C1 control
	BAD("name=Head", "name=He\xFF");
	BAD("name=Head", "name=He\xC3");         // cut character
	BAD("name=Head", "name=He\xC0\xAF");     // overlong
	BAD("name=Head", "name=He\xED\xA0\x80"); // surrogate
	BAD("name=Head", "name=He\nad");
	BAD("alias=name", "alias=na\x01");
	BAD("uuids=00", "uuids=0");
	BAD("uuids=00", "uuids=,00");
	BAD("0e0f,1011", "0e0f;1011");
	BAD("1e1f\n", "1e1f,\n");
	BAD("end\n", "end\n\n");
	BAD("end\n", "end\nx");
	BAD("end\n", "End\n");
	BAD("end\n", "end");
	// A name one byte too long, and one UUID too many.
	static char longer[BH_NAME_MAX + 7];
	memcpy(longer, "name=", 5);
	memset(longer + 5, 'x', BH_NAME_MAX + 1);
	CHECK(refused_with("name=Headphones", longer, 5 + BH_NAME_MAX + 1));
	// A line far longer than the room for a name: nothing past it is written.
	static char endless[2000];
	memcpy(endless, "name=", 5);
	memset(endless + 5, 'x', sizeof endless - 5);
	CHECK(refused_with("name=Headphones", endless, sizeof endless));
	static char uuids[(BH_DEV_UUIDS + 2) * 33 + 8];
	strcpy(uuids, "uuids=");
	for (unsigned u = 0; u < BH_DEV_UUIDS - 1; u++)
		strcat(uuids, "000102030405060708090a0b0c0d0e0f,");
	CHECK(refused_with("uuids=", uuids, strlen(uuids)));
	CHECK(refused("", 0));
	// Random records of what is allowed, and noise.
	static char noise[BH_STORE_FILE_MAX + 100];
	memset(noise, 'a', sizeof noise);
	CHECK(refused(noise, sizeof noise));

	// What cannot be loaded is not written either.
	struct bh_record bad;
	static char out[BH_STORE_FILE_MAX];
#define NOT_KEPT(change)                                                                                               \
	bad = full(1);                                                                                                 \
	change;                                                                                                        \
	CHECK(bh_record_format(&bad, out, sizeof out) == -EINVAL)
	NOT_KEPT(strcpy(bad.name, "a\nend"));
	NOT_KEPT(strcpy(bad.alias, "a\x1B"));
	NOT_KEPT(strcpy(bad.name, "\xFF"));
	NOT_KEPT(memset(bad.name, 'a', sizeof bad.name));
	NOT_KEPT(memset(bad.alias, 'a', sizeof bad.alias));
	NOT_KEPT(bad.cod = 0x1000000);
	NOT_KEPT(bad.n_uuids = BH_DEV_UUIDS + 1);
	NOT_KEPT(memset(bad.bond.link_key, 0, 16));
	NOT_KEPT(memset(bad.bond.ltk, 0, 16));
	NOT_KEPT(memset(bad.bond.local_ltk, 0, 16));
	NOT_KEPT(memset(bad.bond.irk, 0, 16));
	NOT_KEPT(bad.bond.link_key_type = 9);
}

static void refused_files(void)
{
	arm();
	struct bh_store *s = store("files");
	struct bh_record a = rec(1), b = rec(2), c = rec(3);
	CHECK(save(s, &a) == 0 && save(s, &b) == 0 && save(s, &c) == 0);
	bh_store_close(s);
	char pa[512], pb[512];
	strcpy(pa, at("files", CTL_DIR "/" DEV1));
	strcpy(pb, at("files", CTL_DIR "/AA:00:00:00:00:02-public"));
	char text[BH_STORE_FILE_MAX], other[BH_STORE_FILE_MAX];
	long n = get(pa, text, sizeof text);
	CHECK(n > 0);

	// Each of these in the place of one device: the others load, the file stays.
	for (int kind = 0; kind < 9; kind++) {
		unlink(pa);
		switch (kind) {
		case 0:
			put(pa, text, (size_t)n, 0640);
			break;
		case 1:
			put(pa, text, (size_t)n, 0602);
			break;
		case 2:
			put(at("files.target", NULL), text, (size_t)n, 0600);
			CHECK(symlink(at("files.target", NULL), pa) == 0);
			break;
		case 3:
			CHECK(mkdir(pa, 0700) == 0);
			break;
		case 4:
			CHECK(mkfifo(pa, 0600) == 0); // must not wait for a writer
			break;
		case 5: {
			static char huge[BH_STORE_FILE_MAX + 1];
			memcpy(huge, text, (size_t)n);
			put(pa, huge, sizeof huge, 0600);
			break;
		}
		case 6:
			put(pa, text, (size_t)n - 4, 0600); // without "end"
			break;
		case 7:
			put(pa, text, 0, 0600);
			break;
		case 8:
			CHECK(get(pb, other, sizeof other) > 0);
			put(pa, other, strlen(other), 0600); // the record of another device
			break;
		}
		capture();
		s = store("files");
		const char *said = captured_text();
		CHECK(loaded(s) == 2 && holds(s, &b) && holds(s, &c));
		CHECK(times_in(said, DEV1) == 1 && times_in(said, "\n") == 1 && !shows_a_key(said));
		CHECK(kind != 5 || strstr(said, ": too large\n"));
		CHECK((kind != 3 && kind != 4) || strstr(said, ": not a regular file\n"));
		bh_store_close(s);
		CHECK(exists(pa));
		if (kind == 3)
			rmdir(pa);
	}
	// Somebody else's file.
	unlink(pa);
	put(pa, text, (size_t)n, 0600);
	s = store("files");
	CHECK(loaded(s) == 3);
	bh_store_close(s);
	arm();
	F.foreign = 2;
	capture();
	s = store("files");
	const char *whose = captured_text();
	CHECK(loaded(s) == 0 && times_in(whose, ": belongs to someone else\n") == 3);
	bh_store_close(s);
	arm();

	// Saved again under that name: the bad file is replaced, a link not followed.
	unlink(pa);
	put(at("files.target", NULL), "keep me", 7, 0600);
	CHECK(symlink(at("files.target", NULL), pa) == 0);
	capture();
	s = store("files");
	captured_text();
	CHECK(loaded(s) == 2);
	CHECK(save(s, &a) == 0);
	CHECK(mode_of(pa) == 0600 && get(at("files.target", NULL), other, sizeof other) == 7 && !strcmp(other, "keep me"));
	bh_store_close(s);
	put(pa, "junk", 4, 0666);
	capture();
	s = store("files");
	captured_text();
	CHECK(save(s, &a) == 0 && mode_of(pa) == 0600 && holds(s, &a));
	// Removing a bad file works too.
	put(pa, "junk", 4, 0666);
	CHECK(forget(s, &a) == 0 && !exists(pa));
	bh_store_close(s);

	// A read that fails is not a device; one that is interrupted or short is read on.
	arm();
	fail(C_READ, 1, EIO, 1);
	capture();
	s = store("files");
	const char *said = captured_text();
	CHECK(loaded(s) == 1 && times_in(said, "-public: ") == 1 && !shows_a_key(said));
	bh_store_close(s);
	arm();
	fail(C_READ, 1, EINTR, 3);
	F.short_io = true;
	s = store("files");
	CHECK(loaded(s) == 2 && holds(s, &b) && holds(s, &c));
	CHECK(F.seen[C_READ] > 100);
	bh_store_close(s);
	// The buffer the files were read into holds nothing afterwards.
	arm();
	last_read = NULL;
	last_read_n = 0;
	s = store("files");
	CHECK(last_read && !has_key_bytes(last_read, last_read_n));
	bh_store_close(s);
	arm();
}

static void leftovers(void)
{
	arm();
	struct bh_store *s = store("left");
	struct bh_record a = rec(1);
	CHECK(save(s, &a) == 0);
	bh_store_close(s);
	static const char *const ours[] = { "." DEV1 ".tmp", "." DEV1 ".old", ".BB:00:00:00:00:02-random.tmp",
					    ".own-address.tmp", ".own-address.old" };
	static const char *const theirs[] = { DEV1 ".tmp",    "." DEV1 ".tmpx",  "." DEV1,
					      ".x.tmp",       "notes",           ".aa:00:00:00:00:01-public.tmp",
					      "." DEV1 ".bak" };
	char path[512];
	for (unsigned i = 0; i < sizeof ours / sizeof *ours; i++) {
		snprintf(path, sizeof path, "%s/%s", at("left", CTL_DIR), ours[i]);
		put(path, "x", 1, 0600);
	}
	for (unsigned i = 0; i < sizeof theirs / sizeof *theirs; i++) {
		snprintf(path, sizeof path, "%s/%s", at("left", CTL_DIR), theirs[i]);
		put(path, "x", 1, 0600);
	}
	capture();
	s = store("left");
	const char *said = captured_text();
	CHECK(!*said && loaded(s) == 1);
	for (unsigned i = 0; i < sizeof ours / sizeof *ours; i++) {
		snprintf(path, sizeof path, "%s/%s", at("left", CTL_DIR), ours[i]);
		CHECK(!exists(path));
	}
	for (unsigned i = 0; i < sizeof theirs / sizeof *theirs; i++) {
		snprintf(path, sizeof path, "%s/%s", at("left", CTL_DIR), theirs[i]);
		CHECK(exists(path));
	}
	// One that appears while running does not stop a save.
	put(at("left", CTL_DIR "/." DEV1 ".tmp"), "x", 1, 0600);
	put(at("left", CTL_DIR "/." DEV1 ".old"), "x", 1, 0600);
	CHECK(save(s, &a) == 0);
	CHECK(!exists(at("left", CTL_DIR "/." DEV1 ".tmp")) && !exists(at("left", CTL_DIR "/." DEV1 ".old")));
	bh_store_close(s);
}

static void removing(void)
{
	arm();
	struct bh_store *s = store("remove");
	struct bh_record a = rec(1), b = rec(2);
	CHECK(forget(s, &a) == 0); // not there
	CHECK(save(s, &a) == 0 && save(s, &b) == 0);
	struct bh_record random = a; // the same address, the other kind: another device
	random.bond.random = true;
	CHECK(forget(s, &random) == 0 && loaded(s) == 2);
	CHECK(forget(s, &a) == 0 && loaded(s) == 1 && holds(s, &b));
	CHECK(!exists(at("remove", CTL_DIR "/" DEV1)) && count_files(at("remove", CTL_DIR)) == 1);
	// In the order asked: save then remove leaves nothing, remove then save the device.
	struct op o[4] = { 0 };
	int first = n_done;
	CHECK(bh_store_save(s, &a, done, &o[0]) == 0);
	CHECK(bh_store_remove(s, a.bond.addr, false, done, &o[1]) == 0);
	CHECK(bh_store_remove(s, b.bond.addr, false, done, &o[2]) == 0);
	CHECK(bh_store_save(s, &b, done, &o[3]) == 0);
	wait_done(first + 4);
	for (int i = 0; i < 4; i++)
		CHECK(o[i].called == 1 && !o[i].err && o[i].order == first + 1 + i);
	CHECK(loaded(s) == 1 && holds(s, &b));
	CHECK(bh_store_save(s, &a, NULL, NULL) == 0 && save(s, &b) == 0 && loaded(s) == 2);
	bh_store_close(s);
	s = store("remove");
	CHECK(loaded(s) == 2);
	bh_store_close(s);
}

static void order_of_calls(void)
{
	arm();
	struct bh_store *s = store("order");
	struct bh_record a = rec(1);
	CHECK(save(s, &a) == 0);
	arm();
	CHECK(save(s, &a) == 0); // when done() came, all of this had happened
	const char *p = F.log;
	static const char *const want[] = { "create ", "write ", "syncfile ", "close ", "link ", "rename ", "syncdir " };
	for (unsigned i = 0; i < sizeof want / sizeof *want; i++) {
		p = p ? strstr(p, want[i]) : NULL;
		CHECK(p != NULL);
	}
	arm();
	CHECK(forget(s, &a) == 0);
	p = strstr(F.log, "unlink ");
	CHECK(p && strstr(p, "syncdir "));
	// The text that was written holds nothing any more.
	arm();
	last_write = NULL;
	CHECK(save(s, &a) == 0);
	CHECK(last_write && !has_key_bytes(last_write, last_write_n));
	bh_store_close(s);
}

// Every way a save can fail: the caller hears of it, the old file stays, nothing is left.
static void failures(void)
{
	static const struct {
		enum call call;
		int nth, error;
		bool fresh_only, old_only;
	} table[] = {
		{ C_OPEN, 1, ENOSPC, false, false },  { C_CHMOD, 1, EPERM, false, false },
		{ C_WRITE, 1, ENOSPC, false, false }, { C_WRITE, 2, ENOSPC, false, false },
		{ C_WRITE, 1, EFBIG, false, false },  { C_SYNC, 1, ENOSPC, false, false },
		{ C_SYNC, 1, EIO, false, false },     { C_CLOSE, 1, ENOSPC, false, false },
		{ C_CLOSE, 1, EIO, false, false },
		{ C_RENAME, 1, ENOSPC, false, false }, { C_SYNC, 2, EIO, false, false },
		{ C_SYNC, 2, ENOSPC, false, false },
	};
	struct bh_record old = rec(1), new = full(1), other = rec(2);
	new.bond.random = false;
	for (unsigned i = 0; i < sizeof table / sizeof *table; i++) {
		for (int fresh = 0; fresh < 2; fresh++) {
			char name[32];
			snprintf(name, sizeof name, "fail%u.%d", i, fresh);
			arm();
			struct bh_store *s = store(name);
			CHECK(save(s, &other) == 0);
			if (!fresh)
				CHECK(save(s, &old) == 0);
			arm();
			F.short_io = table[i].call == C_WRITE && table[i].nth > 1; // some of it is written
			fail(table[i].call, table[i].nth, table[i].error, 1);
			CHECK(save(s, &new) == -table[i].error);
			CHECK(fresh ? loaded(s) == 1 && !find(s, 1) : loaded(s) == 2 && holds(s, &old));
			CHECK(count_files(at(name, CTL_DIR)) == (fresh ? 1 : 2));
			arm();
			bh_store_close(s);
			s = store(name);
			CHECK(fresh ? loaded(s) == 1 : loaded(s) == 2 && holds(s, &old));
			CHECK(save(s, &new) == 0 && holds(s, &new)); // and afterwards it works
			bh_store_close(s);
		}
	}
	// What is only interrupted or short succeeds. An interrupted close has closed.
	static const enum call again[] = { C_OPEN, C_WRITE, C_SYNC, C_LINK, C_RENAME, C_UNLINK, C_CLOSE };
	arm();
	struct bh_store *s = store("again");
	CHECK(save(s, &old) == 0);
	for (unsigned i = 0; i < sizeof again / sizeof *again; i++) {
		arm();
		fail(again[i], 1, EINTR, again[i] == C_CLOSE ? 1 : 3);
		if (again[i] == C_UNLINK)
			CHECK(forget(s, &old) == 0 && loaded(s) == 0);
		CHECK(save(s, &new) == 0 && holds(s, &new));
		CHECK(save(s, &old) == 0 && holds(s, &old));
		CHECK(count_files(at("again", CTL_DIR)) == 1);
	}
	arm();
	F.short_io = true;
	CHECK(save(s, &new) == 0 && F.seen[C_WRITE] > 100);
	arm();
	bh_store_close(s);
	s = store("again");
	CHECK(loaded(s) == 1 && holds(s, &new));

	// The directory cannot be synced and the old file cannot be put back: the new one is
	// there, and that is what is shown.
	arm();
	fail(C_SYNC, 2, EIO, 1);
	fail(C_RENAME, 2, EIO, 1);
	CHECK(save(s, &old) == -EIO && holds(s, &old));
	CHECK(count_files(at("again", CTL_DIR)) == 1);
	// The same for a new device, whose file cannot be taken away again.
	arm();
	fail(C_SYNC, 2, EIO, 1);
	fail(C_UNLINK, 3, EIO, 1); // after the two that clear the way
	CHECK(save(s, &other) == -EIO && holds(s, &other) && count_files(at("again", CTL_DIR)) == 2);

	// A file system without hard links, or an old file that is not ours to link to: saving
	// works all the same. Only when the directory cannot be synced there is no way back:
	// the old record is never lost for it, the new one is there and is shown.
	static const int no_link[] = { EPERM, EOPNOTSUPP, EMLINK, ENOSPC, ENOSYS };
	for (unsigned i = 0; i < sizeof no_link / sizeof *no_link; i++) {
		const struct bh_record *was = i % 2 ? &new : &old, *is = i % 2 ? &old : &new;
		arm();
		CHECK(save(s, was) == 0);
		arm();
		fail(C_LINK, 1, no_link[i], 9);
		CHECK(save(s, is) == 0 && holds(s, is));
		CHECK(count_files(at("again", CTL_DIR)) == 2);
		fail(C_SYNC, F.seen[C_SYNC] + 2, EIO, 1);
		CHECK(save(s, was) == -EIO && holds(s, was));
		CHECK(count_files(at("again", CTL_DIR)) == 2);
	}
	arm();
	CHECK(save(s, &old) == 0);

	// Removing: what is still there is still shown; what is gone is not, synced or not.
	arm();
	fail(C_UNLINK, 1, EIO, 1);
	CHECK(forget(s, &old) == -EIO && holds(s, &old));
	arm();
	fail(C_SYNC, 1, EIO, 1);
	CHECK(forget(s, &old) == -EIO && !find(s, 1) && loaded(s) == 1);
	arm();
	CHECK(forget(s, &old) == 0);
	CHECK(F.seen[C_SYNC] >= 1); // asked again, it is made sure
	bh_store_close(s);
}

// A full disk for real: the file may not grow beyond a few bytes.
static void file_too_large(void)
{
	arm();
	struct bh_store *s = store("fsize");
	struct bh_record old = rec(1);
	CHECK(save(s, &old) == 0);
	bh_store_close(s);
	fflush(stdout);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		signal(SIGXFSZ, SIG_IGN);
		L = bh_loop_new(NULL);
		int err;
		struct bh_store *c = bh_store_open(L, at("fsize", NULL), &err);
		if (!c || bh_store_use(c, CTL))
			_exit(2);
		struct rlimit lim = { 64, 64 };
		if (setrlimit(RLIMIT_FSIZE, &lim))
			_exit(3);
		struct bh_record new = full(1);
		new.bond.random = false;
		int rc = save(c, &new);
		_exit(rc == -EFBIG && holds(c, &old) && count_files(at("fsize", CTL_DIR)) == 1 && !fails ? 0 : 1);
	}
	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	s = store("fsize");
	CHECK(loaded(s) == 1 && holds(s, &old));
	bh_store_close(s);
}

// ---- crashes ----
static const uint8_t OWN1[6] = { 1, 1, 1, 1, 1, 0xC1 }, OWN2[6] = { 2, 2, 2, 2, 2, 0xC2 };
enum change { REPLACE, ADD, REMOVE, OWN };
// A child makes the change and dies after its k-th system call. Afterwards there is the
// old state or the new one.
static void crashes(enum change what)
{
	struct bh_record old = rec(1), new = full(1), other = rec(2);
	new.bond.random = false;
	int steps = 0, olds = 0, news = 0;
	for (long k = 1; k < 200; k++) {
		char name[32];
		snprintf(name, sizeof name, "crash%d.%ld", (int)what, k);
		arm();
		struct bh_store *s = store(name);
		CHECK(save(s, &other) == 0);
		if (what == REPLACE || what == REMOVE)
			CHECK(save(s, &old) == 0);
		if (what == OWN) {
			struct op o = { 0 };
			CHECK(bh_store_set_own_address(s, OWN1, done, &o) == 0);
			wait_done(n_done + 1);
		}
		bh_store_close(s);
		fflush(stdout);
		pid_t pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			fails = 0; // the child answers for itself
			L = bh_loop_new(NULL);
			s = store(name);
			arm();
			F.crash_after = k;
			struct op o = { 0 };
			if (what == REMOVE)
				bh_store_remove(s, old.bond.addr, false, done, &o);
			else if (what == OWN)
				bh_store_set_own_address(s, OWN2, done, &o);
			else
				bh_store_save(s, &new, done, &o);
			wait_done(n_done + 1);
			_exit(o.err || fails ? 1 : 0);
		}
		int status = 0;
		CHECK(waitpid(pid, &status, 0) == pid);
		int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
		CHECK(code == 42 || code == 0);
		arm();
		capture();
		s = store(name);
		const char *said = captured_text();
		CHECK(!*said); // nothing half written is ever seen
		CHECK(holds(s, &other));
		bool is_old = false, is_new = false;
		uint8_t own[6];
		const struct bh_record *f;
		switch (what) {
		case REPLACE:
			is_old = loaded(s) == 2 && holds(s, &old);
			is_new = loaded(s) == 2 && holds(s, &new);
			break;
		case ADD:
			f = find(s, 1);
			is_old = !f && n_got == 1;
			is_new = n_got == 2 && holds(s, &new);
			break;
		case REMOVE:
			is_old = loaded(s) == 2 && holds(s, &old);
			is_new = loaded(s) == 1;
			break;
		case OWN:
			CHECK(bh_store_own_address(s, own) == 0);
			is_old = !memcmp(own, OWN1, 6);
			is_new = !memcmp(own, OWN2, 6);
			break;
		}
		CHECK(is_old || is_new);
		olds += is_old;
		news += is_new;
		// No leftover stays.
		CHECK(count_files(at(name, CTL_DIR)) ==
		      (int)loaded(s) + (what == OWN ? 1 : 0));
		bh_store_close(s);
		remove_tree(at(name, NULL));
		if (code == 0) {
			CHECK(is_new);
			break;
		}
		steps++;
	}
	CHECK(steps >= (what == REMOVE ? 2 : 7));
	// A removal has changed the disk with its first call.
	CHECK((olds > 0 || what == REMOVE) && news > 1);
}

static void own_address(void)
{
	arm();
	int err;
	struct bh_store *s = bh_store_open(L, at("own", NULL), &err);
	uint8_t a[6];
	CHECK(s && bh_store_own_address(s, a) == -ENODEV);
	CHECK(bh_store_set_own_address(s, OWN1, NULL, NULL) == -ENODEV);
	bh_store_close(s);
	s = store("own");
	CHECK(bh_store_own_address(s, a) == -ENOENT);
	static const uint8_t bad[][6] = {
		{ 1, 2, 3, 4, 5, 0x00 },          // not static
		{ 1, 2, 3, 4, 5, 0x40 },          // resolvable
		{ 0, 0, 0, 0, 0, 0xC0 },          // the random part all zero
		{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, // or all one
	};
	for (int i = 0; i < 4; i++)
		CHECK(bh_store_set_own_address(s, bad[i], NULL, NULL) == -EINVAL);
	struct op o = { 0 };
	CHECK(bh_store_set_own_address(s, OWN1, done, &o) == 0);
	CHECK(bh_store_own_address(s, a) == -ENOENT); // not before it is on disk
	wait_done(n_done + 1);
	CHECK(o.called == 1 && !o.err && bh_store_own_address(s, a) == 0 && !memcmp(a, OWN1, 6));
	CHECK(loaded(s) == 0);
	char text[128];
	CHECK(get(at("own", CTL_DIR "/own-address"), text, sizeof text) > 0);
	CHECK(!strcmp(text, "bluehen-address 1\naddress=C1:01:01:01:01:01\nend\n"));
	// A failed change keeps the old one.
	arm();
	fail(C_RENAME, 1, ENOSPC, 1);
	o = (struct op){ 0 };
	CHECK(bh_store_set_own_address(s, OWN2, done, &o) == 0);
	wait_done(n_done + 1);
	CHECK(o.err == -ENOSPC && bh_store_own_address(s, a) == 0 && !memcmp(a, OWN1, 6));
	arm();
	// Per controller.
	CHECK(bh_store_use(s, CTL2) == 0 && bh_store_own_address(s, a) == -ENOENT);
	CHECK(bh_store_use(s, CTL) == 0);
	CHECK(bh_store_own_address(s, a) == 0);
	CHECK(!memcmp(a, OWN1, 6));
	bh_store_close(s);
	// A bad one is not used, is said once, and is replaced by the next.
	static const char *const junk[] = { "", "bluehen-address 1\naddress=C1:01:01:01:01:01\n",
					    "bluehen-address 2\naddress=C1:01:01:01:01:01\nend\n",
					    "bluehen-address 1\naddress=01:01:01:01:01:01\nend\n",
					    "bluehen-address 1\naddress=C1:01:01:01:01:01\nend\nx" };
	for (int i = 0; i < 5; i++) {
		put(at("own", CTL_DIR "/own-address"), junk[i], strlen(junk[i]), 0600);
		capture();
		s = store("own");
		const char *said = captured_text();
		CHECK(bh_store_own_address(s, a) == -ENOENT && times_in(said, "own-address") == 1);
		o = (struct op){ 0 };
		CHECK(bh_store_set_own_address(s, OWN2, done, &o) == 0);
		wait_done(n_done + 1);
		CHECK(!o.err && bh_store_own_address(s, a) == 0 && !memcmp(a, OWN2, 6));
		bh_store_close(s);
	}
}

static void refusals(void)
{
	arm();
	int err;
	struct bh_store *s = bh_store_open_sys(L, at("refuse", NULL), &FAULTY, &err);
	struct bh_record r = rec(1);
	struct op o = { 0 };
	CHECK(bh_store_save(s, &r, done, &o) == -ENODEV);
	CHECK(bh_store_remove(s, r.bond.addr, false, done, &o) == -ENODEV);
	CHECK(bh_store_use(s, CTL) == 0 && bh_store_use(s, CTL) == 0);
	strcpy(r.alias, "two\nlines");
	CHECK(bh_store_save(s, &r, done, &o) == -EINVAL);
	CHECK(!o.called && loaded(s) == 0);
	r.alias[0] = 0;
	// A controller directory that cannot be had: no controller.
	arm();
	fail(C_MKDIR, 1, ENOSPC, 1);
	CHECK(bh_store_use(s, CTL2) == -ENOSPC);
	CHECK(bh_store_save(s, &r, done, &o) == -ENODEV);
	arm();
	bh_store_close(s);
	for (int c = 0; c < 3; c++) { // open fails cleanly
		static const enum call calls[] = { C_OPEN, C_STAT, C_MKDIR };
		arm();
		fail(calls[c], 1, EIO, 1);
		err = 0;
		CHECK(!bh_store_open_sys(L, at("refuse", NULL), &FAULTY, &err) && err == -EIO);
	}
	arm();
}

static void queue_full(void)
{
	arm();
	struct bh_store *s = store("queue");
	int gate[2];
	CHECK(pipe(gate) == 0);
	F.gate = gate[0];
	struct bh_record r[BH_STORE_QUEUE + 1];
	static struct op o[BH_STORE_QUEUE + 1];
	int first = n_done;
	for (unsigned i = 0; i < BH_STORE_QUEUE; i++) {
		r[i] = rec(i + 1);
		CHECK(bh_store_save(s, &r[i], done, &o[i]) == 0);
	}
	r[BH_STORE_QUEUE] = rec(100);
	CHECK(bh_store_save(s, &r[BH_STORE_QUEUE], done, &o[BH_STORE_QUEUE]) == -EAGAIN);
	CHECK(bh_store_remove(s, r[0].bond.addr, false, done, &o[BH_STORE_QUEUE]) == -EAGAIN);
	CHECK(loaded(s) == 0);
	CHECK(write(gate[1], "", 1) == 1);
	wait_done(first + (int)BH_STORE_QUEUE);
	for (unsigned i = 0; i < BH_STORE_QUEUE; i++)
		CHECK(o[i].called == 1 && !o[i].err && o[i].order == first + 1 + (int)i);
	CHECK(!o[BH_STORE_QUEUE].called && loaded(s) == BH_STORE_QUEUE);
	CHECK(save(s, &r[BH_STORE_QUEUE]) == 0);
	close(gate[0]);
	close(gate[1]);
	bh_store_close(s);
}

static void table_full(void)
{
	arm();
	struct bh_store *s = store("full");
	struct bh_record r;
	for (unsigned i = 0; i < BH_BONDS_MAX - 1; i++) {
		r = rec(i + 1);
		CHECK(save(s, &r) == 0);
	}
	// One waiting twice is one device.
	struct bh_record x = rec(BH_BONDS_MAX);
	CHECK(forget(s, &x) == 0);
	CHECK(forget(s, &(struct bh_record){ .bond = rec(BH_BONDS_MAX - 1).bond }) == 0);
	struct bh_record y = rec(BH_BONDS_MAX - 1);
	int before = n_done;
	CHECK(bh_store_save(s, &x, NULL, NULL) == 0 && bh_store_save(s, &x, NULL, NULL) == 0);
	struct op last_of = { 0 };
	CHECK(bh_store_save(s, &y, done, &last_of) == 0);
	wait_done(before + 1);
	CHECK(forget(s, &x) == 0);
	// What waits counts too.
	struct op o[3] = { 0 };
	int first = n_done;
	struct bh_record last = rec(BH_BONDS_MAX), more = rec(BH_BONDS_MAX + 1), one = rec(1);
	CHECK(bh_store_save(s, &last, done, &o[0]) == 0);
	CHECK(bh_store_save(s, &more, done, &o[1]) == -ENOBUFS);
	CHECK(bh_store_save(s, &last, done, &o[1]) == 0); // the same again is no more
	CHECK(bh_store_save(s, &one, done, &o[2]) == 0);
	wait_done(first + 3);
	CHECK(loaded(s) == BH_BONDS_MAX && save(s, &more) == -ENOBUFS && save(s, &one) == 0);
	CHECK(forget(s, &one) == 0 && save(s, &more) == 0 && save(s, &one) == -ENOBUFS);
	bh_store_close(s);
	// More files than that: as many as there is room for, and the others are named.
	char text[BH_STORE_FILE_MAX], path[512];
	r = rec(BH_BONDS_MAX + 2);
	int n = bh_record_format(&r, text, sizeof text);
	snprintf(path, sizeof path, "%s/AA:00:00:00:00:%02X-public", at("full", CTL_DIR), BH_BONDS_MAX + 2);
	put(path, text, (size_t)n, 0600);
	capture();
	s = store("full");
	const char *said = captured_text();
	CHECK(loaded(s) == BH_BONDS_MAX);
	CHECK(times_in(said, "-public: ") == 1 && times_in(said, "\n") == 1);
	bh_store_close(s);
}

static void other_controller(void)
{
	arm();
	struct bh_store *s = store("two");
	struct bh_record a = rec(1), b = rec(2);
	CHECK(save(s, &a) == 0);
	// Changing controllers with a change waiting: it is made for the old one.
	struct op o = { 0 };
	int first = n_done;
	CHECK(bh_store_save(s, &b, done, &o) == 0);
	CHECK(bh_store_use(s, CTL2) == 0);
	CHECK(!o.called && loaded(s) == 0);
	wait_done(first + 1);
	CHECK(o.called == 1 && !o.err && loaded(s) == 0);
	CHECK(bh_store_use(s, CTL) == 0 && loaded(s) == 2 && holds(s, &a) && holds(s, &b));
	bh_store_close(s);
}

static struct bh_store *closing;
static int after_close;
static struct op again_op;
static void save_again(void *arg, int err)
{
	struct bh_record r = rec(7);
	done(arg, err);
	CHECK(bh_store_save(closing, &r, done, &again_op) == -ESHUTDOWN);
}
static void close_then(void *arg, int err)
{
	done(arg, err);
	bh_store_close(closing);
	closing = NULL;
	after_close = n_done;
}

static void closing_down(void)
{
	// close() finishes what waits and calls every done() before it returns.
	arm();
	struct bh_store *s = store("close");
	struct bh_record a = full(1), b = rec(2);
	struct op o[3] = { 0 };
	int first = n_done;
	closing = s;
	CHECK(bh_store_save(s, &a, save_again, &o[0]) == 0);
	CHECK(bh_store_save(s, &b, save_again, &o[1]) == 0);
	CHECK(bh_store_save(s, &b, NULL, NULL) == 0);
	CHECK(bh_store_remove(s, b.bond.addr, false, done, &o[2]) == 0);
	freed_with_key = freed_stores = 0;
	watch_free = true;
	bh_store_close(s);
	watch_free = false;
	CHECK(!freed_with_key && freed_stores == 1);
	CHECK(n_done == first + 3 && o[0].order == first + 1 && o[1].order == first + 2 && o[2].order == first + 3);
	CHECK(!o[0].err && !o[1].err && !o[2].err && !again_op.called);
	// Nothing comes afterwards. (The done() calls above asked the loop to quit while it
	// was not running, so it is run until the timer has in fact fired.)
	timed_out = false;
	bh_loop_timer(L, bh_now_ns() + 20 * BH_MS, too_long, NULL);
	while (!timed_out)
		bh_loop_run(L);
	CHECK(n_done == first + 3);
	s = store("close");
	CHECK(loaded(s) == 1 && holds(s, &a));
	// From a done() in the loop.
	closing = s;
	struct op c[3] = { 0 };
	first = n_done;
	after_close = 0;
	CHECK(bh_store_save(s, &a, close_then, &c[0]) == 0);
	CHECK(bh_store_save(s, &b, done, &c[1]) == 0);
	CHECK(bh_store_save(s, &a, done, &c[2]) == 0);
	freed_with_key = freed_stores = 0;
	watch_free = true;
	wait_done(first + 3);
	watch_free = false;
	CHECK(!freed_with_key && freed_stores == 1);
	CHECK(c[0].called == 1 && c[1].called == 1 && c[2].called == 1 && after_close == first + 3);
	bh_store_close(NULL);
}

int main(void)
{
	loop_thread = pthread_self();
	const char *tmp = getenv("TMPDIR");
	snprintf(base, sizeof base, "%s/bh-store-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base)) {
		perror(base);
		return 1;
	}
	L = bh_loop_new(NULL);
	round_trip();
	backends();
	modes();
	refused_directories();
	format();
	refused_files();
	leftovers();
	removing();
	order_of_calls();
	failures();
	file_too_large();
	for (enum change c = REPLACE; c <= OWN; c++)
		crashes(c);
	own_address();
	refusals();
	queue_full();
	table_full();
	other_controller();
	closing_down();
	bh_loop_free(L);
	remove_tree(base);
	return check_done();
}
