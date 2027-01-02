// The key store: bonded devices and their keys, one file per device in
// DIR/<controller address>/, written so that a crash or a full disk leaves the old file
// or the new one and never anything else. A storage thread does the writing, so a slow
// disk delays nothing else.
//
// Everything is called on the loop's thread, and every done() arrives there. Changes
// happen in the order asked. What bh_store_each() shows is what is on disk: a change shows
// from just before its done(), and one that failed does not. Two failures do show, because
// the disk shows them: a removal after which the directory could not be synced, and a save
// after that in which the old file could not be put back either.
//
// The files hold secrets. Nothing of them is reported or printed, and every buffer that
// held one is wiped. The file system must offer owners, modes and hard links.
#pragma once
#include "bluehen/discovery.h"
#include "bluehen/pairing.h"
#include <sys/stat.h>
#include <sys/types.h>

struct bh_loop;
struct bh_store;

// All that is kept about one device. bond.addr and bond.random name it.
struct bh_record {
	struct bh_bond bond;
	char name[BH_NAME_MAX + 1], alias[BH_NAME_MAX + 1]; // UTF-8 without control characters
	uint32_t cod;
	uint16_t appearance;
	bool classic, le, trusted, blocked;
	uint8_t uuids[BH_DEV_UUIDS][16];
	unsigned n_uuids;
};

// err is 0 or a negative errno value.
typedef void (*bh_store_done_fn)(void *arg, int err);

// Makes dir if it is not there (its parent must be) and starts the storage thread. dir
// must belong to us and nobody else may write to it. NULL and *err (negative) if not.
struct bh_store *bh_store_open(struct bh_loop *, const char *dir, int *err);

// Chooses the controller, by its address (least significant byte first, as HCI has it),
// and reads its devices. A file that cannot be trusted or understood is reported once on
// stderr, left where it is, and not loaded. Leftovers of interrupted writes are removed.
// Reading takes place in this call. With another controller than before, it first waits
// for what is queued (the done() calls still come, from the loop). 0 or -errno; after an
// error there is no controller. Not to be called from bh_store_each().
int bh_store_use(struct bh_store *, const uint8_t controller[6]);

// The callback may save and remove; it may not close or change the controller.
void bh_store_each(struct bh_store *, void (*fn)(void *, const struct bh_record *), void *ctx);

// The following three return 0 when the change is queued: then done (which may be NULL) is
// called exactly once, later. Otherwise it is not called: -ENODEV (no controller), -EINVAL
// (not a record that can be kept), -EAGAIN (BH_STORE_QUEUE changes wait already),
// -ENOBUFS (BH_BONDS_MAX devices are kept already), -ESHUTDOWN (closing).

// Writes the whole record in place of what was kept for that device: nothing is merged.
// done(0) only once it is on the disk.
int bh_store_save(struct bh_store *, const struct bh_record *, bh_store_done_fn done, void *arg);
// Removing what is not there succeeds.
int bh_store_remove(struct bh_store *, const uint8_t addr[6], bool random, bh_store_done_fn done, void *arg);
// The static random address of a controller that has no public one (Core 6.0 Vol 6 Part B
// 1.3.2.1): made once by the caller and kept here.
int bh_store_set_own_address(struct bh_store *, const uint8_t addr[6], bh_store_done_fn done, void *arg);
// 0, -ENOENT (none is kept) or -ENODEV.
int bh_store_own_address(const struct bh_store *, uint8_t addr[6]);

// Finishes what is queued, calls every done() still owed (here, in order, before it
// returns; none afterwards) and frees the store. May be called from a done().
void bh_store_close(struct bh_store *);

// ---- the file format ----
// The text of a device's file, for the store, its tests and the fuzzer.
//
// The record in text, into out: the length, or -EINVAL if it cannot be kept or does not
// fit. out then holds secrets.
int bh_record_format(const struct bh_record *, char *out, size_t cap);
// 0, or -EINVAL with *why set to a reason that quotes nothing of the text. On failure the
// record is all zero. Only exactly what bh_record_format() writes is accepted.
int bh_record_parse(const void *text, size_t len, struct bh_record *, const char **why);

// ---- for tests ----
// The system calls the store makes, so that a test can make them fail or stop there.
struct bh_store_sys {
	int (*open_at)(int dir, const char *path, int flags, mode_t mode);
	int (*mkdir_at)(int dir, const char *path, mode_t mode);
	int (*stat_fd)(int fd, struct stat *);
	int (*chmod_fd)(int fd, mode_t mode);
	ssize_t (*read_fd)(int fd, void *, size_t);
	ssize_t (*write_fd)(int fd, const void *, size_t);
	int (*sync_fd)(int fd);
	int (*close_fd)(int fd);
	int (*link_at)(int from_dir, const char *from, int to_dir, const char *to, int flags);
	int (*rename_at)(int from_dir, const char *from, int to_dir, const char *to);
	int (*unlink_at)(int dir, const char *path, int flags);
};
extern const struct bh_store_sys bh_store_posix;
struct bh_store *bh_store_open_sys(struct bh_loop *, const char *dir, const struct bh_store_sys *, int *err);
