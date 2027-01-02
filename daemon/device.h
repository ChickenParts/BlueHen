// The device manager: pairing, remembering, connecting and reconnecting, on the daemon's
// service (service.h), for the front ends. Errors are negative errno values. Everything
// runs on the loop's thread.
//
// A request returns 0 when it is taken, and then its result_fn is called exactly once,
// later, never from inside the call that made the request. Otherwise it is not called.
// bh_service_end() and bh_service_free() call every result still owed, and none
// afterwards. A result_fn may make requests; so may ask().
#pragma once
#include "bluehen/crypto.h"
#include "bluehen/discovery.h"
#include "bluehen/pairing.h"
#include "store.h"

struct bh_service;

// err 0 is success, and then `result` is BH_PAIR_OK. Otherwise:
//   -EACCES        pairing, or encrypting with the kept key, did not succeed: see `result`
//   -EKEYREJECTED  the device no longer has our key (result BH_PAIR_NO_KEY_THERE); the
//                  bond is kept
//   -ECANCELED     given up by a request (cancel, disconnect, remove)
//   -EHOSTDOWN     the device did not answer
//   -ECONNRESET    the link went before it was done
//   -ECONNREFUSED  no connection could be made
//   -EPERM         the device has been blocked
//   -ENOKEY        paired, but the device wants nothing kept, so there is no bond
//   -EEXIST        pairing: the device says it is another one than it showed itself as, and
//                  one of the two is bonded or blocked; nothing is changed
//   -ENOSPC        as many devices are kept as can be (BH_BONDS_MAX)
//   -ENETDOWN, -ENODEV, -ESHUTDOWN
//                  switched off, the controller went or was reset, the daemon is ending
//   anything else  the key store could not write or delete (its errno)
typedef void (*bh_result_fn)(void *arg, int err, enum bh_pair_result result);

// Who is asked during a pairing. Of `record` only the address, names, class and the
// like are filled in, never a key; it lasts until ask() returns. `value` of
// BH_SHOW_PASSKEY and BH_SHOW_PIN is for the person's eyes: not for a log.
struct bh_asker {
	void *ctx;
	enum bh_io_cap cap;
	void (*ask)(void *ctx, const struct bh_record *record, enum bh_ask, uint32_t value);
	void (*cancel)(void *ctx); // the question, or the number shown, no longer matters
};

struct bh_service_config {
	const char *state_dir; // the key store's directory; NULL: nothing can be bonded
	bool no_pin;           // refuse the PIN pairing of devices older than Bluetooth 2.1
	// For tests; NULL: the system's calls and OpenSSL.
	const struct bh_store_sys *store_sys;
	const struct bh_crypto *crypto;
};
// Once, before bh_service_start(). 0, or why the key store cannot be used: the service
// works all the same, but nothing can be bonded.
int bh_service_setup(struct bh_service *, const struct bh_service_config *);

// What is known of a device beyond struct bh_device.
struct bh_dev_info {
	bool bonded, trusted, blocked, connected, authenticated;
	char alias[BH_NAME_MAX + 1]; // "" none
};
int bh_dev_info(struct bh_service *, const struct bh_device *, struct bh_dev_info *); // 0 or -ENOENT

// Make a bond. The asker (copied) is asked what has to be asked. Success means that the
// bond is on disk. A device that is bonded already is paired afresh, and its old bond
// stays if that fails.
// 0, -ENOENT (no such device), -EBUSY (a pairing runs, or this device is busy), -EPERM
// (blocked), -EROFS (no key store), -ENOSPC, -EADDRNOTAVAIL (LE, and we have no address
// that would last), -ENOTSUP (the controller lacks that radio), -EINVAL (no asker),
// -ENODEV, -ENETDOWN or -ESHUTDOWN.
int bh_dev_pair(struct bh_service *, const struct bh_device *, const struct bh_asker *, bh_result_fn, void *);
// Gives up the pairing with this device, asked for or not: its result_fn gets
// -ECANCELED. 0, -ENOENT (none) or -EALREADY (the bond is being written; too late).
int bh_dev_cancel_pair(struct bh_service *, const struct bh_device *);
// Connect to a bonded device and encrypt the link with its key. It also ends what a
// disconnect by the user started: the device may reconnect by itself again.
// 0, -ENOENT, -ENOKEY (not bonded), -EBUSY, -EPERM, -EADDRNOTAVAIL, -ENOBUFS, -ENODEV,
// -ENETDOWN or -ESHUTDOWN.
int bh_dev_connect(struct bh_service *, const struct bh_device *, bh_result_fn, void *);
// Ends the link and whatever is under way with the device. Until bh_dev_connect() or
// bh_dev_pair(), or until the daemon starts again, it is not called and its calls are
// refused. 0, -ENOENT, -ENOTCONN (nothing to end; the rest of this still holds),
// -EBUSY, -ENOBUFS or -ESHUTDOWN.
int bh_dev_disconnect(struct bh_service *, const struct bh_device *, bh_result_fn, void *);
// Ends pairing and link, deletes the bond and forgets the device. If the store cannot,
// the error says so and the device stays known. fn may be NULL.
// 0, -ENOENT, -EBUSY (being removed already), -ENOBUFS or -ESHUTDOWN.
int bh_dev_remove(struct bh_service *, const struct bh_device *, bh_result_fn, void *);
// The answer to ask(), for the pairing with this device. 0, -ENOENT (nothing is asked)
// or -EINVAL.
int bh_dev_answer(struct bh_service *, const struct bh_device *, bool yes, uint32_t passkey);
int bh_dev_answer_pin(struct bh_service *, const struct bh_device *, const char *pin); // NULL: no
// NULL or -1: keep. The alias is cleaned and cut like a name; "" removes it. A change
// applies at once; fn (may be NULL) says whether it is also on disk. A blocked device is
// disconnected, and neither called, answered nor paired with.
// 0, -ENOENT, -EBUSY (its bond is being written), -ENOSPC, -ENOBUFS or -ESHUTDOWN.
int bh_dev_set(struct bh_service *, const struct bh_device *, const char *alias, int trusted, int blocked,
	       bh_result_fn fn, void *arg);

// Be found by others, and let them pair, for at most BH_VISIBLE_NS (`seconds` 0: that
// long). Both false: off. It ends also with power off, a controller reset and the
// daemon. Pairing asked for by another device goes to the asker of bh_service_asker(),
// and is refused without one. 0, -EROFS (pairable, and no key store), -ENODEV,
// -ENETDOWN or -ESHUTDOWN.
int bh_service_visible(struct bh_service *, bool discoverable, bool pairable, unsigned seconds);
void bh_service_asker(struct bh_service *, const struct bh_asker *); // copied; NULL: refuse

// Changes to the key store that are not finished.
unsigned bh_service_saving(const struct bh_service *);
// Gives every result still owed, finishes what the key store has queued (it blocks for
// that) and refuses requests from then on. bh_service_free() does it too; a front end
// that frees what its result_fn needs calls it first.
void bh_service_end(struct bh_service *);
