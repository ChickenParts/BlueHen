// org.bluez as BlueZ documents it, as far as discovery goes: ObjectManager at /,
// AgentManager1 and ProfileManager1 at /org/bluez, Adapter1 at /org/bluez/hci0 and a
// Device1 object for every device under it. Method calls come from any program the bus
// policy lets in; their arguments are checked.
#include "bluez.h"
#include "core/adv.h"
#include "dbus_loop.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROOT "/"
#define BLUEZ_PATH "/org/bluez"
#define HCI_PATH "/org/bluez/hci0"
#define PATH_BYTES 40 // HCI_PATH "/dev_AA_BB_CC_DD_EE_FF"
#define I_ADAPTER "org.bluez.Adapter1"
#define I_DEVICE "org.bluez.Device1"
#define I_AGENTS "org.bluez.AgentManager1"
#define I_PROFILES "org.bluez.ProfileManager1"
#define I_MANAGER "org.freedesktop.DBus.ObjectManager"
#define I_PROPS "org.freedesktop.DBus.Properties"
#define I_INTROSPECT "org.freedesktop.DBus.Introspectable"
#define AGENTS 8
#define AGENT_PATH_BYTES 128
#define SENDER_BYTES 256 // bus names are at most 255 bytes

struct client {
	char sender[SENDER_BYTES]; // "" free
	bool classic, le;          // its discovery filter
};
struct agent {
	char sender[SENDER_BYTES], path[AGENT_PATH_BYTES];
};
struct object {
	bool used;
	struct bh_device d;
};

struct bh_bluez {
	struct bh_service *service;
	struct bh_dbus *bus;
	DBusConnection *conn; // NULL while the bus is away
	bool present;
	struct bh_adapter adapter;
	uint32_t discoverable_timeout, pairable_timeout;
	struct object devices[BH_DEVICES_MAX];
	struct client clients[BH_CLIENTS_MAX];
	struct agent agents[AGENTS];
};

// ---- appending values ----
static void put_basic(DBusMessageIter *it, int type, const void *v)
{
	char sig[2] = { (char)type, 0 };
	DBusMessageIter var;
	dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, sig, &var);
	dbus_message_iter_append_basic(&var, type, v);
	dbus_message_iter_close_container(it, &var);
}
static void put_string(DBusMessageIter *it, const char *s) { put_basic(it, DBUS_TYPE_STRING, &s); }
static void put_bool(DBusMessageIter *it, bool b)
{
	dbus_bool_t v = b;
	put_basic(it, DBUS_TYPE_BOOLEAN, &v);
}
static void put_u32(DBusMessageIter *it, uint32_t v) { put_basic(it, DBUS_TYPE_UINT32, &v); }

static void put_strings(DBusMessageIter *it, const char *const *s, unsigned n)
{
	DBusMessageIter var, arr;
	dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "as", &var);
	dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "s", &arr);
	for (unsigned i = 0; i < n; i++)
		dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &s[i]);
	dbus_message_iter_close_container(&var, &arr);
	dbus_message_iter_close_container(it, &var);
}

// ---- properties ----
enum access { RO, RW };
struct prop {
	const char *name, *sig;
	enum access access;
};
enum {
	A_ADDRESS, A_ADDRESS_TYPE, A_NAME, A_ALIAS, A_CLASS, A_POWERED, A_DISCOVERABLE, A_DISCOVERABLE_TIMEOUT,
	A_PAIRABLE, A_PAIRABLE_TIMEOUT, A_DISCOVERING, A_UUIDS, A_ROLES, A_COUNT
};
static const struct prop adapter_props[A_COUNT] = {
	{ "Address", "s", RO },      { "AddressType", "s", RO },         { "Name", "s", RO },
	{ "Alias", "s", RW },        { "Class", "u", RO },               { "Powered", "b", RW },
	{ "Discoverable", "b", RW }, { "DiscoverableTimeout", "u", RW }, { "Pairable", "b", RW },
	{ "PairableTimeout", "u", RW }, { "Discovering", "b", RO },      { "UUIDs", "as", RO },
	{ "Roles", "as", RO },
};
enum {
	D_ADDRESS, D_ADDRESS_TYPE, D_NAME, D_ALIAS, D_ICON, D_CLASS, D_APPEARANCE, D_UUIDS, D_PAIRED, D_BONDED,
	D_CONNECTED, D_TRUSTED, D_BLOCKED, D_LEGACY, D_RSSI, D_TX_POWER, D_MFG, D_ADAPTER, D_RESOLVED, D_COUNT
};
static const struct prop device_props[D_COUNT] = {
	{ "Address", "s", RO },   { "AddressType", "s", RO },      { "Name", "s", RO },
	{ "Alias", "s", RW },     { "Icon", "s", RO },             { "Class", "u", RO },
	{ "Appearance", "q", RO }, { "UUIDs", "as", RO },          { "Paired", "b", RO },
	{ "Bonded", "b", RO },    { "Connected", "b", RO },        { "Trusted", "b", RW },
	{ "Blocked", "b", RW },   { "LegacyPairing", "b", RO },    { "RSSI", "n", RO },
	{ "TxPower", "n", RO },   { "ManufacturerData", "a{qv}", RO }, { "Adapter", "o", RO },
	{ "ServicesResolved", "b", RO },
};

// Freedesktop icon names from the appearance (Assigned Numbers 2.6), else the class of
// device (Assigned Numbers 2.8).
static const char *icon_of(const struct bh_device *d)
{
	if (d->has_appearance) {
		switch (d->appearance >> 6) {
		case 0x001:
			return "phone";
		case 0x002:
			return "computer";
		case 0x005:
			return "video-display";
		case 0x00A:
			return "multimedia-player";
		case 0x00B:
			return "scanner";
		case 0x00F: // human interface device
			switch (d->appearance) {
			case 0x03C1:
				return "input-keyboard";
			case 0x03C2:
			case 0x03C9:
				return "input-mouse";
			case 0x03C3:
			case 0x03C4:
				return "input-gaming";
			case 0x03C5:
				return "input-tablet";
			}
			break;
		case 0x021:
			return "audio-card";
		case 0x025: // wearable audio
			return d->appearance == 0x0943 ? "audio-headphones" : "audio-headset";
		}
	}
	if (!d->has_cod)
		return NULL;
	unsigned major = (d->cod >> 8) & 0x1F, minor = (d->cod >> 2) & 0x3F;
	switch (major) {
	case 1:
		return "computer";
	case 2:
		return "phone";
	case 3:
		return "network-wireless";
	case 4: // audio and video
		if (minor == 1 || minor == 2)
			return "audio-headset";
		if (minor == 6)
			return "audio-headphones";
		if (minor == 0x0C || minor == 0x0D)
			return "camera-video";
		return "audio-card";
	case 5: // peripheral: keyboard and pointing bits above a device kind
		if ((minor & 0x0F) == 5)
			return "input-tablet";
		if (minor & 0x10)
			return "input-keyboard";
		if (minor & 0x20)
			return "input-mouse";
		if ((minor & 0x0F) == 1 || (minor & 0x0F) == 2)
			return "input-gaming";
		return NULL;
	case 6: // imaging: flag bits
		if (d->cod & 0x80)
			return "printer";
		if (d->cod & 0x40)
			return "scanner";
		if (d->cod & 0x20)
			return "camera-photo";
		return NULL;
	}
	return NULL;
}

static bool device_has(const struct bh_device *d, int p)
{
	switch (p) {
	case D_NAME:
		return d->name[0] != 0;
	case D_ICON:
		return icon_of(d) != NULL;
	case D_CLASS:
		return d->has_cod;
	case D_APPEARANCE:
		return d->has_appearance;
	case D_RSSI:
		return d->has_rssi;
	case D_TX_POWER:
		return d->has_tx_power;
	case D_MFG:
		return d->has_mfg;
	default:
		return true;
	}
}

static void put_manufacturer(DBusMessageIter *it, const struct bh_device *d)
{
	DBusMessageIter var, dict, entry, inner, bytes;
	dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "a{qv}", &var);
	dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "{qv}", &dict);
	dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
	dbus_message_iter_append_basic(&entry, DBUS_TYPE_UINT16, &d->mfg.company);
	dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "ay", &inner);
	dbus_message_iter_open_container(&inner, DBUS_TYPE_ARRAY, "y", &bytes);
	const uint8_t *data = d->mfg.data;
	dbus_message_iter_append_fixed_array(&bytes, DBUS_TYPE_BYTE, &data, d->mfg.len);
	dbus_message_iter_close_container(&inner, &bytes);
	dbus_message_iter_close_container(&entry, &inner);
	dbus_message_iter_close_container(&dict, &entry);
	dbus_message_iter_close_container(&var, &dict);
	dbus_message_iter_close_container(it, &var);
}

static void put_device(DBusMessageIter *it, const struct bh_device *d, int p)
{
	char addr[18];
	bh_addr_str(addr, d->addr);
	switch (p) {
	case D_ADDRESS:
		put_string(it, addr);
		break;
	case D_ADDRESS_TYPE:
		put_string(it, d->random ? "random" : "public");
		break;
	case D_NAME:
		put_string(it, d->name);
		break;
	case D_ALIAS: // without a name, the address with dashes
		for (char *c = addr; *c; c++)
			if (*c == ':')
				*c = '-';
		put_string(it, d->name[0] ? d->name : addr);
		break;
	case D_ICON:
		put_string(it, icon_of(d));
		break;
	case D_CLASS:
		put_u32(it, d->cod);
		break;
	case D_APPEARANCE:
		put_basic(it, DBUS_TYPE_UINT16, &d->appearance);
		break;
	case D_UUIDS: {
		char text[BH_DEV_UUIDS][37];
		const char *list[BH_DEV_UUIDS];
		for (unsigned i = 0; i < d->n_uuids; i++) {
			bh_uuid_str(text[i], d->uuids[i]);
			list[i] = text[i];
		}
		put_strings(it, list, d->n_uuids);
		break;
	}
	case D_PAIRED:
	case D_BONDED:
		put_bool(it, d->bonded);
		break;
	case D_CONNECTED:
		put_bool(it, d->connected);
		break;
	case D_TRUSTED:
	case D_BLOCKED:
	case D_LEGACY:
	case D_RESOLVED:
		put_bool(it, false);
		break;
	case D_RSSI: {
		dbus_int16_t v = d->rssi;
		put_basic(it, DBUS_TYPE_INT16, &v);
		break;
	}
	case D_TX_POWER: {
		dbus_int16_t v = d->tx_power;
		put_basic(it, DBUS_TYPE_INT16, &v);
		break;
	}
	case D_MFG:
		put_manufacturer(it, d);
		break;
	case D_ADAPTER: {
		const char *path = HCI_PATH;
		put_basic(it, DBUS_TYPE_OBJECT_PATH, &path);
		break;
	}
	}
}

static void put_adapter(DBusMessageIter *it, const struct bh_bluez *b, int p)
{
	const struct bh_adapter *a = &b->adapter;
	char addr[18];
	bh_addr_str(addr, a->addr);
	switch (p) {
	case A_ADDRESS:
		put_string(it, addr);
		break;
	case A_ADDRESS_TYPE:
		put_string(it, "public");
		break;
	case A_NAME:
	case A_ALIAS:
		put_string(it, a->name);
		break;
	case A_CLASS:
		put_u32(it, a->cod);
		break;
	case A_POWERED:
		put_bool(it, a->powered);
		break;
	case A_DISCOVERABLE:
	case A_PAIRABLE:
		put_bool(it, false);
		break;
	case A_DISCOVERABLE_TIMEOUT:
		put_u32(it, b->discoverable_timeout);
		break;
	case A_PAIRABLE_TIMEOUT:
		put_u32(it, b->pairable_timeout);
		break;
	case A_DISCOVERING:
		put_bool(it, a->discovering);
		break;
	case A_UUIDS:
		put_strings(it, NULL, 0);
		break;
	case A_ROLES: {
		static const char *const roles[] = { "central" };
		put_strings(it, roles, 1);
		break;
	}
	}
}

// ---- objects ----
static void device_path(char out[PATH_BYTES], const struct bh_device *d)
{
	const uint8_t *a = d->addr;
	snprintf(out, PATH_BYTES, HCI_PATH "/dev_%02X_%02X_%02X_%02X_%02X_%02X", a[5], a[4], a[3], a[2], a[1], a[0]);
}

static struct object *object_at(struct bh_bluez *b, const char *path)
{
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		char p[PATH_BYTES];
		if (!b->devices[i].used)
			continue;
		device_path(p, &b->devices[i].d);
		if (!strcmp(p, path))
			return &b->devices[i];
	}
	return NULL;
}

// The exported object for this device: same address and same kind of address.
static struct object *object_of(struct bh_bluez *b, const struct bh_device *d)
{
	for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
		struct object *o = &b->devices[i];
		if (o->used && o->d.random == d->random && !memcmp(o->d.addr, d->addr, 6))
			return o;
	}
	return NULL;
}

// One {name: value} entry of an a{sv}.
static void open_entry(DBusMessageIter *dict, DBusMessageIter *entry, const char *name)
{
	dbus_message_iter_open_container(dict, DBUS_TYPE_DICT_ENTRY, NULL, entry);
	dbus_message_iter_append_basic(entry, DBUS_TYPE_STRING, &name);
}

// All properties of an interface, as a{sv}. o is NULL for the adapter and for
// interfaces that have none.
static void put_all(DBusMessageIter *it, const struct bh_bluez *b, const char *iface, const struct object *o)
{
	DBusMessageIter dict, entry;
	dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, "{sv}", &dict);
	if (!strcmp(iface, I_ADAPTER)) {
		for (int p = 0; p < A_COUNT; p++) {
			open_entry(&dict, &entry, adapter_props[p].name);
			put_adapter(&entry, b, p);
			dbus_message_iter_close_container(&dict, &entry);
		}
	} else if (o && !strcmp(iface, I_DEVICE)) {
		for (int p = 0; p < D_COUNT; p++) {
			if (!device_has(&o->d, p))
				continue;
			open_entry(&dict, &entry, device_props[p].name);
			put_device(&entry, &o->d, p);
			dbus_message_iter_close_container(&dict, &entry);
		}
	}
	dbus_message_iter_close_container(it, &dict);
}

// a{sa{sv}}: the interfaces of one object and their properties.
static void put_interfaces(DBusMessageIter *it, const struct bh_bluez *b, const char *const *ifaces, unsigned n,
			   const struct object *o)
{
	DBusMessageIter dict, entry;
	dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, "{sa{sv}}", &dict);
	for (unsigned i = 0; i < n; i++) {
		open_entry(&dict, &entry, ifaces[i]);
		put_all(&entry, b, ifaces[i], o);
		dbus_message_iter_close_container(&dict, &entry);
	}
	dbus_message_iter_close_container(it, &dict);
}

static const char *const root_ifaces[] = { I_AGENTS, I_PROFILES };
static const char *const adapter_ifaces[] = { I_ADAPTER };
static const char *const device_ifaces[] = { I_DEVICE };

static void put_object(DBusMessageIter *arr, const struct bh_bluez *b, const char *path, const char *const *ifaces,
		       unsigned n, const struct object *o)
{
	DBusMessageIter entry;
	dbus_message_iter_open_container(arr, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
	dbus_message_iter_append_basic(&entry, DBUS_TYPE_OBJECT_PATH, &path);
	put_interfaces(&entry, b, ifaces, n, o);
	dbus_message_iter_close_container(arr, &entry);
}

static void managed_objects(struct bh_bluez *b, DBusMessage *reply)
{
	DBusMessageIter it, arr;
	dbus_message_iter_init_append(reply, &it);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", &arr);
	put_object(&arr, b, BLUEZ_PATH, root_ifaces, 2, NULL);
	if (b->present) {
		put_object(&arr, b, HCI_PATH, adapter_ifaces, 1, NULL);
		for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
			char path[PATH_BYTES];
			if (!b->devices[i].used)
				continue;
			device_path(path, &b->devices[i].d);
			put_object(&arr, b, path, device_ifaces, 1, &b->devices[i]);
		}
	}
	dbus_message_iter_close_container(&it, &arr);
}

// ---- signals ----
static void send(struct bh_bluez *b, DBusMessage *m)
{
	if (b->conn && m)
		dbus_connection_send(b->conn, m, NULL);
	if (m)
		dbus_message_unref(m);
}

static void added(struct bh_bluez *b, const char *path, const char *const *ifaces, const struct object *o)
{
	DBusMessage *m = dbus_message_new_signal(ROOT, I_MANAGER, "InterfacesAdded");
	if (!m)
		return;
	DBusMessageIter it;
	dbus_message_iter_init_append(m, &it);
	dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &path);
	put_interfaces(&it, b, ifaces, 1, o);
	send(b, m);
}

static void removed(struct bh_bluez *b, const char *path, const char *iface)
{
	DBusMessage *m = dbus_message_new_signal(ROOT, I_MANAGER, "InterfacesRemoved");
	if (!m)
		return;
	DBusMessageIter it, arr;
	dbus_message_iter_init_append(m, &it);
	dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &path);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
	dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &iface);
	dbus_message_iter_close_container(&it, &arr);
	send(b, m);
}

// PropertiesChanged(interface, changed a{sv}, invalidated as). `changed` is a set of
// property numbers with a value now, `gone` of those that lost theirs.
static void properties_changed(struct bh_bluez *b, const char *path, const struct object *o, uint32_t changed,
			       uint32_t gone)
{
	const char *iface = o ? I_DEVICE : I_ADAPTER;
	const struct prop *table = o ? device_props : adapter_props;
	int count = o ? (int)D_COUNT : (int)A_COUNT;
	DBusMessage *m = dbus_message_new_signal(path, I_PROPS, "PropertiesChanged");
	if (!m)
		return;
	DBusMessageIter it, dict, entry, arr;
	dbus_message_iter_init_append(m, &it);
	dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &iface);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
	for (int p = 0; p < count; p++) {
		if (!(changed & (1u << p)))
			continue;
		open_entry(&dict, &entry, table[p].name);
		if (o)
			put_device(&entry, &o->d, p);
		else
			put_adapter(&entry, b, p);
		dbus_message_iter_close_container(&dict, &entry);
	}
	dbus_message_iter_close_container(&it, &dict);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
	for (int p = 0; p < count; p++)
		if (gone & (1u << p))
			dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &table[p].name);
	dbus_message_iter_close_container(&it, &arr);
	send(b, m);
}

static bool device_differs(const struct bh_device *a, const struct bh_device *n, int p)
{
	switch (p) {
	case D_NAME:
	case D_ALIAS:
		return strcmp(a->name, n->name) != 0;
	case D_ICON:
		return icon_of(a) != icon_of(n) && (!icon_of(a) || !icon_of(n) || strcmp(icon_of(a), icon_of(n)));
	case D_CLASS:
		return a->cod != n->cod || a->has_cod != n->has_cod;
	case D_APPEARANCE:
		return a->appearance != n->appearance || a->has_appearance != n->has_appearance;
	case D_UUIDS:
		return a->n_uuids != n->n_uuids;
	case D_PAIRED:
	case D_BONDED:
		return a->bonded != n->bonded;
	case D_CONNECTED:
		return a->connected != n->connected;
	case D_RSSI:
		return a->rssi != n->rssi || a->has_rssi != n->has_rssi;
	case D_TX_POWER:
		return a->tx_power != n->tx_power || a->has_tx_power != n->has_tx_power;
	case D_MFG:
		return a->has_mfg != n->has_mfg || a->mfg.company != n->mfg.company || a->mfg.len != n->mfg.len ||
		       memcmp(a->mfg.data, n->mfg.data, n->mfg.len);
	default:
		return false;
	}
}

// ---- from the service ----
static void on_device(void *ctx, const struct bh_device *d, enum bh_dev_change change)
{
	struct bh_bluez *b = ctx;
	struct object *o = object_of(b, d);
	char path[PATH_BYTES];
	device_path(path, d);
	if (change == BH_DEV_REMOVED) {
		if (o) {
			o->used = false;
			removed(b, path, I_DEVICE);
		}
		return;
	}
	if (!o) {
		// A public and a random address with the same bytes share a path: one is shown.
		if (object_at(b, path))
			return;
		for (unsigned i = 0; i < BH_DEVICES_MAX && !o; i++)
			if (!b->devices[i].used)
				o = &b->devices[i];
		if (!o)
			return;
		o->used = true;
		o->d = *d;
		added(b, path, device_ifaces, o);
		return;
	}
	uint32_t changed = 0, gone = 0;
	for (int p = 0; p < D_COUNT; p++) {
		if (!device_differs(&o->d, d, p))
			continue;
		if (device_has(d, p))
			changed |= 1u << p;
		else if (device_has(&o->d, p))
			gone |= 1u << p;
	}
	o->d = *d;
	if (changed || gone)
		properties_changed(b, path, o, changed, gone);
}

static void on_adapter(void *ctx, bool present)
{
	struct bh_bluez *b = ctx;
	b->present = present;
	if (present) {
		b->adapter = *bh_service_adapter(b->service);
		added(b, HCI_PATH, adapter_ifaces, NULL);
		return;
	}
	memset(b->devices, 0, sizeof b->devices); // the service removed them already
	removed(b, HCI_PATH, I_ADAPTER);
}

static void on_adapter_changed(void *ctx)
{
	struct bh_bluez *b = ctx;
	const struct bh_adapter *a = bh_service_adapter(b->service);
	if (!a)
		return;
	uint32_t changed = 0;
	if (a->powered != b->adapter.powered)
		changed |= 1u << A_POWERED;
	if (a->discovering != b->adapter.discovering)
		changed |= 1u << A_DISCOVERING;
	if (memcmp(a->addr, b->adapter.addr, 6))
		changed |= 1u << A_ADDRESS;
	if (a->cod != b->adapter.cod)
		changed |= 1u << A_CLASS;
	b->adapter = *a;
	if (changed)
		properties_changed(b, HCI_PATH, NULL, changed, 0);
}

// ---- method calls ----
static void reply_error(struct bh_bluez *b, DBusMessage *m, const char *name, const char *text)
{
	send(b, dbus_message_new_error(m, name, text));
}
#define BLUEZ_ERROR(b, m, what, text) reply_error(b, m, "org.bluez.Error." what, text)
static void reply_ok(struct bh_bluez *b, DBusMessage *m) { send(b, dbus_message_new_method_return(m)); }
static void invalid(struct bh_bluez *b, DBusMessage *m) { BLUEZ_ERROR(b, m, "InvalidArguments", "Invalid arguments"); }

static struct client *client_of(struct bh_bluez *b, const char *sender, bool make)
{
	struct client *spare = NULL;
	for (unsigned i = 0; i < BH_CLIENTS_MAX; i++) {
		struct client *c = &b->clients[i];
		if (!c->sender[0])
			spare = spare ? spare : c;
		else if (!strcmp(c->sender, sender))
			return c;
	}
	if (!make || !spare || strlen(sender) >= sizeof spare->sender)
		return NULL;
	strcpy(spare->sender, sender);
	spare->classic = spare->le = true;
	return spare;
}

static void start_discovery(struct bh_bluez *b, DBusMessage *m, const char *sender)
{
	struct client *c = client_of(b, sender, true);
	if (!c) {
		BLUEZ_ERROR(b, m, "Failed", "Too many clients");
		return;
	}
	if (bh_service_voted(b->service, c)) {
		BLUEZ_ERROR(b, m, "InProgress", "Operation already in progress");
		return;
	}
	int rc = bh_service_discover(b->service, c, c->classic, c->le);
	if (rc == -ENODEV || rc == -ENETDOWN)
		BLUEZ_ERROR(b, m, "NotReady", "Resource Not Ready");
	else if (rc)
		BLUEZ_ERROR(b, m, "Failed", "The controller cannot do that");
	else
		reply_ok(b, m);
}

static void stop_discovery(struct bh_bluez *b, DBusMessage *m, const char *sender)
{
	struct client *c = client_of(b, sender, false);
	if (!c || bh_service_undiscover(b->service, c) != 0)
		BLUEZ_ERROR(b, m, "Failed", "No discovery started");
	else
		reply_ok(b, m);
}

// SetDiscoveryFilter(a{sv}): "Transport" is "auto", "bredr" or "le". "DuplicateData" is
// accepted and changes nothing: changes are always reported. So is an empty "UUIDs".
static void set_filter(struct bh_bluez *b, DBusMessage *m, const char *sender)
{
	DBusMessageIter it, dict, entry, var;
	if (strcmp(dbus_message_get_signature(m), "a{sv}") || !dbus_message_iter_init(m, &it)) {
		invalid(b, m);
		return;
	}
	bool classic = true, le = true;
	for (dbus_message_iter_recurse(&it, &dict); dbus_message_iter_get_arg_type(&dict) == DBUS_TYPE_DICT_ENTRY;
	     dbus_message_iter_next(&dict)) {
		const char *key, *value;
		dbus_message_iter_recurse(&dict, &entry);
		dbus_message_iter_get_basic(&entry, &key);
		dbus_message_iter_next(&entry);
		dbus_message_iter_recurse(&entry, &var);
		if (!strcmp(key, "DuplicateData"))
			continue;
		if (!strcmp(key, "UUIDs")) {
			if (dbus_message_iter_get_arg_type(&var) != DBUS_TYPE_ARRAY ||
			    dbus_message_iter_get_element_type(&var) != DBUS_TYPE_STRING) {
				invalid(b, m);
				return;
			}
			DBusMessageIter uuids;
			dbus_message_iter_recurse(&var, &uuids);
			if (dbus_message_iter_get_arg_type(&uuids) == DBUS_TYPE_INVALID)
				continue;
		}
		if (strcmp(key, "Transport")) {
			BLUEZ_ERROR(b, m, "NotSupported", "Only Transport is supported");
			return;
		}
		if (dbus_message_iter_get_arg_type(&var) != DBUS_TYPE_STRING) {
			invalid(b, m);
			return;
		}
		dbus_message_iter_get_basic(&var, &value);
		classic = !strcmp(value, "auto") || !strcmp(value, "bredr");
		le = !strcmp(value, "auto") || !strcmp(value, "le");
		if (!classic && !le) {
			invalid(b, m);
			return;
		}
	}
	struct client *c = client_of(b, sender, true);
	if (!c) {
		BLUEZ_ERROR(b, m, "Failed", "Too many clients");
		return;
	}
	c->classic = classic;
	c->le = le;
	if (bh_service_voted(b->service, c) && bh_service_discover(b->service, c, classic, le)) {
		BLUEZ_ERROR(b, m, "Failed", "The controller cannot do that");
		return;
	}
	reply_ok(b, m);
}

static void remove_device(struct bh_bluez *b, DBusMessage *m)
{
	const char *path;
	if (!dbus_message_get_args(m, NULL, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID)) {
		invalid(b, m);
		return;
	}
	struct object *o = object_at(b, path);
	if (!o) {
		BLUEZ_ERROR(b, m, "DoesNotExist", "Does Not Exist");
		return;
	}
	struct bh_device copy = o->d; // removing it frees the object
	if (bh_service_forget(b->service, &copy))
		BLUEZ_ERROR(b, m, "DoesNotExist", "Does Not Exist");
	else
		reply_ok(b, m);
}

// Agents are kept for when there is pairing.
static void agent_call(struct bh_bluez *b, DBusMessage *m, const char *sender, const char *method)
{
	const char *path, *capability;
	bool reg = !strcmp(method, "RegisterAgent");
	dbus_bool_t parsed =
		reg ? dbus_message_get_args(m, NULL, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_STRING, &capability,
					    DBUS_TYPE_INVALID)
		    : dbus_message_get_args(m, NULL, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
	if (!parsed || strlen(path) >= AGENT_PATH_BYTES || strlen(sender) >= SENDER_BYTES) {
		invalid(b, m);
		return;
	}
	struct agent *found = NULL, *spare = NULL;
	for (unsigned i = 0; i < AGENTS; i++) {
		struct agent *a = &b->agents[i];
		if (!a->sender[0])
			spare = spare ? spare : a;
		else if (!strcmp(a->sender, sender) && !strcmp(a->path, path))
			found = a;
	}
	if (reg) {
		if (found) {
			BLUEZ_ERROR(b, m, "AlreadyExists", "Already Exists");
			return;
		}
		if (!spare) {
			BLUEZ_ERROR(b, m, "Failed", "Too many agents");
			return;
		}
		strcpy(spare->sender, sender);
		strcpy(spare->path, path);
	} else if (!found) {
		BLUEZ_ERROR(b, m, "DoesNotExist", "Does Not Exist");
		return;
	} else if (!strcmp(method, "UnregisterAgent")) {
		found->sender[0] = 0;
	}
	reply_ok(b, m);
}

// ---- properties calls ----
// The property table of an interface on this path, or NULL. count may be 0.
static const char *const *interfaces_at(struct bh_bluez *b, const char *path, unsigned *n, struct object **o)
{
	*o = NULL;
	if (!strcmp(path, BLUEZ_PATH)) {
		*n = 2;
		return root_ifaces;
	}
	if (b->present && !strcmp(path, HCI_PATH)) {
		*n = 1;
		return adapter_ifaces;
	}
	if (b->present && (*o = object_at(b, path))) {
		*n = 1;
		return device_ifaces;
	}
	return NULL;
}

static bool on_object(struct bh_bluez *b, const char *path, const char *iface, struct object **o)
{
	unsigned n;
	const char *const *list = interfaces_at(b, path, &n, o);
	for (unsigned i = 0; list && i < n; i++)
		if (!strcmp(list[i], iface))
			return true;
	return false;
}

static int find_prop(const struct prop *table, int count, const char *name)
{
	for (int p = 0; p < count; p++)
		if (!strcmp(table[p].name, name))
			return p;
	return -1;
}

static void set_property(struct bh_bluez *b, DBusMessage *m, int p, DBusMessageIter *value)
{
	char sig = (char)dbus_message_iter_get_arg_type(value);
	if (adapter_props[p].access != RW) {
		reply_error(b, m, DBUS_ERROR_PROPERTY_READ_ONLY, "Read only");
		return;
	}
	if (sig != adapter_props[p].sig[0]) {
		invalid(b, m);
		return;
	}
	DBusBasicValue v;
	dbus_message_iter_get_basic(value, &v);
	switch (p) {
	case A_POWERED: {
		int rc = bh_service_power(b->service, v.bool_val);
		if (rc)
			BLUEZ_ERROR(b, m, "Failed", rc == -ERFKILL ? "Blocked by rfkill" : "No adapter");
		else
			reply_ok(b, m);
		return;
	}
	case A_DISCOVERABLE:
	case A_PAIRABLE: // this machine is never visible and does not pair
		if (v.bool_val)
			BLUEZ_ERROR(b, m, "NotSupported", "Operation is not supported");
		else
			reply_ok(b, m);
		return;
	case A_DISCOVERABLE_TIMEOUT:
		b->discoverable_timeout = v.u32;
		break;
	case A_PAIRABLE_TIMEOUT:
		b->pairable_timeout = v.u32;
		break;
	default:
		BLUEZ_ERROR(b, m, "NotSupported", "Operation is not supported");
		return;
	}
	properties_changed(b, HCI_PATH, NULL, 1u << p, 0);
	reply_ok(b, m);
}

// Get(ss), GetAll(s), Set(ssv)
static void properties_call(struct bh_bluez *b, DBusMessage *m, const char *path, const char *method)
{
	const char *want = !strcmp(method, "Get") ? "ss" : !strcmp(method, "GetAll") ? "s" : !strcmp(method, "Set") ? "ssv" : NULL;
	DBusMessageIter it;
	if (!want) {
		reply_error(b, m, DBUS_ERROR_UNKNOWN_METHOD, "No such method");
		return;
	}
	if (strcmp(dbus_message_get_signature(m), want) || !dbus_message_iter_init(m, &it)) {
		invalid(b, m);
		return;
	}
	const char *iface, *name = NULL;
	dbus_message_iter_get_basic(&it, &iface);
	struct object *o;
	if (!on_object(b, path, iface, &o)) {
		reply_error(b, m, DBUS_ERROR_UNKNOWN_INTERFACE, "No such interface here");
		return;
	}
	if (!strcmp(method, "GetAll")) {
		DBusMessage *r = dbus_message_new_method_return(m);
		if (!r)
			return;
		DBusMessageIter out;
		dbus_message_iter_init_append(r, &out);
		put_all(&out, b, iface, o);
		send(b, r);
		return;
	}
	dbus_message_iter_next(&it);
	dbus_message_iter_get_basic(&it, &name);
	int p = -1;
	if (o)
		p = find_prop(device_props, D_COUNT, name);
	else if (!strcmp(iface, I_ADAPTER))
		p = find_prop(adapter_props, A_COUNT, name);
	if (p < 0 || (o && !device_has(&o->d, p))) {
		reply_error(b, m, DBUS_ERROR_UNKNOWN_PROPERTY, "No such property");
		return;
	}
	if (!strcmp(method, "Set")) {
		DBusMessageIter var;
		dbus_message_iter_next(&it);
		dbus_message_iter_recurse(&it, &var);
		if (!o)
			set_property(b, m, p, &var);
		else if (device_props[p].access == RW)
			BLUEZ_ERROR(b, m, "NotSupported", "Operation is not supported");
		else
			reply_error(b, m, DBUS_ERROR_PROPERTY_READ_ONLY, "Read only");
		return;
	}
	DBusMessage *r = dbus_message_new_method_return(m);
	if (!r)
		return;
	DBusMessageIter out;
	dbus_message_iter_init_append(r, &out);
	if (o)
		put_device(&out, &o->d, p);
	else
		put_adapter(&out, b, p);
	send(b, r);
}

// ---- introspection ----
struct method {
	const char *iface, *name, *in, *out;
};
static const struct method methods[] = {
	{ I_ADAPTER, "StartDiscovery", "", "" },
	{ I_ADAPTER, "StopDiscovery", "", "" },
	{ I_ADAPTER, "SetDiscoveryFilter", "a{sv}", "" },
	{ I_ADAPTER, "GetDiscoveryFilters", "", "as" },
	{ I_ADAPTER, "RemoveDevice", "o", "" },
	{ I_DEVICE, "Connect", "", "" },
	{ I_DEVICE, "Disconnect", "", "" },
	{ I_DEVICE, "ConnectProfile", "s", "" },
	{ I_DEVICE, "DisconnectProfile", "s", "" },
	{ I_DEVICE, "Pair", "", "" },
	{ I_DEVICE, "CancelPairing", "", "" },
	{ I_AGENTS, "RegisterAgent", "os", "" },
	{ I_AGENTS, "UnregisterAgent", "o", "" },
	{ I_AGENTS, "RequestDefaultAgent", "o", "" },
	{ I_PROFILES, "RegisterProfile", "osa{sv}", "" },
	{ I_PROFILES, "UnregisterProfile", "o", "" },
	{ I_MANAGER, "GetManagedObjects", "", "a{oa{sa{sv}}}" },
	{ I_PROPS, "Get", "ss", "v" },
	{ I_PROPS, "GetAll", "s", "a{sv}" },
	{ I_PROPS, "Set", "ssv", "" },
	{ I_INTROSPECT, "Introspect", "", "s" },
};
#define N_METHODS (sizeof methods / sizeof methods[0])

struct text {
	char *p;
	size_t n, cap;
};
__attribute__((format(printf, 2, 3))) static void add(struct text *t, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(t->p + t->n, t->cap - t->n, fmt, ap);
	va_end(ap);
	if (n > 0 && (size_t)n < t->cap - t->n)
		t->n += (size_t)n;
}

// One complete type at a time from a signature.
static void add_args(struct text *t, const char *sig, const char *direction)
{
	DBusSignatureIter it;
	if (!*sig)
		return;
	dbus_signature_iter_init(&it, sig);
	do {
		char *one = dbus_signature_iter_get_signature(&it);
		if (one)
			add(t, "<arg type=\"%s\" direction=\"%s\"/>", one, direction);
		dbus_free(one);
	} while (dbus_signature_iter_next(&it));
}

static void add_interface(struct text *t, const char *iface)
{
	add(t, "<interface name=\"%s\">", iface);
	for (unsigned i = 0; i < N_METHODS; i++) {
		if (strcmp(methods[i].iface, iface))
			continue;
		add(t, "<method name=\"%s\">", methods[i].name);
		add_args(t, methods[i].in, "in");
		add_args(t, methods[i].out, "out");
		add(t, "</method>");
	}
	const struct prop *table = !strcmp(iface, I_ADAPTER) ? adapter_props :
				   !strcmp(iface, I_DEVICE)  ? device_props :
							       NULL;
	int count = table == adapter_props ? (int)A_COUNT : table ? (int)D_COUNT : 0;
	for (int p = 0; p < count; p++)
		add(t, "<property name=\"%s\" type=\"%s\" access=\"%s\"/>", table[p].name, table[p].sig,
		    table[p].access == RW ? "readwrite" : "read");
	add(t, "</interface>");
}

// False when there is no such object.
static bool introspect(struct bh_bluez *b, DBusMessage *m, const char *path)
{
	static char xml[BH_DEVICES_MAX * 48 + 8192];
	struct text t = { xml, 0, sizeof xml };
	struct object *o;
	unsigned n = 0;
	const char *const *ifaces = interfaces_at(b, path, &n, &o);
	bool root = !strcmp(path, ROOT), org = !strcmp(path, "/org");
	if (!ifaces && !root && !org)
		return false;
	add(&t, "<node>");
	if (ifaces || root)
		add_interface(&t, I_INTROSPECT);
	if (root)
		add_interface(&t, I_MANAGER);
	for (unsigned i = 0; ifaces && i < n; i++)
		add_interface(&t, ifaces[i]);
	if (ifaces)
		add_interface(&t, I_PROPS);
	if (root)
		add(&t, "<node name=\"org\"/>");
	if (org)
		add(&t, "<node name=\"bluez\"/>");
	if (b->present && !strcmp(path, BLUEZ_PATH))
		add(&t, "<node name=\"hci0\"/>");
	if (b->present && !strcmp(path, HCI_PATH)) {
		for (unsigned i = 0; i < BH_DEVICES_MAX; i++) {
			char p[PATH_BYTES];
			if (!b->devices[i].used)
				continue;
			device_path(p, &b->devices[i].d);
			add(&t, "<node name=\"%s\"/>", p + sizeof HCI_PATH);
		}
	}
	add(&t, "</node>");
	DBusMessage *r = dbus_message_new_method_return(m);
	if (r) {
		const char *s = xml;
		dbus_message_append_args(r, DBUS_TYPE_STRING, &s, DBUS_TYPE_INVALID);
		send(b, r);
	}
	return true;
}

// ---- dispatch ----
static DBusHandlerResult on_call(DBusConnection *conn, DBusMessage *m, void *data)
{
	struct bh_bluez *b = data;
	(void)conn;
	if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
		return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
	const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m),
		   *method = dbus_message_get_member(m), *sender = dbus_message_get_sender(m);
	if (!path || !method || !sender)
		return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
	// A call may leave the interface out: take it from the method table.
	struct object *o;
	const struct method *known = NULL;
	for (unsigned i = 0; i < N_METHODS && !known; i++) {
		if (strcmp(methods[i].name, method) || (iface && strcmp(methods[i].iface, iface)))
			continue;
		bool here = !strcmp(methods[i].iface, I_MANAGER)    ? !strcmp(path, ROOT) :
			    !strcmp(methods[i].iface, I_INTROSPECT) ? true :
			    !strcmp(methods[i].iface, I_PROPS)      ? true :
								      on_object(b, path, methods[i].iface, &o);
		if (here)
			known = &methods[i];
	}
	if (!known)
		return DBUS_HANDLER_RESULT_NOT_YET_HANDLED; // libdbus answers UnknownMethod
	iface = known->iface;

	if (!strcmp(iface, I_INTROSPECT))
		return introspect(b, m, path) ? DBUS_HANDLER_RESULT_HANDLED : DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
	if (!strcmp(iface, I_PROPS)) {
		properties_call(b, m, path, method);
	} else if (!strcmp(iface, I_MANAGER)) {
		DBusMessage *r = dbus_message_new_method_return(m);
		if (r) {
			managed_objects(b, r);
			send(b, r);
		}
	} else if (!strcmp(iface, I_ADAPTER)) {
		if (!strcmp(method, "StartDiscovery")) {
			start_discovery(b, m, sender);
		} else if (!strcmp(method, "StopDiscovery")) {
			stop_discovery(b, m, sender);
		} else if (!strcmp(method, "SetDiscoveryFilter")) {
			set_filter(b, m, sender);
		} else if (!strcmp(method, "RemoveDevice")) {
			remove_device(b, m);
		} else {
			static const char *const names[] = { "Transport" };
			const char *const *list = names;
			DBusMessage *r = dbus_message_new_method_return(m);
			if (r) {
				dbus_message_append_args(r, DBUS_TYPE_ARRAY, DBUS_TYPE_STRING, &list, 1, DBUS_TYPE_INVALID);
				send(b, r);
			}
		}
	} else if (!strcmp(iface, I_AGENTS)) {
		agent_call(b, m, sender, method);
	} else if (!strcmp(iface, I_PROFILES) && !strcmp(method, "UnregisterProfile")) {
		BLUEZ_ERROR(b, m, "DoesNotExist", "Does Not Exist");
	} else { // connections, pairing and profiles come later
		BLUEZ_ERROR(b, m, "NotSupported", "Operation is not supported");
	}
	return DBUS_HANDLER_RESULT_HANDLED;
}

// A program that left the bus takes its discovery and agents with it.
static void client_left(struct bh_bluez *b, const char *name)
{
	struct client *c = client_of(b, name, false);
	if (c) {
		bh_service_client_gone(b->service, c);
		c->sender[0] = 0;
	}
	for (unsigned i = 0; i < AGENTS; i++)
		if (!strcmp(b->agents[i].sender, name))
			b->agents[i].sender[0] = 0;
}

static DBusHandlerResult on_signal(DBusConnection *conn, DBusMessage *m, void *data)
{
	const char *name, *old, *now, *sender = dbus_message_get_sender(m);
	(void)conn;
	// Only the bus itself may say who has left.
	if (dbus_message_is_signal(m, DBUS_INTERFACE_DBUS, "NameOwnerChanged") && sender &&
	    !strcmp(sender, DBUS_SERVICE_DBUS) &&
	    dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &old, DBUS_TYPE_STRING, &now,
				  DBUS_TYPE_INVALID) &&
	    !*now && *name)
		client_left(data, name);
	return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
}

static void bus_up(void *ctx, DBusConnection *conn)
{
	struct bh_bluez *b = ctx;
	static const DBusObjectPathVTable vtable = { .message_function = on_call };
	b->conn = conn;
	dbus_connection_register_fallback(conn, ROOT, &vtable, b);
	dbus_connection_add_filter(conn, on_signal, b, NULL);
	dbus_bus_add_match(conn,
			   "type='signal',sender='" DBUS_SERVICE_DBUS "',interface='" DBUS_INTERFACE_DBUS
			   "',member='NameOwnerChanged'",
			   NULL);
}

static void bus_down(void *ctx)
{
	struct bh_bluez *b = ctx;
	b->conn = NULL;
	// Nobody on the old bus can be heard again.
	for (unsigned i = 0; i < BH_CLIENTS_MAX; i++) {
		if (b->clients[i].sender[0]) {
			bh_service_client_gone(b->service, &b->clients[i]);
			b->clients[i].sender[0] = 0;
		}
	}
	memset(b->agents, 0, sizeof b->agents);
}

struct bh_bluez *bh_bluez_new(struct bh_loop *loop, struct bh_service *service, const char *address)
{
	struct bh_bluez *b = calloc(1, sizeof *b);
	if (!b)
		return NULL;
	b->service = service;
	b->discoverable_timeout = 180;
	const struct bh_service_cb cb = { b, on_adapter, on_adapter_changed, on_device, NULL, NULL };
	const struct bh_dbus_cb bus = { b, bus_up, bus_down };
	if (bh_service_listen(service, &cb) ||
	    !(b->bus = bh_dbus_new(loop, address, "org.bluez", &bus))) {
		free(b);
		return NULL;
	}
	return b;
}

void bh_bluez_free(struct bh_bluez *b)
{
	if (!b)
		return;
	bh_dbus_free(b->bus);
	free(b);
}
