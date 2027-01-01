// A D-Bus client that stays connected, which busctl cannot.
//   dbus_client ADDRESS discover [TRANSPORT]  StartDiscovery, print the outcome, wait
//   dbus_client ADDRESS signals               print "Member path" for org.bluez signals
#include <dbus/dbus.h>
#include <stdio.h>
#include <string.h>

static DBusMessage *call(DBusConnection *c, DBusMessage *m, DBusError *err)
{
	DBusMessage *r = dbus_connection_send_with_reply_and_block(c, m, 5000, err);
	dbus_message_unref(m);
	return r;
}

static int set_filter(DBusConnection *c, const char *transport)
{
	DBusMessage *m = dbus_message_new_method_call("org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1",
						      "SetDiscoveryFilter");
	DBusMessageIter it, dict, entry, var;
	const char *key = "Transport";
	dbus_message_iter_init_append(m, &it);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
	dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
	dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key);
	dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &var);
	dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &transport);
	dbus_message_iter_close_container(&entry, &var);
	dbus_message_iter_close_container(&dict, &entry);
	dbus_message_iter_close_container(&it, &dict);
	DBusError err = DBUS_ERROR_INIT;
	DBusMessage *r = call(c, m, &err);
	if (!r) {
		printf("%s\n", err.name);
		return 1;
	}
	dbus_message_unref(r);
	return 0;
}

static void print_signals(DBusConnection *c)
{
	while (dbus_connection_read_write(c, -1)) {
		DBusMessage *m;
		while ((m = dbus_connection_pop_message(c))) {
			const char *path = dbus_message_get_path(m);
			if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_SIGNAL) {
				// for the object manager, the object concerned is the first argument
				DBusMessageIter it;
				if (dbus_message_iter_init(m, &it) &&
				    dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_OBJECT_PATH)
					dbus_message_iter_get_basic(&it, &path);
				printf("%s %s\n", dbus_message_get_member(m), path);
			}
			dbus_message_unref(m);
		}
	}
}

int main(int argc, char **argv)
{
	if (argc < 3)
		return 2;
	setvbuf(stdout, NULL, _IOLBF, 0);
	DBusError err = DBUS_ERROR_INIT;
	DBusConnection *c = dbus_connection_open_private(argv[1], &err);
	if (!c || !dbus_bus_register(c, &err))
		return 1;
	if (!strcmp(argv[2], "signals")) {
		dbus_bus_add_match(c, "type='signal',sender='org.bluez'", &err);
		if (dbus_error_is_set(&err))
			return 1;
		printf("ready\n");
		print_signals(c);
		return 0;
	}
	if (argc > 3 && set_filter(c, argv[3]))
		return 1;
	DBusMessage *r = call(
		c, dbus_message_new_method_call("org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1", "StartDiscovery"),
		&err);
	printf("%s\n", r ? "started" : err.name);
	if (!r)
		return 1;
	dbus_message_unref(r);
	while (dbus_connection_read_write_dispatch(c, -1))
		;
	return 0;
}
