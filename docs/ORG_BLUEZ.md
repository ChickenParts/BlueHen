# org.bluez: what BlueHen offers

The daemon answers to `org.bluez` on the system bus with the objects and methods BlueZ
documents, as far as this milestone goes: finding devices. It is tested with a private
D-Bus daemon (`tests/test_bluez.sh`).

## Objects

| Path | Interfaces |
|---|---|
| `/` | `org.freedesktop.DBus.ObjectManager` |
| `/org/bluez` | `AgentManager1`, `ProfileManager1` |
| `/org/bluez/hci0` | `Adapter1`, while there is a controller |
| `/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF` | `Device1`, one per device found |

All have `Introspectable` and, where there are `org.bluez` interfaces, `Properties`.

## Adapter1

Properties: `Address`, `AddressType`, `Name`, `Alias`, `Class`, `Powered`,
`Discoverable`, `DiscoverableTimeout`, `Pairable`, `PairableTimeout`, `Discovering`,
`UUIDs` (empty), `Roles` (`central`).

- `StartDiscovery`, `StopDiscovery`: one request per program. Scanning goes on while any
  program asks for it, and a program that leaves the bus takes its request with it.
  `NotReady` while off, `InProgress` on a second start, `Failed` on a stop without a start.
- `SetDiscoveryFilter`: `Transport` (`auto`, `bredr`, `le`). `DuplicateData` is accepted
  and changes nothing, and so is an empty `UUIDs`. Anything else is `NotSupported`. `GetDiscoveryFilters` lists
  `Transport`.
- `RemoveDevice`.
- `Powered` can be written. Switching on returns before the controller is ready; wait for
  the property to change.
- Writing `false` to `Discoverable` or `Pairable` succeeds; `true` is `NotSupported`: the
  machine is never visible, connectable or pairable. The two timeouts are kept but have
  no effect. Writing `Alias` is `NotSupported`.

## Device1

Properties: `Address`, `AddressType`, `Name`, `Alias`, `Icon`, `Class`, `Appearance`,
`UUIDs`, `Paired`, `Bonded`, `Connected`, `Trusted`, `Blocked`, `LegacyPairing`, `RSSI`,
`TxPower`, `ManufacturerData`, `Adapter`, `ServicesResolved`.

What is not known is left out, not reported as zero. Without a name, `Alias` is the
address with dashes. `Connect`, `Disconnect`, `ConnectProfile`, `DisconnectProfile`,
`Pair`, `CancelPairing` and writing `Alias`, `Trusted` or `Blocked` are `NotSupported`.

## Agents and profiles

`RegisterAgent`, `RequestDefaultAgent` and `UnregisterAgent` keep the agent and answer
success; nothing calls it yet. `RegisterProfile` is `NotSupported`; `UnregisterProfile`
is `DoesNotExist`.

## Differences from BlueZ

- A public and a random address with the same six bytes would share an object path;
  only the first one heard is shown.
- `Class` of the adapter is what the controller reports; it is not set by the daemon.
- `ManufacturerData` holds one entry, the last one heard.
- `ServiceData`, `AdvertisingFlags`, `Modalias`, battery and media interfaces are absent.

## bluetoothctl

`show`, `scan on`, `scan le`, `scan off`, `devices`, `info`, `power off`, `power on` and
`remove` work against the virtual controller. `pair` answers `NotSupported`. It calls
`GetManagedObjects`, `RegisterAgent`, `SetDiscoveryFilter` (always with `UUIDs`, empty
unless a filter was set), `StartDiscovery`, `StopDiscovery`, `RemoveDevice` and
`Properties.Set`. To watch it, start the daemon on a private bus:

    dbus-monitor --address "$ADDRESS" "destination='org.bluez'"
    DBUS_SYSTEM_BUS_ADDRESS="$ADDRESS" bluetoothctl

## The bus policy

`daemon/org.bluez.conf` lets the user `bluehen` or `root` own the name, and `root` and
users at the seat (`at_console`, which is deprecated and not honored everywhere) call it.
