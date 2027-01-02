"""A Bluetooth peer for interoperability tests: Bumble's host stack, as an independent
implementation of the other end.

    peer.py --listen SOCK              two Bumble controllers on one link: SOCK is an H4
                                       server for the stack under test, the peer runs on
                                       the other one
    peer.py --listen SOCK --btsim BIN  the same air made by `BIN --air SOCK SOCK.peer`
                                       (inquiry and PIN pairing need this: Bumble's
                                       controller has neither)
    peer.py --connect SOCK             only the peer, on an H4 socket somebody serves

Every event is one line of JSON on standard output. Standard input takes lines:
`passkey N`, `pair`, `reconnect ADDR[/random]` (LE: connect and encrypt with the stored key),
`disconnect`, `call ADDR` (classic: connect, authenticate and encrypt), `quit`. SIGTERM ends it.

The keys it prints are test keys.
"""

import argparse
import asyncio
import json
import os
import signal
import subprocess
import sys
import threading

from bumble import gatt, hci, l2cap, pairing, sdp
from bumble.controller import Controller
from bumble.core import UUID, AdvertisingData, PhysicalTransport
from bumble.device import Device, DeviceConfiguration
from bumble.device import Peer as Remote
from bumble.keys import MemoryKeyStore
from bumble.link import LocalLink
from bumble.profiles.gap import GenericAccessService
from bumble.transport import open_transport
from bumble.transport.common import AsyncPipeSink

STACK_ADDRESS = 'F0:F1:F2:F3:F4:F5'  # --listen without --btsim: the stack's controller
PEER_ADDRESS = 'F6:F5:F4:F3:F2:F1'  # and the peer's
LE_ADDRESS = 'C4:F2:17:1A:1D:BB'    # the peer's static random address
NAMES = {'classic': 'bumble-classic', 'le': 'bumble-le'}
CLASS_OF_DEVICE = 0x240404

IO = {
    'none': pairing.PairingDelegate.NO_OUTPUT_NO_INPUT,
    'display': pairing.PairingDelegate.DISPLAY_OUTPUT_ONLY,
    'yesno': pairing.PairingDelegate.DISPLAY_OUTPUT_AND_YES_NO_INPUT,
    'keyboard': pairing.PairingDelegate.KEYBOARD_INPUT_ONLY,
    'keyboard-display': pairing.PairingDelegate.DISPLAY_OUTPUT_AND_KEYBOARD_INPUT,
}

# What --silent-after can name: HCI events from the controller...
EVENT_STEPS = {
    0x03: 'connect', 0x08: 'encrypted', 0x16: 'pin', 0x17: 'linkkey', 0x18: 'paired',
    0x31: 'io', 0x33: 'confirm', 0x34: 'passkey',
}
LE_STEPS = {0x01: 'connect', 0x0A: 'connect', 0x05: 'ltk'}
# ...and Security Manager PDUs from the other end (Core 6.0 Vol 3 Part H 3.3).
SMP_STEPS = {
    0x01: 'smp-request', 0x0B: 'smp-request', 0x03: 'smp-confirm', 0x04: 'smp-random',
    0x0C: 'smp-key', 0x0D: 'smp-check',
}
STEPS = sorted(set(EVENT_STEPS.values()) | set(LE_STEPS.values()) | set(SMP_STEPS.values()))


def emit(event, **fields):
    print(json.dumps({'event': event, **fields}), flush=True)


def step_of(packet):
    if len(packet) > 3 and packet[0] == 0x04:
        if packet[1] == 0x3E:
            return LE_STEPS.get(packet[3])
        return EVENT_STEPS.get(packet[1])
    # ACL, not a continuation, L2CAP channel 6
    if len(packet) > 9 and packet[0] == 0x02 and (packet[2] >> 4) & 3 != 1 and packet[7:9] == b'\x06\x00':
        return SMP_STEPS.get(packet[9])
    return None


class Gate:
    """Between the host and its controller. Once silent, nothing passes either way."""

    def __init__(self, silent_after, report):
        self.report = report
        self.silent_after = silent_after
        self.silent = False
        self.swallowed = 0  # packets of the host that went nowhere

    def to_controller(self, sink):
        gate = self

        class Sink:
            def on_packet(self, packet):
                if gate.silent:
                    gate.swallowed += 1
                else:
                    sink.on_packet(packet)

        return Sink()

    def from_controller(self, source):
        gate = self

        class Inward:
            def __init__(self, host):
                self.host = host

            def on_packet(self, packet):
                if gate.silent:
                    return
                if gate.silent_after and step_of(bytes(packet)) == gate.silent_after:
                    gate.silent = True  # the host sees this one, and its answer goes nowhere
                    gate.report('silent', after=gate.silent_after)
                self.host.on_packet(packet)

            def __getattr__(self, name):
                return getattr(self.host, name)

        class Source:
            def set_packet_sink(self, sink):
                source.set_packet_sink(Inward(sink))

            def __getattr__(self, name):
                return getattr(source, name)

        return Source()


class Store(MemoryKeyStore):
    """Keys in memory, each one reported; with `forget`, reported and then lost."""

    def __init__(self, report, forget=False):
        super().__init__()
        self.report = report
        self.forget = forget

    async def update(self, name, keys):
        fields = {'address': name.split('/')[0]}
        if keys.link_key:
            fields['link_key'] = keys.link_key.value.hex()
            fields['link_key_type'] = int(keys.link_key_type)
        for what in ('ltk', 'ltk_central', 'ltk_peripheral', 'irk'):
            key = getattr(keys, what)
            if key:
                fields[what] = key.value.hex()
                fields['authenticated'] = bool(key.authenticated)
        self.report('key', **fields)
        if not self.forget:
            await super().update(name, keys)


class Delegate(pairing.PairingDelegate):
    def __init__(self, io, report, refuse=False, pin=None, passkey=None):
        super().__init__(io_capability=io)
        self.report = report
        self.refuse = refuse
        self.pin = pin
        self.passkey = passkey
        self.typed = asyncio.Queue()

    async def accept(self):
        self.report('pairing_request', accepted=not self.refuse)
        return not self.refuse

    async def confirm(self, auto=False):
        self.report('confirm', auto=auto, accepted=not self.refuse)
        return not self.refuse

    async def compare_numbers(self, number, digits):
        self.report('compare', value=number, accepted=not self.refuse)
        return not self.refuse

    async def display_number(self, number, digits):
        self.report('passkey', value=number)

    async def get_number(self):
        self.report('passkey_wanted')
        if self.refuse:
            return None
        return self.passkey if self.passkey is not None else await self.typed.get()

    async def get_string(self, max_length):
        self.report('pin_wanted', answered=not self.refuse)
        return None if self.refuse else self.pin


SDP_PSM = 0x0001  # open to an unencrypted link, so no pairing is needed
ECHO_SIZES = (1, 20, 48, 300, 672, 1024, 5)


def serve_echo(peer):
    """PSM 1 echoes (in place of Bumble's SDP server)."""

    def opened(channel):
        peer.report('l2cap_open', mtu=channel.peer_mtu)
        channel.sink = channel.send_pdu
        channel.on('close', lambda: peer.report('l2cap_closed'))

    peer.device.l2cap_channel_manager.servers.pop(SDP_PSM, None)
    peer.device.create_l2cap_server(l2cap.ClassicChannelSpec(psm=SDP_PSM, mtu=1024), opened)


async def echo_to(peer, address):
    """Calls, opens PSM 1, sends, and compares what comes back."""
    for _ in range(20):  # the other side may not be up yet
        try:
            connection = await peer.connect(address)
            break
        except Exception:
            await asyncio.sleep(0.25)
    else:
        peer.report('l2cap_done', ok=False, why='no connection')
        return
    channel = await connection.create_l2cap_channel(spec=l2cap.ClassicChannelSpec(psm=SDP_PSM, mtu=1024))
    received = asyncio.Queue()
    channel.sink = received.put_nowait
    peer.report('l2cap_open', mtu=channel.peer_mtu)
    ok = True
    for number, size in enumerate(ECHO_SIZES):
        data = bytes((i * 7 + number) & 0xFF for i in range(min(size, channel.peer_mtu)))
        channel.send_pdu(data)
        ok = ok and await asyncio.wait_for(received.get(), 10) == data
    await asyncio.wait_for(channel.disconnect(), 10)
    peer.report('l2cap_done', ok=ok)


async def ask_parameters(peer):
    """As LE peripheral, asks over L2CAP for other connection parameters."""
    try:
        await peer.device.update_connection_parameters(
            peer.connection, 30, 50, 0, 5000, use_l2cap=True)
        peer.report('l2cap_params', ok=True)
    except Exception as error:
        peer.report('l2cap_params', ok=False, why=str(error))


# ---- services ----
# What --offer puts in the peer. run.sh writes out what a browse of each must report.
CLASSIC_ID = (1, 0x004C, 0x200E, 0x0102)  # vendor ID source, vendor, product, version
PNP_ID = bytes([2, 0x6D, 0x04, 0x23, 0xB0, 0x07, 0x00])  # USB, 046d:b023, version 7
LONG_NAME = 'bumble-le with a name that takes several reads'
APPEARANCE = 0x03C2  # Mouse
OWN_UUID = '12345678-1234-5678-1234-56789abcdef0'


def numbered(i):
    return f'f0000000-0000-4000-8000-0000000000{i:02x}'


def sdp_record(handle, classes, browse=True, channel=None, more=()):
    element = sdp.DataElement
    attributes = [
        sdp.ServiceAttribute(0x0000, element.unsigned_integer_32(handle)),
        sdp.ServiceAttribute(0x0001, element.sequence([element.uuid(UUID(c)) for c in classes])),
    ]
    if channel:
        attributes.append(sdp.ServiceAttribute(0x0004, element.sequence([
            element.sequence([element.uuid(UUID('0100'))]),
            element.sequence([element.uuid(UUID('0003')), element.unsigned_integer_8(channel)])])))
    if browse:
        attributes.append(sdp.ServiceAttribute(0x0005, element.sequence([element.uuid(UUID('1002'))])))
    return attributes + [sdp.ServiceAttribute(number, value) for number, value in more]


def sdp_records(offer):
    element = sdp.DataElement
    if offer == 'nobrowse':  # no public browse group: only the protocol lists
        return {0x10000: sdp_record(0x10000, ['1101'], browse=False, channel=3)}
    source, vendor, product, version = CLASSIC_ID
    identification = [(0x0200, element.unsigned_integer_16(0x0103)),
                      (0x0201, element.unsigned_integer_16(vendor)),
                      (0x0202, element.unsigned_integer_16(product)),
                      (0x0203, element.unsigned_integer_16(version)),
                      (0x0204, element.boolean(True)),
                      (0x0205, element.unsigned_integer_16(source))]
    records = {0x10000: sdp_record(0x10000, ['1200'], more=identification)}
    classes = [['110b'], ['110e', '110f'], [OWN_UUID], ['110e']] if offer == 'few' else \
        [[numbered(i)] for i in range(48)]  # more than one response holds
    for number, ids in enumerate(classes, 0x10001):
        records[number] = sdp_record(number, ids, channel=number & 0x1F or 1)
    return records


def read_only(uuid, value):
    return gatt.Characteristic(uuid, gatt.Characteristic.Properties.READ, gatt.Characteristic.READABLE, value)


def gatt_services(offer):
    services = [GenericAccessService(LONG_NAME, APPEARANCE),
                gatt.Service('180A', [read_only('2A50', PNP_ID)])]
    if offer == 'few':
        services += [gatt.Service('180F', [read_only('2A19', bytes([80]))]),
                     gatt.Service(OWN_UUID, [read_only(numbered(1), b'x')])]
    else:
        services += [gatt.Service(numbered(i), [read_only('2A19', bytes([i]))]) for i in range(40)]
    return services


def plain(element):
    """A data element as JSON can show it."""
    if element.type in (sdp.DataElement.SEQUENCE, sdp.DataElement.ALTERNATIVE):
        return [plain(e) for e in element.value]
    if element.type == sdp.DataElement.UUID:
        return element.value.to_hex_str('-').lower()
    return int(element.value)


def record(attributes):
    return {f'{a.id:04x}': plain(a.value) for a in attributes}


async def browse_sdp(peer, connection, mtu):
    """Asks the other side everything SDP can ask."""
    client = sdp.Client(connection, mtu)
    await client.connect()
    group = [UUID('1002')]
    peer.report('sdp_handles', handles=list(await client.search_services(group)))
    for attributes in await client.search_attributes(group, [(0, 0xFFFF)]):
        peer.report('sdp_found', record=record(attributes))
    peer.report('sdp_attributes', record=record(await client.get_attributes(0x10000, [0x0001, (0x0200, 0x0203)])))
    try:
        await client.get_attributes(0x20000, [(0, 0xFFFF)])
        peer.report('sdp_unknown_handle', error=None)
    except Exception as error:
        peer.report('sdp_unknown_handle', error=int(getattr(error, 'error_code', -1)))
    await client.disconnect()
    peer.report('browsed')


async def browse_gatt(peer, connection, mtu):
    """Discovers the other side's services and characteristics and reads them."""
    remote = Remote(connection)
    if mtu:
        peer.report('gatt_mtu', mtu=await remote.request_mtu(mtu))
    for service in await remote.discover_services():
        characteristics = []
        for characteristic in await remote.discover_characteristics(service=service):
            value = await characteristic.read_value()
            characteristics.append([characteristic.uuid.to_hex_str('-').lower(), int(characteristic.properties),
                                    value.hex()])
        peer.report('gatt_service', uuid=service.uuid.to_hex_str('-').lower(), characteristics=characteristics)
    try:
        await remote.gatt_client.write_value(3, b'x', with_response=True)
        peer.report('gatt_write', error=None)
    except Exception as error:
        peer.report('gatt_write', error=int(getattr(error, 'error_code', -1)))
    peer.report('browsed')


class Peer:
    """A Bumble host over one controller (`source` and `sink` of H4 packets). Its events
    go to `report`."""

    def __init__(self, source, sink, *, kind, io='none', sc=True, mitm=True, refuse=False,
                 forget=False, silent_after=None, pin=None, passkey=None, name=None, report=None,
                 gap_service=True, privacy=False):
        self.kind = kind
        self.report = report = report or emit
        if pin is not None:
            io = 'keyboard'  # Bumble types a PIN only into a keyboard
        self.delegate = Delegate(IO[io], report, refuse=refuse, pin=pin, passkey=passkey)
        config = DeviceConfiguration(
            gap_service_enabled=gap_service,
            name=name or NAMES[kind],
            address=hci.Address(LE_ADDRESS),
            class_of_device=CLASS_OF_DEVICE,
            le_enabled=kind == 'le',
            classic_enabled=kind == 'classic',
            le_privacy_enabled=privacy,
            **({'irk': bytes(range(1, 17))} if privacy else {}),
            classic_sc_enabled=sc,
            classic_ssp_enabled=pin is None,
        )
        self.gate = Gate(silent_after, report)
        self.device = Device.from_config_with_hci(
            config, self.gate.from_controller(source), self.gate.to_controller(sink))
        self.device.keystore = Store(report, forget)
        # The identity it gives out over LE is the address it advertises with.
        self.device.pairing_config_factory = lambda connection: pairing.PairingConfig(
            sc=sc, mitm=mitm, bonding=True, delegate=self.delegate,
            identity_address_type=pairing.PairingConfig.AddressType.RANDOM)
        self.device.on('connection', self.on_connection)
        self.device.on('connection_failure', lambda error: report('connection_failure', error=str(error)))
        self.connection = None

    def on_connection(self, connection):
        self.connection = connection
        address = str(connection.peer_address).split('/')[0]
        self.report('connection', address=address, role=int(connection.role))
        connection.on('disconnection', lambda reason: self.report('disconnection', reason=reason))
        connection.on('pairing', lambda keys: self.report('paired', address=address))
        connection.on('pairing_failure', lambda reason: self.report('pairing_failure', reason=int(reason)))
        connection.on('classic_pairing', lambda: self.report('paired', address=address))
        connection.on('classic_pairing_failure', lambda status: self.report('pairing_failure', reason=int(status)))
        connection.on('connection_authentication', lambda: self.report('authenticated'))
        connection.on('connection_authentication_failure',
                      lambda status: self.report('authentication_failure', reason=int(status)))
        connection.on('connection_encryption_change',
                      lambda: self.report('encryption', encrypted=int(connection.encryption),
                                   key_size=connection.encryption_key_size))

    async def start(self):
        await self.device.power_on()
        if self.kind == 'classic':
            await self.device.set_discoverable(True)
            await self.device.set_connectable(True)
        else:
            data = AdvertisingData([
                (AdvertisingData.FLAGS, bytes([0x06])),
                (AdvertisingData.COMPLETE_LOCAL_NAME, self.device.name.encode()),
            ])
            await self.device.start_advertising(auto_restart=True, advertising_data=bytes(data))
        self.report('ready', kind=self.kind, name=self.device.name, address=self.address())

    def address(self):
        address = self.device.random_address if self.kind == 'le' else self.device.public_address
        return str(address).split('/')[0]

    async def connect(self, address, public=True):
        if self.kind == 'classic':
            return await self.device.connect(address, transport=PhysicalTransport.BR_EDR)
        kind = hci.Address.PUBLIC_DEVICE_ADDRESS if public else hci.Address.RANDOM_DEVICE_ADDRESS
        await self.device.stop_advertising()
        # Connect to the address given: with a bonded peer's IRK, Bumble would first
        # scan for a private address, also for a peer that does not use one.
        self.device.address_resolver = None
        return await self.device.connect(hci.Address(address, kind), transport=PhysicalTransport.LE)

    async def pair(self, connection):
        if self.kind == 'classic':
            await self.device.authenticate(connection)
            await self.device.encrypt(connection)
        else:
            await self.device.pair(connection)


def controller_pair():
    """Two Bumble controllers on one link, neither with a host yet."""
    link = LocalLink()
    first = Controller('stack', link=link, public_address=STACK_ADDRESS)
    second = Controller('peer', link=link, public_address=PEER_ADDRESS)
    # Legacy advertising and scanning only: with the extended feature on, Bumble's
    # controller sends extended reports to a host that scans with the legacy commands.
    for controller in (first, second):
        controller.le_features &= ~hci.LeFeatureMask.LE_EXTENDED_ADVERTISING
    return first, second


async def start_btsim(binary, path, options=()):
    """btsim serving `path` and `path`.peer, when both are there."""
    for stale in (path, path + '.peer'):
        if os.path.exists(stale):
            os.unlink(stale)
    process = subprocess.Popen([binary, '--air', path, path + '.peer', *options])
    for _ in range(500):
        if os.path.exists(path + '.peer'):
            return process
        if process.poll() is not None:
            break
        await asyncio.sleep(0.01)
    process.kill()
    raise RuntimeError('btsim did not start')


async def command(peer, line, stop):
    words = line.split()
    if not words:
        return
    if words[0] == 'passkey' and len(words) == 2 and words[1].isdigit():
        peer.delegate.typed.put_nowait(int(words[1]))
    elif words[0] == 'reconnect' and len(words) == 2:
        address, _, kind = words[1].partition('/')
        await peer.device.encrypt(await peer.connect(address, public=kind != 'random'))
    elif words[0] == 'call' and len(words) == 2:
        # classic: connect, and encrypt with the stored key
        await peer.pair(await peer.connect(words[1]))
    elif words[0] == 'pair' and peer.connection:
        await peer.pair(peer.connection)
    elif words[0] == 'disconnect' and peer.connection:
        await peer.connection.disconnect()
    elif words[0] == 'quit':
        stop.set()
    else:
        emit('error', error=f'unknown command: {line.strip()}')


async def run(args):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(number, stop.set)
    btsim = None
    transports = []
    tasks = set()

    def start_task(work):
        async def reported():
            try:
                await work
            except Exception as error:  # a failure is an event like any other
                emit('error', error=f'{type(error).__name__}: {error}')

        task = loop.create_task(reported())
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    try:
        if args.listen and args.btsim:
            btsim = await start_btsim(args.btsim, args.listen,
                                      ['--no-public-address'] if args.no_public_address else [])
            transports.append(await open_transport('unix-client:' + args.listen + '.peer'))
            source, sink = transports[0].source, transports[0].sink
        elif args.listen:
            if os.path.exists(args.listen):
                os.unlink(args.listen)
            transports.append(await open_transport('unix-server:' + args.listen))
            stack, own = controller_pair()
            transports[0].source.set_packet_sink(stack)
            stack.host = transports[0].sink
            source, sink = own, AsyncPipeSink(own)
        else:
            transports.append(await open_transport('unix-client:' + args.connect))
            source, sink = transports[0].source, transports[0].sink

        peer = Peer(source, sink, kind=args.kind, io=args.io, sc=bool(args.sc),
                    mitm=bool(args.mitm), refuse=args.refuse, forget=args.forget,
                    silent_after=args.silent_after, pin=args.pin, passkey=args.passkey,
                    gap_service=not args.offer, privacy=args.privacy)
        if args.l2cap_serve:
            serve_echo(peer)
        if args.l2cap_params:
            peer.device.on('connection', lambda connection: start_task(ask_parameters(peer)))
        if args.offer and args.kind == 'classic':
            peer.device.sdp_service_records = sdp_records(args.offer)
        elif args.offer:
            peer.device.add_services(gatt_services(args.offer))
        if args.att_mtu:
            peer.device.gatt_server.max_mtu = args.att_mtu
        await peer.start()
        if args.l2cap_echo_to:
            start_task(echo_to(peer, args.l2cap_echo_to))

        def read_input():
            for line in sys.stdin:
                loop.call_soon_threadsafe(lambda line=line: start_task(command(peer, line, stop)))

        threading.Thread(target=read_input, daemon=True).start()

        if args.initiate:
            async def initiate():
                address, _, kind = args.initiate.partition('/')
                connection = await peer.connect(address, public=kind != 'random')
                if args.pair:
                    await peer.pair(connection)
                if args.browse:
                    browse = browse_sdp if args.kind == 'classic' else browse_gatt
                    await browse(peer, connection, args.browse_mtu)
                    await connection.disconnect()

            start_task(initiate())
        await stop.wait()
    finally:
        for task in tasks:
            task.cancel()
        for transport in transports:
            await transport.close()
        if btsim:
            btsim.terminate()
            btsim.wait()
        for path in (args.listen,):
            if path and os.path.exists(path):
                os.unlink(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--no-public-address', action='store_true',
                        help="the other side's btsim controller has no public address")
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument('--listen', metavar='SOCK')
    where.add_argument('--connect', metavar='SOCK')
    parser.add_argument('--btsim', metavar='BIN', help='make the air with this btsim')
    parser.add_argument('--kind', choices=('classic', 'le'), required=True)
    parser.add_argument('--io', choices=sorted(IO), default='none')
    parser.add_argument('--sc', type=int, choices=(0, 1), default=1, help='Secure Connections')
    parser.add_argument('--mitm', type=int, choices=(0, 1), default=1)
    parser.add_argument('--pin', help='pair with this PIN (needs btsim)')
    parser.add_argument('--passkey', type=int, help='what to type; otherwise read from input')
    parser.add_argument('--privacy', action='store_true',
                        help='LE: advertise under a resolvable private address')
    parser.add_argument('--refuse', action='store_true', help='say no to pairing')
    parser.add_argument('--forget', action='store_true', help='lose every key after pairing')
    parser.add_argument('--silent-after', metavar='STEP', choices=STEPS,
                        help='answer nothing from this step on: ' + ', '.join(STEPS))
    parser.add_argument('--initiate', metavar='ADDR[/random]', help='connect to it')
    parser.add_argument('--pair', action='store_true', help='with --initiate: then pair and encrypt')
    parser.add_argument('--offer', choices=('few', 'many', 'nobrowse'), help='services to have')
    parser.add_argument('--browse', action='store_true',
                        help='with --initiate: ask what it offers, then disconnect')
    parser.add_argument('--browse-mtu', type=int, default=0, help='the MTU to ask with')
    parser.add_argument('--att-mtu', type=int, help='the largest ATT MTU the peer takes')
    parser.add_argument('--l2cap-serve', action='store_true', help='echo on L2CAP PSM 1')
    parser.add_argument('--l2cap-echo-to', metavar='ADDR', help='connect to it and have PSM 1 echo')
    parser.add_argument('--l2cap-params', action='store_true',
                        help='LE: on connection, ask for other parameters over L2CAP')
    args = parser.parse_args()
    if args.btsim and not args.listen:
        parser.error('--btsim goes with --listen')
    if args.pin is not None and args.listen and not args.btsim:
        parser.error('--pin needs --btsim: Bumble\'s controller has no PIN pairing')
    asyncio.run(run(args))


if __name__ == '__main__':
    main()
