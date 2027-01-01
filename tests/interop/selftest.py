"""Checks the harness itself: Bumble pairs with Bumble over Bumble's controllers, and
over btsim's air. The second is also a check of btsim by a host it was not written with.

    selftest.py --btsim BIN
"""

import argparse
import asyncio
import contextlib
import os
import sys
import tempfile

from bumble.transport import open_transport
from bumble.transport.common import AsyncPipeSink

import peer as P

LIMIT = 10  # seconds for any one step
SECOND_LE = 'C4:F2:17:1A:1D:BC'  # the second host's static address


class Failed(Exception):
    pass


def check(condition, what):
    if not condition:
        raise Failed(what)


def new_log():
    """A list of (event, fields) and the function that a Peer reports to it with."""
    log = []
    return log, lambda event, **fields: log.append((event, fields))


async def until(condition, what):
    async with asyncio.timeout(LIMIT):
        while not condition():
            await asyncio.sleep(0.005)
    return what


async def pair_over(sides, kind, io0, io1, *, sc=True, mitm=True, pin=None, encrypt=True, rounds=2):
    """Connects two hosts over the (source, sink) pairs, pairs, encrypts, reconnects and
    does it again with the stored key. Returns what was reported."""
    log, report = new_log()
    # One passkey for both: what a display shows, the keyboard types.
    options = {'kind': kind, 'sc': sc, 'mitm': mitm, 'pin': pin, 'report': report}
    first = P.Peer(*sides[0], io=io0, name='first', **options)
    second = P.Peer(*sides[1], io=io1, name='second', **options)
    # both advertise or scan under their own address
    second.device.random_address = second.device.static_address = P.hci.Address(SECOND_LE)
    for host in (first, second):
        show = host.delegate.display_number

        async def display(number, digits, show=show):
            await show(number, digits)
            for other in (first, second):
                other.delegate.typed.put_nowait(number)

        host.delegate.display_number = display
    if io0 == io1 == 'keyboard' and pin is None:
        first.delegate.passkey = second.delegate.passkey = 314159
    async with asyncio.timeout(LIMIT):
        await first.start()
        await second.start()
        for round_ in range(rounds):
            target = second.address() if kind == 'le' else str(second.device.public_address)
            connection = await first.connect(target, public=False)
            await until(lambda: second.connection is not None, 'incoming connection')
            if round_ == 0:
                if kind == 'le' or encrypt:
                    await first.pair(connection)
                else:
                    await first.device.authenticate(connection)
                if kind == 'le':
                    await until(lambda: sum(e == 'paired' for e, _ in log) == 2, 'both paired')
                else:
                    await until(lambda: sum(e == 'key' for e, _ in log) == 2, 'both keys')
            else:  # bonded: no pairing this time
                if kind == 'le':
                    await first.device.encrypt(connection)
                else:
                    await first.device.authenticate(connection)
                    if encrypt:
                        await first.device.encrypt(connection)
            if kind == 'le' or encrypt:
                await until(lambda: connection.encryption, 'encrypted')
                await until(lambda: second.connection.encryption, 'encrypted at the other end')
            await connection.disconnect()
            await until(lambda: sum(e == 'disconnection' for e, _ in log) == 2 * (round_ + 1), 'gone')
            second.connection = None
    keys = [f for e, f in log if e == 'key']
    check(len(keys) == 2, f'keys stored: {len(keys)}, not 2')
    for what in ('link_key',) if kind == 'classic' else ():
        check(keys[0][what] == keys[1][what], 'the two link keys differ')
    return log


def bumble_sides():
    first, second = P.controller_pair()
    return [(first, AsyncPipeSink(first)), (second, AsyncPipeSink(second))]


async def case_bumble(kind, io0, io1, **options):
    # Bumble's controller cannot encrypt a classic connection, and pairs again instead of
    # asking for a stored key: one round there.
    await pair_over(bumble_sides(), kind, io0, io1, encrypt=kind == 'le',
                    rounds=2 if kind == 'le' else 1, **options)


@contextlib.asynccontextmanager
async def btsim_sides(binary):
    """The (source, sink) of two hosts on btsim's air."""
    with tempfile.TemporaryDirectory(dir='.') as directory:
        path = os.path.join(directory, 'air')
        process = await P.start_btsim(binary, path)
        transports = []
        try:
            for name in (path, path + '.peer'):
                transports.append(await open_transport('unix-client:' + name))
            yield [(t.source, t.sink) for t in transports]
        finally:
            for transport in transports:
                await transport.close()
            process.terminate()
            process.wait()


async def case_btsim(binary, kind, io0, io1, key_type=None, **options):
    async with btsim_sides(binary) as sides:
        log = await pair_over(sides, kind, io0, io1, **options)
    if key_type is not None:
        got = [f['link_key_type'] for e, f in log if e == 'key']
        check(got == [key_type, key_type], f'link key types {got}, expected {key_type}')


@contextlib.asynccontextmanager
async def two_on_btsim(binary, kind, io, **second_options):
    """Two connected hosts on btsim's air; the second one gets the options."""
    log, report = new_log()
    async with btsim_sides(binary) as sides:
        first = P.Peer(*sides[0], kind=kind, io=io, name='first', report=report)
        second = P.Peer(*sides[1], kind=kind, io=io, name='second', report=report, **second_options)
        second.device.random_address = second.device.static_address = P.hci.Address(SECOND_LE)
        async with asyncio.timeout(LIMIT):
            await first.start()
            await second.start()

        async def connect():
            async with asyncio.timeout(LIMIT):
                target = second.address() if kind == 'le' else str(second.device.public_address)
                connection = await first.connect(target, public=False)
                await until(lambda: second.connection is not None, 'incoming connection')
            return connection

        yield first, second, connect, log


async def failure_of(work):
    """How `work` failed: it has to."""
    try:
        async with asyncio.timeout(LIMIT):
            await work
    except TimeoutError:
        raise Failed('neither done nor refused') from None
    except (Exception, asyncio.CancelledError) as error:
        return error
    raise Failed('succeeded')


async def case_refuse(binary, kind):
    async with two_on_btsim(binary, kind, 'yesno', refuse=True) as (first, _, connect, log):
        connection = await connect()
        await failure_of(first.pair(connection))
        check(not any(e == 'paired' for e, _ in log), 'paired all the same')


async def case_forget(binary, kind):
    async with two_on_btsim(binary, kind, 'none', forget=True) as (first, second, connect, log):
        connection = await connect()
        async with asyncio.timeout(LIMIT):
            await first.pair(connection)
            # each end has reported its key, and the keys of the first are stored
            await until(lambda: sum(e == 'key' for e, _ in log) == 2, 'both keys')
            await connection.disconnect()
            await until(lambda: sum(e == 'disconnection' for e, _ in log) == 2, 'gone')
        second.connection = None
        connection = await connect()
        again = first.device.encrypt if kind == 'le' else first.device.authenticate
        error = await failure_of(again(connection))
        check(getattr(error, 'error_code', None) == P.hci.HCI_PIN_OR_KEY_MISSING_ERROR,
              f'not "PIN or Key Missing": {error!r}')


async def case_silent(binary, kind, step):
    async with two_on_btsim(binary, kind, 'yesno', silent_after=step) as (first, second, connect, log):
        connection = await connect()
        pairing_task = asyncio.create_task(first.pair(connection))
        try:
            await until(lambda: second.gate.swallowed > 0, 'an answer that was not sent')
            check(second.gate.silent and any(e == 'silent' for e, _ in log), 'not silent')
            check(not pairing_task.done() and not any(e == 'paired' for e, _ in log), 'went on')
        finally:
            pairing_task.cancel()
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await pairing_task


def cases(binary):
    for kind in ('classic', 'le'):
        yield f'Bumble controllers: {kind}, just works', case_bumble(kind, 'none', 'none')
        yield f'Bumble controllers: {kind}, numeric comparison', case_bumble(kind, 'yesno', 'yesno')
    # Link key types (Core 6.0 Vol 4 Part E 7.7.24): 0 combination (PIN), 4 and 5 from
    # P-192, 7 and 8 from P-256; the second of each is authenticated.
    for name, kind, io0, io1, options in (
        ('just works', 'classic', 'none', 'none', {'key_type': 7}),
        ('numeric comparison', 'classic', 'yesno', 'yesno', {'key_type': 8}),
        ('numeric comparison without SC', 'classic', 'yesno', 'yesno', {'key_type': 5, 'sc': False}),
        ('passkey shown by first', 'classic', 'display', 'keyboard', {'key_type': 8}),
        ('passkey shown by second', 'classic', 'keyboard', 'display', {'key_type': 8}),
        ('passkey typed at both', 'classic', 'keyboard', 'keyboard', {'key_type': 8}),
        ('PIN', 'classic', 'keyboard', 'keyboard', {'key_type': 0, 'pin': '1234'}),
        ('just works', 'le', 'none', 'none', {}),
        ('numeric comparison', 'le', 'yesno', 'yesno', {}),
        # Without SC each side has its own LTK, and Bumble 0.0.236 as central starts
        # encryption with the other one than Bumble as peripheral answers with (btsim
        # then ends the connection, MIC failure): no reconnection for these.
        ('legacy passkey', 'le', 'display', 'keyboard', {'sc': False, 'rounds': 1}),
        ('passkey', 'le', 'keyboard', 'display', {}),
        ('legacy just works', 'le', 'none', 'none', {'sc': False, 'rounds': 1}),
    ):
        yield f'btsim air: {kind}, {name}', case_btsim(binary, kind, io0, io1, **options)
    for kind, step in (('classic', 'confirm'), ('le', 'smp-request')):
        yield f'--refuse: {kind}', case_refuse(binary, kind)
        yield f'--forget: {kind}', case_forget(binary, kind)
        yield f'--silent-after {step}: {kind}', case_silent(binary, kind, step)


async def run(binary):
    failed = 0
    for name, case in cases(binary):
        try:
            await case
            print(f'PASS {name}', flush=True)
        except (Exception, asyncio.CancelledError) as error:  # Bumble cancels on disconnection
            failed += 1
            print(f'FAIL {name}: {type(error).__name__}: {error}', flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--btsim', required=True)
    sys.exit(asyncio.run(run(parser.parse_args().btsim)))
