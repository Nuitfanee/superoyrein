"""Install a checked SUPER mouse release over the paired receiver's bulk radio."""
import argparse
import errno
import json
import os
import struct
import sys
import time
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from zlib import crc32

from superlamzu.updates import ota_protocol as wire
from superlamzu.updates.device_flash import FeatureReports, save_bytes, save_state
from superlamzu.updates.flash_protocol import FlashError, normalize
from superlamzu.updates.ota_image import TransferImage, minimum_app, prepare_release_image, standard_slot, writable_app
from superlamzu.targets import pong_zero, pong_zero_0400
from superlamzu.targets.firmware_catalog import VERSIONS, WORKSPACE


MODELS = ('PONG_ZERO',)
PONG_USB = 'connect both devices and install over USB'


class OtaError(RuntimeError):
    pass


class NoReply(OtaError):
    pass


def _release_image(model, factory_version):
    """Verify the local pair for the selected installation target."""
    if factory_version in (None, VERSIONS[model]):
        return prepare_release_image(model)
    if factory_version != pong_zero_0400.FACTORY_VERSION:
        raise OtaError('unsupported PONG ZERO factory baseline')
    from superlamzu.builds import pong_zero_0400 as independent
    from superlamzu.builds.hexfile import Image

    pair = independent.verify(WORKSPACE)
    artifact = next(row for row in pair['artifacts'] if row['role'] == 'mouse')
    path = Path(pair['directory']) / artifact['hex']
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != artifact['hex_sha256']:
        raise OtaError('PONG_ZERO mouse image changed during verification')
    mouse = pong_zero_0400.MOUSE
    data = standard_slot(model, mouse.BASE, mouse.BASE + mouse.SPAN, Image(path, contents=raw).mem)
    if crc32(data) != pair['verification']['fast_ota_pair']['installed_crc32']:
        raise OtaError('PONG target differs from the verified pair')
    return TransferImage(model, mouse.BASE, data, artifact['hex_sha256'])


def route(model):
    if model not in MODELS:
        raise OtaError(f'unsupported SuperOyrein model: {model}')
    return 'pong-zero', 'pong-zero', pong_zero.MOUSE_APP_PID, pong_zero.RECEIVER_APP_PID


def _interfaces():
    import hid
    for row in hid.enumerate(pong_zero.USB_VID):
        if (row['vendor_id'] == pong_zero.USB_VID and row.get('serial_number')
                and row['product_id'] in (pong_zero.RECEIVER_APP_PID, pong_zero.MOUSE_APP_PID)
                and (row.get('usage_page'), row.get('usage')) == (0xFFFF, 0)):
            yield row


def open_serial(pid, serial):
    if not isinstance(serial, str) or not serial.strip():
        raise OtaError('a device serial number is required')
    if pid not in (pong_zero.RECEIVER_APP_PID, pong_zero.MOUSE_APP_PID):
        raise OtaError(f'unsupported SuperOyrein APP: {pid:04X}')
    vid = pong_zero.USB_VID
    found = [row for row in _interfaces()
             if (row['vendor_id'], row['product_id'], row['serial_number']) == (vid, pid, serial)]
    if len(found) != 1:
        raise OtaError(f'expected one {vid:04X}:{pid:04X} APP configuration interface for {serial}')
    raw = found[0]['path']
    path = raw.decode(errors='replace') if isinstance(raw, bytes) else str(raw)
    node = SimpleNamespace(vid=vid, pid=pid, path=path, raw=raw)
    device = FeatureReports(node)
    try:
        if device.raw.get_serial_number_string() != serial:
            raise OtaError('opened HID interface serial does not match the selected device')
    except (RuntimeError, OSError):
        device.close()
        raise
    return device


@contextmanager
def device_lock(pid, serial):
    """Serialize OTA CLI access to each physical USB endpoint across processes."""
    if not isinstance(serial, str) or not serial.strip():
        raise OtaError('a device serial number is required')
    token = sha256(serial.encode('utf-8')).hexdigest()
    root = os.environ.get('LOCALAPPDATA') if os.name == 'nt' else os.environ.get('XDG_STATE_HOME')
    directory = (Path(root) if root else Path.home() / '.local' / 'state') / 'SuperLamzu' / 'ota-locks'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / f'{pid:04x}-{token}.lock').open('a+b') as lock:
        try:
            if os.name == 'nt':
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise OtaError(f'another OTA command is using device {serial}') from exc
        # Closing the handle releases the OS lock, including after process failure.
        yield


class Endpoint:
    """Issue each command once. Delayed replies must match its route, action and progress."""

    def __init__(self, device, model, *, wireless):
        self.device = device
        self.model = model
        mouse, family, self.pid, _ = route(model)
        self.route = 2 if wireless else 0
        if wireless:
            from superlamzu.host.cfg import MouseRelayLink
            self.link = MouseRelayLink(device, 0.002, False, family, mouse)

    def peer(self):
        if self.route == 2:
            try:
                self.link.check_binding()
            except (OSError, RuntimeError, ValueError) as exc:
                raise OtaError(f'0x8B paired mouse check: {exc}') from exc

    def _exchange(self, request, decode, *, timeout=3):
        deadline = time.monotonic() + timeout
        try:
            self.device.set_report(request)
            while time.monotonic() < deadline:
                raw = self.device.get_report()
                if not raw:
                    raise NoReply('empty OTA HID reply')
                reply = normalize(raw)
                if reply[2] == request[2] and reply[4:6] == request[4:6]:
                    if reply[0] == 0xA4 and request[2] == 2 and reply[1:] == request[1:]:
                        raise NoReply('receiver lost contact with its paired mouse (0xA4)')
                    if reply[0] in (0xA2, 0xA3) and reply[1:] == request[1:]:
                        if request in (wire.receiver_request(wire.CAPABILITIES),
                                       wire.mouse_request(self.route, wire.MOUSE_STATUS)):
                            raise OtaError(f'paired OTA capability query rejected; {PONG_USB}')
                        raise OtaError('device rejected the OTA command; check the paired SUPER firmware')
                    if reply[0] in (0xA1, 0x02) and reply[3] <= len(reply) - 6:
                        result = decode(reply[6:6 + reply[3]])
                        if result is not None:
                            return result
                time.sleep(0.001)
        except (OSError, FlashError) as exc:
            if isinstance(exc, FlashError) and request[2] == 2:
                raise OtaError(f'invalid paired HID exchange: {exc}') from exc
            raise NoReply(f'OTA HID exchange interrupted: {exc}') from exc
        raise NoReply('timed out waiting for the matching OTA reply')

    def version(self, route):
        if route == 2:
            self.peer()
        req = bytearray(wire.packet(2, 0x96, bytes((0, 23)), cls=1))
        req[2] = route
        return self._exchange(bytes(req), lambda data: data[2:] if len(data) == 5 and data[:2] == b'\0\x17' else None)

    def mouse(self, action, body=b'', *, expected=None):
        self.peer()
        request = wire.mouse_request(self.route, action, body)
        name = {wire.ARM: 'ARM', wire.ENTER: 'ENTER'}.get(action, f'GET {action}')
        unmatched = None

        def decode(data):
            nonlocal unmatched
            if data[:3] != bytes((0, wire.OP, action)):
                return None
            result = wire.mouse_reply(data, action)
            if result.pid != self.pid:
                raise OtaError(f'OTA mouse reports a different model ({result.pid:04X})')
            if action == wire.ARM and self.route == 2 and result.result == 7:
                raise OtaError('connect the mouse over USB to install a release that supports direct paired updates')
            if result.result:
                raise OtaError(f'mouse refused request, status {result.result:#x}')
            if expected is not None and result.info != expected:
                unmatched = result.info
                return None
            return result

        try:
            return self._exchange(request, decode, timeout=15 if action == wire.RUNNING_CRC else 3)
        except NoReply as exc:
            mismatch = '' if unmatched is None else f'; info {unmatched:08X}, expected {expected:08X}'
            raise NoReply(f'op24 {name}: {exc}{mismatch}') from exc
        except OtaError as exc:
            raise OtaError(f'op24 {name}: {exc}') from exc
        except ValueError as exc:
            raise OtaError(f'op24 {name}: {exc}; install compatible SUPER over USB first') from exc

    def receiver(self, op, body=b'', *, accepted=None, previous=None, timeout=3):
        if self.route != 2:
            raise OtaError('bulk queue requires the receiver connection')
        request = wire.receiver_request(op, body)

        def decode(data):
            if len(data) != wire.RX_REPLY_BYTES or data[0] != 0x4B or data[-1] != op:
                return None
            result = wire.receiver_reply(data, op)
            if accepted is not None and result.accepted != accepted:
                return None
            if previous is not None and (result.acked < previous.acked or result.resent < previous.resent):
                return None
            if result.result:
                if op == wire.CAPABILITIES and result.result == wire.RX_UNSUPPORTED:
                    raise OtaError(f'receiver does not support paired OTA; {PONG_USB}')
                raise OtaError(f'receiver refused OTA command {op}, status {result.result:#x}')
            return result

        return self._exchange(request, decode, timeout=timeout)

    def exit_bulk(self):
        self.device.set_report(wire.receiver_request(wire.EXIT))


def binding(image, channel):
    return struct.pack('<BII', wire.validate_channel(channel), len(image.data), crc32(image.data))


def _reservation(image, channel):
    return binding(image, channel) + sha256(image.data).digest()


def _require_idle_queue(endpoint):
    receiver = endpoint.receiver(wire.CAPABILITIES)
    if receiver.on:
        raise OtaError('receiver already has an active update')
    if (receiver.info != wire.RX_CAPS or receiver.free != wire.DEPTH or receiver.acked
            or receiver.step or receiver.state or receiver.status or receiver.resent):
        raise OtaError('install a compatible SUPER receiver over USB first')


def check_transfer(endpoint, image):
    _require_idle_queue(endpoint)
    return _check_mouse(endpoint, image)


def _check_mouse(endpoint, image):
    status = endpoint.mouse(wire.MOUSE_STATUS)
    base, capacity = writable_app(image.model)
    minimum = minimum_app(image.model)
    required = wire.mouse_capabilities(capacity, universal=True) & 0xF
    if status.info & ~0xF != capacity or status.info & required != required:
        raise OtaError(f'mouse does not support universal paired OTA; {PONG_USB}')
    if image.base != base or any(n % 16 or not minimum <= n <= capacity for n in (status.span, len(image.data))):
        raise OtaError('mouse APP outside the aligned writable range; install over USB first')
    return status


def arm(endpoint, image, channel, *, running=None):
    body = _reservation(image, channel)
    tag = crc32(body)
    if endpoint.route == 2:
        current = _check_mouse(endpoint, image)
        if running is not None and current != running:
            raise OtaError('paired mouse APP changed before ARM')
        running = current
    try:
        result = endpoint.mouse(wire.ARM, body, expected=tag)
    except NoReply:
        if endpoint.route != 2:
            raise
        # The retry uses the same handle. Endpoint.mouse rechecks the paired
        # VID/PID after queue admission and before the identical reservation.
        time.sleep(0.1)
        _require_idle_queue(endpoint)
        current = _check_mouse(endpoint, image)
        if running is not None and current != running:
            raise OtaError('paired mouse APP changed before ARM retry')
        result = endpoint.mouse(wire.ARM, body, expected=tag)
    if result.span != len(image.data):
        raise OtaError('mouse prepared a different install span')


def _active(status, previous, accepted):
    if not status.on or status.accepted != accepted or not previous.acked <= status.acked <= accepted:
        raise OtaError('receiver queue ownership or progress changed during the transfer')
    if status.resent < previous.resent:
        raise OtaError('receiver restarted during the transfer')
    return status


def _verification(status, crc):
    actual = status.info if status.status in (0, 4, 8, 0x80) or status.state == 2 else None
    return dict(status=status.status, expected_crc32=crc, actual_crc32=actual,
                acknowledged=status.acked, retransmitted=status.resent)


def _rejection(message, status, crc):
    error = f'{message}, status {status.status:#x}'
    if status.status == 5:
        return error + ' (invalid APP boot vectors; check the target image)'
    kind = {4: 'CRC32', 8: 'SHA-256'}.get(status.status)
    if kind:
        error += (f' ({kind} mismatch; CRC32 {status.info:08X}, expected {crc:08X}; '
                  f'{status.resent} retransmissions)')
    return error


def _poll_queue(endpoint, accepted, previous):
    """A lost USB reply is recoverable by reading the same queue again."""
    for attempt in range(2):
        try:
            return endpoint.receiver(wire.STATUS, accepted=accepted, previous=previous, timeout=1)
        except NoReply:
            if attempt:
                raise


def _stage_put(endpoint, body, count, previous):
    numbered = struct.pack('<I', count - 1) + body
    for attempt in range(3):
        try:
            return endpoint.receiver(wire.PUT_INDEXED, numbered, accepted=count,
                                     previous=previous, timeout=1)
        except NoReply as put_error:
            try:
                return _poll_queue(endpoint, count, previous)
            except NoReply as status_error:
                if attempt == 2:
                    raise NoReply(f'indexed PUT {count - 1} unconfirmed: {put_error}; {status_error}') from status_error


def stage(endpoint, image, initial, *, progress=None, stall=30, record=None):
    """Fill the bounded receiver ring. Only the receiver retransmits a radio frame."""
    accepted, status = 0, initial
    deadline = time.monotonic() + stall
    crc = crc32(image.data)

    def advance(new, count):
        nonlocal status, deadline
        status_new = _active(new, status, count)
        if status_new.status:
            if record is not None and status_new.status in (4, 5, 8):
                record('stage-rejected', verify=_verification(status_new, crc))
            raise OtaError(_rejection(f'mouse rejected frame {status_new.acked}', status_new, crc))
        if status_new.acked > status.acked:
            deadline = time.monotonic() + stall
            if progress is not None:
                progress(status_new.acked, status_new.resent)
        if time.monotonic() >= deadline:
            raise OtaError('bulk transfer stalled waiting for the paired mouse')
        status = status_new

    for body in wire.stage_frames(image.data, crc):
        while status.free == 0:
            time.sleep(0.001)
            advance(_poll_queue(endpoint, accepted, status), accepted)
        accepted += 1
        reply = _stage_put(endpoint, body, accepted, status)
        advance(reply, accepted)
    while status.acked != accepted or status.step:
        time.sleep(0.001)
        advance(_poll_queue(endpoint, accepted, status), accepted)
    if (status.state, status.info) != (2, crc):
        if record is not None:
            record('stage-rejected', verify=_verification(status, crc))
        raise OtaError('staged APP failed verification')
    return status


def transfer(endpoint, image, channel, record, *, progress=None):
    """Submit INSTALL at most once and return whether its matching ACK was seen."""
    key = wire.enter_body(_reservation(image, channel))
    crc = int.from_bytes(key[5:9], 'little')
    entered = endpoint.mouse(wire.ENTER, key, expected=crc)
    if entered.span != len(image.data):
        raise OtaError('mouse entered OTA with a different APP length')
    try:
        start = endpoint.receiver(wire.START, bytes((channel,)), accepted=0)
    except NoReply as exc:
        raise NoReply('receiver START unconfirmed; allow the idle timeout and check OTA status before retrying') from exc
    if (not start.on or start.step or start.acked or start.free != wire.DEPTH
            or start.status or start.state or start.resent or start.info):
        raise OtaError('receiver failed to initialize an empty bulk queue')
    install_requested = False
    install_answered = False
    try:
        status = stage(endpoint, image, start, progress=progress, record=record)
        record('staged-verified', acknowledged=status.acked, retransmitted=status.resent,
               verify=_verification(status, crc))
        count = status.acked + 1
        record('commit-attempted')
        install_requested = True
        try:
            try:
                reply = endpoint.receiver(wire.PUT, bytes((wire.BK_INSTALL,)) + key[5:9],
                                          accepted=count, previous=status)
            except NoReply:
                # INSTALL is not idempotent. Only a matching queue ACK can prove it.
                reply = _poll_queue(endpoint, count, status)
            status = _active(reply, status, count)
            deadline = time.monotonic() + 5
            while status.acked != count and time.monotonic() < deadline:
                time.sleep(0.005)
                reply = _poll_queue(endpoint, count, status)
                status = _active(reply, status, count)
        except (OtaError, ValueError) as exc:
            record('awaiting-reconnect', install_ack=False, install_error=str(exc))
        else:
            install_answered = status.acked == count
            if install_answered and status.status != 0x80:
                error = _rejection('mouse refused installation', status, crc)
                record('install-rejected', install_ack=False, install_error=error,
                       install=_verification(status, crc))
                raise OtaError(error)
            if install_answered and (status.state, status.info) != (2, crc):
                install_answered = False
                record('awaiting-reconnect', install_ack=False,
                       install_error='install ACK did not identify the staged image',
                       install=_verification(status, crc))
            elif install_answered:
                record('awaiting-reconnect', install_ack=True, install=_verification(status, crc))
            else:
                record('awaiting-reconnect', install_ack=False)
        return install_answered
    finally:
        # The receiver can still retransmit an accepted INSTALL until the firmware's idle timeout.
        if not install_requested or install_answered:
            try:
                endpoint.exit_bulk()
            except (OSError, FlashError):
                pass  # EXIT may reset the receiver before its USB transaction returns.


def read_running(model, serial):
    _, _, _, receiver_pid = route(model)
    with closing(open_serial(receiver_pid, serial)) as device:
        endpoint = Endpoint(device, model, wireless=True)
        if endpoint.receiver(wire.STATUS).on:
            raise OtaError('receiver is still in bulk mode')
        return endpoint.mouse(wire.RUNNING_CRC)


def confirm_reconnect(model, serial, span, crc, *, timeout=50):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            report = read_running(model, serial)
        except (RuntimeError, OSError, ValueError) as exc:
            last_error = exc
            time.sleep(0.25)
            continue
        if (report.span, report.info) == (span, crc):
            return report
        last_error = f'APP span {report.span} and CRC {report.info:08X}, expected {span} and {crc:08X}'
        time.sleep(0.25)
    raise OtaError(f'paired mouse did not confirm the installed APP: {last_error}')


def _snapshot(job, image, serial, channel):
    job.mkdir(parents=True, exist_ok=False)
    save_bytes(job / 'app-expected.bin', image.data)
    save_state(job, target='super-mouse-ota', phase='prepared', receiver_serial=serial,
               channel=channel, **image.description())


def _verify_job(job, *, receiver_locked=False):
    state = json.loads((job / 'flash-state.json').read_text('utf-8'))
    if not isinstance(state, dict) or state.get('target') != 'super-mouse-ota':
        raise OtaError('select a SUPER mouse OTA job')
    if state.get('phase') not in ('commit-attempted', 'awaiting-reconnect', 'installed-app-verified'):
        raise OtaError('the selected OTA job has no install request')
    expected = (job / 'app-expected.bin').read_bytes()
    if (len(expected) != state['span'] or crc32(expected) != state['image_crc32']
            or sha256(expected).hexdigest() != state['image_sha256']):
        raise OtaError('saved OTA candidate differs from the task record')
    _, _, _, receiver_pid = route(state['model'])
    serial = state['receiver_serial']
    with ExitStack() as locks:
        if not receiver_locked:
            locks.enter_context(device_lock(receiver_pid, serial))
        try:
            confirm_reconnect(state['model'], serial, len(expected), crc32(expected))
        except OtaError as exc:
            save_state(job, error=str(exc))
            raise
        if not state.get('install_ack'):
            raise OtaError('running APP verified but installation acknowledgement is missing')
        save_state(job, phase='installed-app-verified', error=None)


def update(args, image):
    receiver_pid = route(image.model)[3]
    with device_lock(receiver_pid, args.receiver_serial):
        _update(args, image, receiver_pid)


def _update(args, image, receiver_pid):
    job = args.job
    channel = wire.validate_channel(args.channel)
    prepared = False

    def record(phase, **values):
        save_state(job, phase=phase, **values)

    next_log = time.monotonic() + 2

    def progress(count, retries):
        nonlocal next_log
        if time.monotonic() >= next_log:
            print(f'{count} frames acknowledged, {retries} retransmissions', file=sys.stderr)
            next_log = time.monotonic() + 2

    try:
        with closing(open_serial(receiver_pid, args.receiver_serial)) as dev:
            endpoint = Endpoint(dev, image.model, wireless=True)
            running = check_transfer(endpoint, image)
            _snapshot(job, image, args.receiver_serial, channel)
            prepared = True
            arm(endpoint, image, channel, running=running)
            if not transfer(endpoint, image, channel, record, progress=progress):
                raise OtaError('installation acknowledgement is missing; use verify for a read-only check')
    except BaseException as exc:
        if prepared:
            save_state(job, error=str(exc))
        raise
    _verify_job(job, receiver_locked=True)
    print(f'Installed and reconnected: {image.model}, APP CRC {crc32(image.data):08X}')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m superlamzu ota', description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list', help='list matching receiver and wired mouse serial numbers')
    for name, description in (('plan', 'check the standard release image offline'),
                              ('status', 'query the selected receiver and paired mouse'),
                              ('update', 'install the checked mouse release')):
        command = sub.add_parser(name, help=description)
        command.add_argument('--model', choices=MODELS, required=True)
        if name in ('plan', 'update'):
            command.add_argument('--factory-version',
                                 choices=(VERSIONS['PONG_ZERO'], pong_zero_0400.FACTORY_VERSION),
                                 help='select the factory baseline of the local build (default: 00.00.04.11)')
        if name != 'plan':
            command.add_argument('--receiver-serial', required=True)
        if name == 'update':
            command.add_argument('--job', type=Path, required=True, help='new recovery task directory')
            command.add_argument('--channel', type=int, default=78, metavar='0..80')
    verify = sub.add_parser('verify', help='confirm the running paired mouse against a saved job')
    verify.add_argument('--job', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'list':
            print(json.dumps([dict(pid=f'{row["product_id"]:04X}', name=row.get('product_string'),
                                   serial=row['serial_number']) for row in _interfaces()], indent=2))
        elif args.command == 'verify':
            _verify_job(args.job)
            print('Installed image verified on the paired mouse.')
        elif args.command == 'status':
            _, _, _, receiver_pid = route(args.model)
            with (device_lock(receiver_pid, args.receiver_serial),
                  closing(open_serial(receiver_pid, args.receiver_serial)) as device):
                endpoint = Endpoint(device, args.model, wireless=True)
                receiver = endpoint.receiver(wire.CAPABILITIES)
                report = dict(model=args.model, receiver=asdict(receiver))
                if not receiver.on:
                    report['receiver_version'] = list(endpoint.version(0))
                    report['mouse_version'] = list(endpoint.version(2))
                    report['mouse'] = asdict(endpoint.mouse(wire.MOUSE_STATUS))
                print(json.dumps(report, indent=2))
        else:
            image = _release_image(args.model, args.factory_version)
            if args.command == 'plan':
                report = image.description()
                report['target_factory'] = args.factory_version or VERSIONS[image.model]
                print(json.dumps(report, indent=2))
            else:
                update(args, image)
        return 0
    except (OSError, RuntimeError, ValueError, EOFError, KeyError) as exc:
        print(f'OTA: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
