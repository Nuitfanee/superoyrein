"""PONG ZERO configuration packets and exact-length hidapi feature reports."""
from dataclasses import dataclass
import re
import time

from superlamzu.targets import pong_zero
from superlamzu.updates.flash_protocol import node_identity, packet

REPORT_LEN = 64
# Used when distinguishing a full configuration collection from a fragment.
CFG_DESC = bytes((0x95, 0x40, 0xB1, 0x02))


class CfgError(RuntimeError):
    """A request did not complete or was not valid for the selected device."""


class CfgRejected(CfgError):
    """The device explicitly rejected a command."""


class HidOpenError(CfgError):
    """The selected interface could not be opened."""


class HidIOError(CfgError):
    """An HID feature report could not be transferred."""


@dataclass(frozen=True)
class Node:
    path: str
    raw: bytes
    vid: int
    pid: int
    descriptor: bytes = b''
    usage_page: int | None = None
    usage: int | None = None

    @property
    def exact(self):
        return bool(self.descriptor)

    def describe(self):
        return f'{self.vid:04X}:{self.pid:04X} {self.path}'


PONG_APP_PIDS = (pong_zero.MOUSE_APP_PID, pong_zero.RECEIVER_APP_PID)


def find_nodes(vid, pid):
    if vid != pong_zero.USB_VID or pid not in PONG_APP_PIDS:
        return []
    import hid

    nodes = []
    for info in hid.enumerate(vid, pid):
        raw = info.get('path')
        if not isinstance(raw, bytes) or not raw:
            continue
        nodes.append(Node(raw.decode(errors='backslashreplace'), raw, info['vendor_id'],
                          info['product_id'], usage_page=info.get('usage_page'), usage=info.get('usage')))
    return nodes


class FeatureDevice:
    def __init__(self, node):
        import hid

        vid, pid = node_identity(node)
        if vid != pong_zero.USB_VID or pid not in PONG_APP_PIDS:
            raise HidOpenError('wrong PONG ZERO APP interface')
        self._handle = hid.device()
        try:
            self._handle.open_path(node.raw)
        except (OSError, RuntimeError, ValueError) as exc:
            self._handle.close()
            raise HidOpenError(f'unable to open {node.path}: {exc}') from exc

    def set_report(self, data):
        if len(data) != REPORT_LEN:
            raise HidIOError('expected a 64-byte feature report')
        try:
            length = self._handle.send_feature_report(b'\0' + data)
        except (OSError, RuntimeError, ValueError) as exc:
            raise HidIOError(str(exc)) from exc
        if length != REPORT_LEN + 1:
            raise HidIOError(f'short HID send: {length}/{REPORT_LEN + 1} bytes')

    def get_report(self):
        try:
            reply = self._handle.get_feature_report(0, REPORT_LEN + 1)
        except (OSError, RuntimeError, ValueError) as exc:
            raise HidIOError(str(exc)) from exc
        if not reply or isinstance(reply, int):
            raise HidIOError('empty HID feature reply')
        return bytes(reply)

    def close(self):
        self._handle.close()


def open_node(node):
    return FeatureDevice(node)


def set_backend(name):
    if name not in ('hidapi', 'auto'):
        raise CfgError('the PONG ZERO configuration transport uses hidapi')


def pkt(target, length, group, command, *payload):
    # The declared length is the device's protocol field; read packets can use a
    # different number of request bytes. Preserve both inputs independently.
    framed = bytearray(packet(length, command, bytes(payload), cls=group))
    framed[2] = target
    return bytes(framed)


class Link:
    def __init__(self, dev, delay=0.02, verbose=False):
        self.dev = dev
        self.delay = delay
        self.verbose = verbose
        self.off = None

    def _get(self):
        reply = bytes(self.dev.get_report())
        if not reply or len(reply) > REPORT_LEN + 1:
            raise HidIOError('unexpected HID feature reply length')
        if len(reply) == REPORT_LEN + 1 or reply[0] == 0:
            if reply[0] != 0:
                raise HidIOError('unexpected HID feature report ID')
            self.off = 1
        else:
            self.off = 0
        reply = reply[self.off:]
        if self.verbose:
            print('    <-', reply[:16].hex(' '))
        return reply


class Mouse:
    def __init__(self, link, target_byte, profile):
        self.l, self.t, self._profile = link, target_byte, profile

    @property
    def profile(self):
        return self._profile


def parse_stage(value):
    match = re.fullmatch(r'([0-9]+)(?:[xX]([0-9]+))?', value)
    if not match:
        raise ValueError('expected a CPI value or XxY pair')
    x, y = match.groups()
    return int(x), int(y or x)


def fmt_stage(stage):
    x, y = stage
    return str(x) if x == y else f'{x}x{y}'


def settle(read, wanted):
    for attempt in range(4):
        if attempt:
            time.sleep(0.15)
        value = read()
        if value == wanted:
            break
    return value
