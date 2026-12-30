"""Wire format of the paired SUPER mouse updater and HyperDrako bulk transport."""
import struct
from dataclasses import dataclass
from zlib import crc32

from superlamzu.config import protocol
from superlamzu.updates.flash_protocol import packet

BK_DATA, BK_ACK = 0xB0, 0xB1
BK_VERIFY, BK_INSTALL, BK_PING, BK_BEGIN = range(0xB3, 0xB7)
CHUNK, DEPTH, TIMEOUT_US = 48, 32, 1200
RX_GROUP, RX_COMMAND = 6, 0x7F
START, PUT, STATUS, EXIT, PUT_INDEXED, CAPABILITIES = range(1, 7)
RX_UNSUPPORTED = 0xEE
OP, VERSION, MARKER = 24, 2, 0x5A
MOUSE_STATUS, RUNNING_CRC, ARM, ENTER = range(4)
MOUSE_CAP_PAIRED_ARM = 1
MOUSE_CAP_VARIABLE_LENGTH = 2
MOUSE_CAP_UNIVERSAL = 4
RX_CAP_INDEXED, RX_CAP_VARIABLE_LENGTH = 1, 2
RX_CAPS = RX_CAP_INDEXED | RX_CAP_VARIABLE_LENGTH
RX_REPLY_BYTES, MOUSE_REPLY_BYTES = 21, 16
RADIO_BODY = {BK_BEGIN: 8, BK_DATA: 3 + CHUNK, BK_VERIFY: 0, BK_INSTALL: 4, BK_PING: 0}
INDEXED_FRAMES = (BK_BEGIN, BK_DATA, BK_VERIFY)


def mouse_capabilities(capacity, *, universal=False):
    """GET 0 packs flags into the low bits of the aligned writable byte count."""
    if not 0 < capacity < 1 << 24 or capacity % 16:
        raise ValueError('invalid OTA capacity')
    return (capacity | MOUSE_CAP_PAIRED_ARM | MOUSE_CAP_VARIABLE_LENGTH
            | (MOUSE_CAP_UNIVERSAL if universal else 0))


def validate_channel(channel):
    if not isinstance(channel, int) or not 0 <= channel <= 80:
        raise ValueError('OTA channel must be in 0..80')
    return channel


def receiver_request(op, body=b''):
    body = bytes(body)
    if op in (PUT, PUT_INDEXED):
        frame = body[4:] if op == PUT_INDEXED else body
        if not frame or RADIO_BODY.get(frame[0]) != len(frame) - 1:
            raise ValueError('invalid OTA radio packet type or payload length')
        if op == PUT_INDEXED and frame[0] not in INDEXED_FRAMES:
            raise ValueError('indexed OTA PUT requires a staging frame')
    elif op == START and len(body) == 1:
        validate_channel(body[0])
    elif op not in (STATUS, EXIT, CAPABILITIES) or body:
        raise ValueError('invalid OTA receiver command or payload length')
    payload = bytes((op,)) + body
    return packet(len(payload), RX_COMMAND, payload, cls=RX_GROUP)


def enter_body(arm_body):
    """Bind ENTER to the exact channel, target length, CRC32 and SHA-256."""
    if len(arm_body) != 41:
        raise ValueError('invalid OTA reservation size')
    return bytes(arm_body[:9]) + struct.pack('<I', crc32(arm_body))


def mouse_request(route, action, body=b''):
    body = bytes(body)
    if route not in (0, 2) or (action == ENTER and route != 2):
        raise ValueError('invalid mouse maintenance route')
    if len(body) != {MOUSE_STATUS: 0, RUNNING_CRC: 0, ARM: 41, ENTER: 13}.get(action):
        raise ValueError('invalid mouse maintenance operation or length')
    if action in (ARM, ENTER):
        validate_channel(body[0])
    payload = bytes((0, OP, action)) + body + bytes((MARKER,))
    command = protocol.GET if action in (MOUSE_STATUS, RUNNING_CRC) else protocol.SET
    report = bytearray(packet(len(payload), command, payload, cls=protocol.GROUP))
    report[2] = route
    return bytes(report)


@dataclass(frozen=True)
class ReceiverStatus:
    result: int
    free: int
    acked: int
    status: int
    state: int
    info: int
    step: int
    seq: int
    resent: int
    on: int

    @property
    def accepted(self):
        return self.acked + DEPTH - self.free


def receiver_reply(data, op):
    if len(data) != RX_REPLY_BYTES or data[0] != 0x4B or data[-1] != op:
        raise ValueError('wrong bulk reply envelope')
    reply = ReceiverStatus(*struct.unpack_from('<BBIBBIBBIB', data, 1))
    if (reply.free > DEPTH or reply.step > 3 or reply.state > 2 or reply.on > 1
            or reply.acked and reply.seq != (reply.acked - 1) & 0xFF):
        raise ValueError('invalid bulk queue status')
    return reply


@dataclass(frozen=True)
class MouseStatus:
    result: int
    pid: int
    span: int
    info: int


def mouse_reply(data, action):
    if (len(data) != MOUSE_REPLY_BYTES or data[:4] != bytes((0, OP, action, VERSION))
            or data[-1] != MARKER):
        raise ValueError('wrong mouse OTA reply envelope or version')
    return MouseStatus(*struct.unpack_from('<BHII', data, 4))


def stage_frames(image, crc):
    if not 0 < len(image) < 1 << 24:
        raise ValueError('image outside OTA offset range')
    yield bytes((BK_BEGIN,)) + struct.pack('<II', len(image), crc)
    for off in range(0, len(image), CHUNK):
        data = image[off:off + CHUNK].ljust(CHUNK, b'\xff')
        yield bytes((BK_DATA,)) + off.to_bytes(3, 'little') + data
    yield bytes((BK_VERIFY,))
