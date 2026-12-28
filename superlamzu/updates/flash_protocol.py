"""Wire primitives shared without sharing target-specific upgrade semantics.

Packet arrays exclude the HID API's leading report-ID byte. In particular an
LM20 staging read is NOT a direct application backup, and command 04 is commit.
"""
import re


class FlashError(RuntimeError):
    pass


def packet(length, command, args=b'', cls=0xB0):
    args = bytes(args)
    if not 0 <= length <= 58 or not 0 <= command <= 255 or not 0 <= cls <= 255:
        raise ValueError('invalid feature command/length')
    if len(args) > 58:
        raise ValueError('payload exceeds feature report')
    data = bytearray(64)
    data[3:6] = bytes((length, cls, command))
    data[6:6+len(args)] = args
    return bytes(data)


def program_packet(address, data):
    data = bytes(data)
    if not 1 <= len(data) <= 32:
        raise ValueError('program payload must contain 1..32 bytes')
    p = bytearray(packet(len(data)+5, 2, bytes((len(data),))+address.to_bytes(4,'big')+data))
    for i in range(11, 64):
        p[i] ^= 0x55
    return bytes(p)


def normalize(raw):
    raw = bytes(raw)
    if len(raw) == 65 and raw[0] == 0:
        return raw[1:]
    if len(raw) == 64:
        return raw
    raise FlashError(f'short/unexpected HID reply ({len(raw)} bytes): {raw.hex()}')


def guard_transport(device, vid, pids):
    """Check available identity before transmission; in-memory peers have no path.

    Real HID openers must supply a verified identity. Retain the transport-only
    peer contract used by tests and callers, but never ignore a mismatched path.
    """
    identity = getattr(device, 'flash_identity', None)
    if identity is not None:
        if identity[0] != vid or identity[1] not in pids:
            raise FlashError('wrong target for this firmware transport')
    path = getattr(device, 'path', None)
    if isinstance(path, bytes):
        path = path.decode(errors='replace')
    if isinstance(path, str):
        match = re.search(r'vid_([0-9a-f]{4}).*?pid_([0-9a-f]{4})', path, re.I)
        if match and (int(match[1],16) != vid or int(match[2],16) not in pids):
            raise FlashError('HID path belongs to a different target; no command sent')


def node_identity(node):
    """Resolve and cross-check enumerated VID/PID and Windows HID path."""
    vid = getattr(node, 'vid', None)
    pid = getattr(node, 'pid', None)
    path = getattr(node, 'path', '')
    if isinstance(path, bytes):
        path = path.decode(errors='replace')
    match = re.search(r'vid_([0-9a-f]{4}).*?pid_([0-9a-f]{4})', path, re.I)
    if match:
        parsed = int(match[1],16), int(match[2],16)
        if (vid is not None and vid != parsed[0]) or (pid is not None and pid != parsed[1]):
            raise FlashError('enumerated identity disagrees with HID path')
        vid,pid = parsed
    if vid is None or pid is None:
        raise FlashError('missing enumerated target identity')
    return vid,pid
