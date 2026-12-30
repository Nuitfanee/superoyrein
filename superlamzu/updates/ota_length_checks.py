"""Cross-size Thumb fixtures derived from the candidate under verification."""
import struct
from zlib import crc32

from superlamzu.updates import ota_protocol as wire


def extended_app(data, base, length_address, capacity):
    """Append one non-erased line, retaining all executable bytes and vectors."""
    offset = length_address - base
    assert 0 <= offset <= len(data) - 4 and len(data) + 16 <= capacity
    assert struct.unpack_from('<I', data, offset)[0] == len(data)
    extended = bytearray(data + bytes(range(16)))
    struct.pack_into('<I', extended, offset, len(extended))
    return bytes(extended)


def verify_bounds(report, pid, running, minimum, capacity, *, universal=False):
    """Use native RF configuration ingress. No storage may be claimed here."""
    def command(action, body=b''):
        raw = report(wire.mouse_request(2, action, body))
        assert raw[0] == 0xA1
        reply = wire.mouse_reply(raw[6:6 + raw[3]], action)
        assert reply.pid == pid
        return reply

    status = command(wire.MOUSE_STATUS)
    assert (status.result, status.span, status.info) == (
        0, running, wire.mouse_capabilities(capacity, universal=universal))
    key = lambda n: struct.pack('<BII', 78, n, 0x12345678)
    for length in (0, minimum - 1, running - 1, capacity + 16, 0xFFFFFFF0):
        assert command(wire.ARM, key(length) + bytes(32)).result == 2
    if minimum > 16:
        assert command(wire.ARM, key(minimum - 16) + bytes(32)).result == 2
    for length in (minimum, capacity):
        body = key(length) + bytes(32)
        accepted = command(wire.ARM, body)
        assert (accepted.result, accepted.span, accepted.info) == (0, length, crc32(body))
    assert command(wire.ENTER, wire.enter_body(key(running) + bytes(32))).result == 7
    original = key(running) + bytes(range(32))
    damaged = original[:20] + bytes([original[20] ^ 1]) + original[21:]
    assert command(wire.ARM, damaged).info == crc32(damaged) != crc32(original)
    assert command(wire.ENTER, wire.enter_body(original)).result == 7
    assert command(wire.ARM, original).info == crc32(original)
    assert command(wire.ENTER, wire.enter_body(damaged)).result == 7
    assert command(wire.MOUSE_STATUS) == status
    return dict(result='PASS', capacity=capacity, minimum=minimum, capabilities=status.info,
                alignment=16, over_capacity_rejected=True, unaligned_rejected=True,
                short_base_rejected=True, changed_enter_length_rejected=True,
                changed_digest_rejected=True, reservation_version=wire.VERSION)


def installed_case(running, target, status, install_ack):
    assert install_ack and (status.result, status.span, status.info) == (0, len(target), crc32(target))
    return dict(running=running, target=status.span, installed_crc32=status.info, install_ack=install_ack)
