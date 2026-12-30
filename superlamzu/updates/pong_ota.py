"""PONG H20 address adapter for the shared paired OTA worker."""
import struct
from zlib import crc32

from superlamzu.sampling.pong_wired_phase import WIRED
from superlamzu.targets.pong_zero import MOUSE, MOUSE_APP_PID
from superlamzu.updates import ota_protocol as wire
from superlamzu.updates.ota_image import standard_app

CRC_BUDGET = 4_000_000


def install_query(builder):
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG op24 requires the Mouse APP")
    if builder.extension_range is None:
        builder.prepare()
    limit = builder.extension_range[1] - MOUSE.BASE
    length = builder.alloc("ota_image_len", bytes(4), alignment=4)
    return dict(operation=wire.OP, base=MOUSE.BASE, limit=limit,
                length_address=length, pid=MOUSE_APP_PID,
                capabilities=wire.mouse_capabilities(limit, universal=True))


def install_update(builder, query, *, session, owner_offset=None):
    from superlamzu.updates import ota_mouse

    options = {} if owner_offset is None else {"owner_offset": owner_offset}
    update = ota_mouse.install_pong(builder, query, session=session, **options)
    builder.pong_ota = dict(query=query, update=update)
    return update


def handler(query, update):
    from superlamzu.platforms.thumb import call

    if update is None or query.get("operation") != wire.OP:
        raise ValueError("PONG op24 requires the shared H20 worker")
    return wire.OP, "ota_update", [
        "ota_update:", "mov r0,r4", *call(update["command"], target=MOUSE),
        "cmp r0,#0", "beq.w bad", "pop {r0-r4,pc}",
    ]


def finalize_query(builder, query):
    length = ((builder.output_end + 15) & ~15) - query["base"]
    address = query["length_address"]
    if (not builder.image.end - query["base"] <= length <= query["limit"]
            or any(builder.reasons.get(a) != "ota_image_len" or builder.changes.get(a) != 0
                   for a in range(address, address + 4))):
        raise ValueError("PONG op24 APP span or length reservation is invalid")
    builder.changes.update(enumerate(struct.pack("<I", length), address))
    query["image_len"] = length


def load_standard_app(cpu, original, query):
    candidate = cpu.image
    length = ((candidate.end + 15) & ~15) - query["base"]
    if (candidate.base != query["base"] or query.get("image_len") != length
            or candidate.u32(query["length_address"]) != length):
        raise ValueError("PONG op24 length does not match the exported HEX")
    data = standard_app(query["base"], original.end, query["base"] + length, candidate.mem)
    cpu.uc.mem_write(query["base"], data)
    return data


def query_payload(action, query, info):
    return struct.pack("<5BH2IB", 0, wire.OP, action, wire.VERSION, 0,
                       query["pid"], query["image_len"], info, wire.MARKER)


def verify_query(candidate, original, *, metadata):
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors import pong_policy as policy
    from superlamzu.updates.pong_ota_install_checks import verify_handoff

    policy._verify_hooks(candidate, original, policy._slz1_hooks(metadata))
    query = metadata["ota_query"]
    status = wire.mouse_request(0, wire.MOUSE_STATUS)
    running_crc = wire.mouse_request(0, wire.RUNNING_CRC)

    def expected(request, payload):
        end = 6 + len(payload)
        return b"\xa1" + request[1:3] + bytes((len(payload),)) + request[4:6] + payload + request[end:]

    def exchange(board, request, budget=150_000):
        assert board.receive(request) == 0 and board.notified == 1
        board.consume_report(count=budget)
        assert not board.cpu.byte(policy.MAILBOX_BUSY)
        return board.usb_reply()

    with Arm(original, layout=policy.replay_layout()) as stock, \
            Arm(candidate, layout=policy.replay_layout()) as cpu:
        stock_board, board = policy._FeatureReplay(stock), policy._FeatureReplay(cpu)
        image = load_standard_app(cpu, original, query)
        digest = crc32(image)
        cpu.uc.mem_write(WIRED, b"\1")
        stock.uc.mem_write(WIRED, b"\1")
        identity = expected(status, query_payload(wire.MOUSE_STATUS, query, query["capabilities"]))
        assert exchange(stock_board, status) != identity
        assert exchange(board, status) == identity
        checksum = expected(running_crc, query_payload(wire.RUNNING_CRC, query, digest))
        assert exchange(board, running_crc, CRC_BUDGET) == checksum
    handoff = verify_handoff(candidate, original, query, metadata["ota_update"])
    return dict(result="PASS", pid=query["pid"], image_len=len(image), running_crc32=digest, handoff=handoff,
                capabilities=query["capabilities"])
