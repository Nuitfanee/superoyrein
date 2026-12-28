"""Thread-owned state from the PONG Mouse native heap."""
from types import SimpleNamespace

from superlamzu.builds.common import assemble
from superlamzu.platforms.state import state_pointer, storage_lines
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_ALLOC, MOUSE_FREE, MOUSE_HEAP, MOUSE_HEAP_INIT, MOUSE_QUEUE2, MOUSE_QUEUE_REBUILD, MOUSE_RADIO_SHIFT,
    MOUSE_RELAY, MOUSE_SENSOR_RECEIVE, MOUSE_SENSOR_RECEIVE_SITE, MOUSE_SESSION_POINTER, MOUSE_SESSION_SITES,
)

SIZE = 32
CLEAR_BSS = 0x0E07AAB8
_LAYOUT = SimpleNamespace(BASE=MOUSE.BASE, SPAN=MOUSE.SPAN, RADIO_QUEUE2=MOUSE_QUEUE2,
                          SNAPSHOT_POINTER=MOUSE_SESSION_POINTER, ADV_RAM=MOUSE_SESSION_POINTER + 3,
                          SNAPSHOT_STORAGE_BYTES=SIZE, NATIVE_ALLOC=MOUSE_ALLOC, NATIVE_FREE=MOUSE_FREE)
_GUARDS = {
    **MOUSE_SESSION_SITES,
    MOUSE_ALLOC: bytes.fromhex("02460021014b024806f06bbfb7dc070e14770023"),
    MOUSE_FREE: bytes.fromhex("20b1011f50f8040cfff737bb7047"),
    MOUSE_HEAP_INIT: bytes.fromhex("38b5064c064dac4201d3002038bd2046d4e9011207f072fe1434f4e714770023"),
    0x0E08D500: bytes.fromhex("00000000c0a30123002000000000000000000000"),
    CLEAR_BSS: bytes.fromhex("08b50548054a0021121a07f0ebfebde8"),
    MOUSE_QUEUE_REBUILD: bytes.fromhex("0022144bf0b511461c464ff49277"),
    0x0E072118: bytes.fromhex("34d10023f8cf0023"),
    0x0E07CC9C: bytes.fromhex("2de9ff41a54d2b7873b140f635420023a34801a9"),
    0x0E07C798: bytes.fromhex("9dcc070e"),
}


def lookup(reg):
    """Read a previously published pointer without calling the allocator."""
    return state_pointer(reg, "", "", target=_LAYOUT)


def describe_regions(session, regions):
    end = 0
    layout = {}
    for name, offset, width in sorted(regions, key=lambda row: row[1]):
        if name in layout or offset < end or width <= 0 or offset + width > session["bytes"]:
            raise ValueError(f"PONG session region overlaps or exceeds its allocation: {name}")
        layout[name] = dict(offset=offset, bytes=width)
        end = offset + width
    return layout, end


def queue_regions(metadata, fifo):
    """Validate fixed owners after the last native Q2 record, separately from heap offsets."""
    from superlamzu.delivery import pong_motion_queue as q2

    policy, link = metadata["policy"], metadata["link_policy"]
    owners = (
        ("policy", policy["state"], policy["state_bytes"]),
        ("session_pointer", MOUSE_SESSION_POINTER, 3),
        ("recipe_generation", metadata["recipe"]["generation"], 4),
        ("motion_owner", q2.Q2_OWNER, 1),
        ("accumulator_owner", q2.ACC_OWNER, 1),
        ("done_fifo", fifo["base"], fifo["bytes"]),
        ("link", link["state_address"], link["state_bytes"]),
        ("radio_shift", MOUSE_RADIO_SHIFT, 4),
        ("relay_stamp", MOUSE_RELAY["cursors"][0], 4),
    )
    limit = MOUSE_QUEUE2 + q2.QUEUE_STRIDE
    regions, _ = describe_regions(
        {"bytes": limit - q2.PADDING},
        ((name, address - q2.PADDING, size) for name, address, size in owners))
    return dict(base=q2.PADDING, end=limit, regions=regions)


def install(builder, *, size=SIZE, on_receive=None, wired_off=None):
    """Allocate from the sensor thread after the first successful dequeue."""
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG session storage requires the PONG Mouse APP")
    if size < SIZE or size & 3 or size >= MOUSE_HEAP[2]:
        raise ValueError("PONG session storage must fit the native heap and word alignment")
    for start, raw in _GUARDS.items():
        if any(builder.image.mem.get(start + i) != byte for i, byte in enumerate(raw)):
            raise ValueError(f"PONG session storage preimage changed at {start:#x}")
    if builder.extension_range is None:
        builder.prepare()
    heap, backing, _ = MOUSE_HEAP
    layout = SimpleNamespace(**(vars(_LAYOUT) | {"SNAPSHOT_STORAGE_BYTES": size}))
    initialize = []
    if wired_off is not None:
        if not 0 <= wired_off < size:
            raise ValueError("wired default exceeds PONG heap")
        initialize = ["movs r1,#1", f"strb r1,[r4,#{wired_off}]"]
    ensure = builder.code("pong_session_ensure", [
        f"ldr r0,={heap:#x}", "ldr r0,[r0]", f"ldr r1,={backing:#x}", "cmp r0,r1",
        "bne.w unavailable", *storage_lines(target=layout, initialize=initialize),
        "unavailable:", "movs r0,#0", "bx lr", ".ltorg",
    ])
    observe = [] if on_receive is None else call(on_receive, target=MOUSE)
    receive = builder.code("pong_session_receive", [
        "push {r4,lr}", *call(MOUSE_SENSOR_RECEIVE, target=MOUSE), "cbnz r0,out",
        "mrs r4,apsr", *call(ensure, target=MOUSE), *observe, "msr apsr_nzcvq,r4", "mov.w r0,#0",
        "out:", "pop {r4,pc}",
    ])
    site = MOUSE_SENSOR_RECEIVE_SITE
    builder.patch(site, MOUSE_SESSION_SITES[site], assemble(f"bl #{receive:#x}", site),
                  "ensure PONG shared state from successful native sensor dequeue")
    builder.session = dict(ensure=ensure, receive=receive, pointer=MOUSE_SESSION_POINTER, bytes=size)
    if wired_off is not None:
        builder.session["wired_off"] = wired_off
    return builder.session


def verify(candidate, original, *, metadata, occupied_prefix=0):
    """Replay native worker initialization, retry and warm rebuild on an exported HEX."""
    from unicorn import UC_HOOK_CODE

    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import _PolicyReplay, replay_layout

    if not __debug__:
        raise RuntimeError("PONG session verification requires Python without -O")
    size = metadata["bytes"]
    if not 0 <= occupied_prefix < size:
        raise ValueError("PONG session verification needs an unclaimed warm sentinel")
    site = MOUSE_SENSOR_RECEIVE_SITE
    ensure, receive = (metadata[name] for name in ("ensure", "receive"))
    if any(entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem
           for entry in (ensure, receive)):
        raise ValueError("PONG session entry is outside the APP tail")
    if (original.get(site, 4) != MOUSE_SESSION_SITES[site] or
            candidate.get(site, 4) != assemble(f"bl #{receive:#x}", site)):
        raise ValueError("PONG session replay requires the recorded sensor queue hook")

    heap, backing, capacity = MOUSE_HEAP
    pointer = MOUSE_SESSION_POINTER
    with Arm(candidate, layout=replay_layout()) as cpu:
        cpu.uc.mem_write(pointer, b"\xff" * 3)
        cpu.run(CLEAR_BSS, count=250000)
        assert cpu.uc.mem_read(pointer, 3) == bytes(3) and not cpu.u32(heap)
        board = _PolicyReplay(cpu)
        board.post_native_mode(1)
        board.consume_sensor()
        assert not board.pending_sensor() and cpu.uc.mem_read(pointer, 3) == bytes(3)

        assert cpu.run(MOUSE_HEAP_INIT) == 0 and cpu.u32(heap) == backing
        fill = cpu.run(MOUSE_ALLOC, 0x1FB0)
        assert backing < fill < backing + capacity
        board.post_native_mode(2)
        board.consume_sensor()
        assert not board.pending_sensor() and cpu.uc.mem_read(pointer, 3) == bytes(3)
        cpu.run(MOUSE_FREE, fill)
        cpu.uc.mem_write(fill, b"\xff" * size)
        cpu.uc.mem_write(pointer - 1, b"\x4d\0\0\xf0\x59")
        snapshots = []
        cpu.add_hook(UC_HOOK_CODE, lambda *_: snapshots.append(bytes(cpu.uc.mem_read(fill, size))),
                     begin=site + 4, end=site + 4)
        board.post_native_mode(3)
        board.consume_sensor()
        initial = bytearray(size)
        if "wired_off" in metadata:
            initial[metadata["wired_off"]] = 1
        assert not board.pending_sensor() and snapshots == [bytes(initial)]
        assert backing < fill <= backing + capacity - size
        expected = b"\x4d" + (fill - 0x23000000 | 0xF00000).to_bytes(3, "little") + b"\x59"
        assert cpu.uc.mem_read(pointer - 1, len(expected)) == expected

        sentinel = b"\xaa" * (size - occupied_prefix)
        cpu.uc.mem_write(fill + occupied_prefix, sentinel)
        cpu.run(MOUSE_QUEUE_REBUILD)
        board.post_native_mode(4)
        board.consume_sensor()
        assert not board.pending_sensor()
        assert cpu.uc.mem_read(pointer - 1, len(expected)) == expected
        assert cpu.uc.mem_read(fill + occupied_prefix, len(sentinel)) == sentinel

    code = candidate.get(ensure, receive - ensure)
    before_publish = ensure + code.index(bytes.fromhex("eff31085"))  # MRS r5, PRIMASK
    with Arm(candidate, layout=replay_layout()) as cpu:
        cpu.run(MOUSE_HEAP_INIT)
        assert cpu.preempt((ensure, ()), (ensure, ()), before_publish)
        published = cpu.reg("r0")
        assert cpu.u32(pointer - 1) >> 8 == published - 0x23000000
        reclaimed = cpu.run(MOUSE_ALLOC, size)
        assert backing < reclaimed < published <= backing + capacity - size
        assert cpu.run(ensure) == published and not cpu.reg("primask") and not cpu.reg("basepri")
    return dict(result="PASS", sensor_events=4, interleaves=1,
                boundary="native sensor queue, allocation and warm queue rebuild")
