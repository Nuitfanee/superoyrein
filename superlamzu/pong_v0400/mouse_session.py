"""Allocate the .04.00 PONG session through its native PAW thread and heap."""

from types import SimpleNamespace

from superlamzu.builds.common import assemble
from superlamzu.platforms.state import state_pointer, storage_lines
from superlamzu.platforms.thumb import call

from . import mouse_native as n


SIZE = 32
_LAYOUT = SimpleNamespace(BASE=n.target.MOUSE.BASE, SPAN=n.target.MOUSE.SPAN, RADIO_QUEUE2=n.QUEUE2,
                          SNAPSHOT_POINTER=n.SESSION_POINTER, ADV_RAM=n.SESSION_POINTER + 3,
                          SNAPSHOT_STORAGE_BYTES=SIZE, NATIVE_ALLOC=n.ALLOC, NATIVE_FREE=n.FREE)
_GUARDS = {
    **n.SESSION_SITES,
    n.ALLOC: bytes.fromhex("02460021014b024807f069b8e1df070e245a0023"),
    n.FREE: bytes.fromhex("20b1011f50f8040cfff737bb7047"),
    n.HEAP_INIT: bytes.fromhex("38b5064c064dac4201d3002038bd2046d4e9011207f070ff1434f4e7245a0023"),
    0x0E08BB70: bytes.fromhex("0000000060860123002000000000000000000000"),
    n.CLEAR_BSS: bytes.fromhex("08b50548054a0021121a07f0e9ffbde8"),
    0x0E072200: bytes.fromhex("30b54ff49574012104fb00f5"),
    n.QUEUE_REBUILD: bytes.fromhex("10b50024e0b20134f4f73dfa072cf9d1"),
    0x0E07CE90: bytes.fromhex("2de9f047b34fb44d86b040f63542002369463846"),
    0x0E07C970: bytes.fromhex("91ce070e"),
}


def lookup(reg):
    return state_pointer(reg, "", "", target=_LAYOUT)


def install(builder):
    for address, expected in _GUARDS.items():
        if builder.image.get(address, len(expected)) != expected:
            raise ValueError(f"PONG .04.00 session anchor mismatch at {address:#x}")
    heap, backing, _ = n.HEAP
    ensure = builder.code("pong_session_ensure", [
        f"ldr r0,={heap:#x}", "ldr r0,[r0]", f"ldr r1,={backing:#x}", "cmp r0,r1",
        "bne.w unavailable", *storage_lines(target=_LAYOUT),
        "unavailable:", "movs r0,#0", "bx lr", ".ltorg",
    ])
    receive = builder.code("pong_session_receive", [
        "push {r4,lr}", *call(n.SENSOR_RECEIVE, target=builder.target), "cbnz r0,out",
        "mrs r4,apsr", *call(ensure, target=builder.target), "msr apsr_nzcvq,r4", "mov.w r0,#0",
        "out:", "pop {r4,pc}",
    ])
    site = n.SENSOR_RECEIVE_SITE
    builder.patch(site, n.SESSION_SITES[site], assemble(f"bl #{receive:#x}", site),
                  "ensure the shared session after a successful native sensor dequeue")
    builder.session = dict(ensure=ensure, receive=receive, pointer=n.SESSION_POINTER, bytes=SIZE)
    return builder.session
