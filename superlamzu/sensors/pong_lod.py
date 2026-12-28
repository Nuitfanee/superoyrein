"""Extend PONG PAW3950 LOD in the native profile and worker paths."""
from superlamzu.builds.common import assemble
from superlamzu.config.protocol import PROFILE_COUNT
from superlamzu.targets.pong_zero import (
    MOUSE_LOD_EVENT_APPLY, MOUSE_LOD_EVENT_QUALITY, MOUSE_LOD_PROFILE_GATE,
    MOUSE_LOD_REJECT, MOUSE_LOD_SITES, MOUSE_LOD_SPI_APPLY, MOUSE_LOD_SPI_SEQUENCE,
)


def install(builder):
    gate = MOUSE_LOD_PROFILE_GATE
    builder.patch(gate, MOUSE_LOD_SITES[gate], assemble([
        # PAW3950 only: r0 already holds the raw byte, r3 the one-based profile.
        "ldrb r2,[r4,#3]", "cmp r2,#2", "bne reject",
        f"cmp r3,#{PROFILE_COUNT}", "bls store",
        "reject:", f"b.w #{MOUSE_LOD_REJECT:#x}", "store:", "nop",
    ], gate), "PONG PAW3950 LOD profile byte")

    decode = builder.code("pong_lod_decode", [
        "push {r4,lr}", "uxtb r4,r0",
        "cmp r4,#1", "it eq", "moveq r4,#0x85",
        "cmp r4,#2", "it eq", "moveq r4,#0x8f",
        "cmp r4,#0x87", "it eq", "moveq r4,#0",
        f"b.w #{MOUSE_LOD_SPI_SEQUENCE:#x}",
    ])
    builder.branch(MOUSE_LOD_SPI_APPLY, decode, "PONG LOD code to native SPI sequence")

    # Event 5 has stored the choice via r4. Use the same writer as the
    # quality probes, then resume the native quality logic with r4 intact.
    event = MOUSE_LOD_EVENT_APPLY
    builder.patch(event, MOUSE_LOD_SITES[event], assemble([
        "mov r0,r3", f"bl #{MOUSE_LOD_SPI_APPLY:#x}", f"b #{MOUSE_LOD_EVENT_QUALITY:#x}",
    ], event), "PONG LOD event uses the shared native writer")
    return dict(group=1, native_set=0x08, native_get=0x88, persistence="native-profile",
                event=5, bank=0x18, register=0x7A, decode=decode)
