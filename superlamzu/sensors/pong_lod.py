"""Extend PONG PAW3950 LOD in the native profile and worker paths."""
from dataclasses import dataclass

from superlamzu.builds.common import assemble
from superlamzu.config.protocol import PROFILE_COUNT
from superlamzu.targets.pong_zero import (
    MOUSE_LOD_EVENT_APPLY, MOUSE_LOD_EVENT_QUALITY, MOUSE_LOD_PROFILE_GATE,
    MOUSE_LOD_REJECT, MOUSE_LOD_SITES, MOUSE_LOD_SPI_APPLY, MOUSE_LOD_SPI_SEQUENCE,
)


@dataclass(frozen=True)
class NativeLodLayout:
    profile_gate: int
    reject: int
    event_apply: int
    event_quality: int
    spi_apply: int
    spi_sequence: int
    sites: dict[int, bytes]


NATIVE_LOD_LAYOUT = NativeLodLayout(
    MOUSE_LOD_PROFILE_GATE, MOUSE_LOD_REJECT, MOUSE_LOD_EVENT_APPLY, MOUSE_LOD_EVENT_QUALITY,
    MOUSE_LOD_SPI_APPLY, MOUSE_LOD_SPI_SEQUENCE, MOUSE_LOD_SITES,
)


def install(builder, *, layout=NATIVE_LOD_LAYOUT):
    gate = layout.profile_gate
    builder.patch(gate, layout.sites[gate], assemble([
        # PAW3950 only: r0 already holds the raw byte, r3 the one-based profile.
        "ldrb r2,[r4,#3]", "cmp r2,#2", "bne reject",
        f"cmp r3,#{PROFILE_COUNT}", "bls store",
        "reject:", f"b.w #{layout.reject:#x}", "store:", "nop",
    ], gate), "PONG PAW3950 LOD profile byte")

    decode = builder.code("pong_lod_decode", [
        "push {r4,lr}", "uxtb r4,r0",
        "cmp r4,#1", "it eq", "moveq r4,#0x85",
        "cmp r4,#2", "it eq", "moveq r4,#0x8f",
        "cmp r4,#0x87", "it eq", "moveq r4,#0",
        f"b.w #{layout.spi_sequence:#x}",
    ])
    builder.branch(layout.spi_apply, decode, "PONG LOD code to native SPI sequence")

    # Event 5 has stored the native LOD choice. Use the same writer as the
    # quality probes, then resume the native quality logic.
    event = layout.event_apply
    builder.patch(event, layout.sites[event], assemble([
        "mov r0,r3", f"bl #{layout.spi_apply:#x}", f"b #{layout.event_quality:#x}",
    ], event), "PONG LOD event uses the shared native writer")
    return dict(group=1, native_set=0x08, native_get=0x88, persistence="native-profile",
                event=5, bank=0x18, register=0x7A, decode=decode)
