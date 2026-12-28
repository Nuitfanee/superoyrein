"""PONG Mouse .11 fragment rotation and native reliable-frame retirement."""

from superlamzu.builds.common import assemble
from superlamzu.delivery.pong_motion_queue import QUEUE_BASE, QUEUE_STRIDE, READ, WRITE, input_busy
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_FRAGMENT_TURN_SITES as SITES, MOUSE_QUEUE2, MOUSE_RADIO_SHIFT, mouse_runtime as runtime,
)


OFFSET, SIZE = 164, 1
FRAME_SITE, REBUILD_SITE = 0x0E088F2C, 0x0E072114
ACK_SITE, DOWNLINK = 0x0E0898CC, 0x0E089906
TX_END = 0x0E0897C6
FAST_GUARD = 0x0E08A6D4
FAST_GUARD_8K = 0x0E08A784
PENDING, ACTIVE, HANDSHAKE = 0x2300CE4B, 0x2300CE4C, 0x2300CE4A
OUTSTANDING, ACTIVE_KIND, ACK_SEEN, MAY_SEND = 0x2300CE4E, 0x2300CE4D, 0x2300CE54, 0x2300CC9C
HOOKS = ((FRAME_SITE, "entry"), (REBUILD_SITE, "rebuild"), (ACK_SITE, "ack"), (TX_END, "tx_end"),
         (FAST_GUARD, "fast_guard"), (FAST_GUARD_8K, "fast_guard_8k"))


def _branch(site, entry):
    if site == REBUILD_SITE:
        return assemble(f"b.w #{entry:#x}", site)
    return absolute_jump(entry, runtime(site), len(SITES[site]))


def validate(image, *, sites=SITES):
    if REBUILD_SITE in sites and MOUSE_RADIO_SHIFT.to_bytes(4, "little") in image.data:
        raise ValueError("native reference to PONG radio padding")
    for address, raw in sites.items():
        if any(image.mem.get(address + offset) != value for offset, value in enumerate(raw)):
            raise ValueError(f"PONG fragment turn preimage changed at {address:#x}")
    # State 4/6 still retries the frozen frame. A native short TX no longer
    # writes that prefix: its output starts in the separate radio DMA buffer.
    for address, data in (
        (0x0E08A0C4, bytes.fromhex("dbb284f8c73094f8c620")),
        (0x0E08A6B4, bytes.fromhex("f0b5544b544c197885b00229")),
    ):
        if image.get(address, len(data)) != data:
            raise ValueError(f"PONG native TX preimage changed at {address:#x}")


def _ack(builder, peer):
    # Native state 6 already checked CRC and the active pipe. Do not mark a
    # reliable report complete until the uplink bit changes, but continue on
    # the independent reverse PID path even while the uplink is frozen.
    return builder.code("pong_fragment_ack", [
        "push {r5,r6,ip,lr}", ".hword 0xf3ef,0x8510", "cpsid i",
        "ldrb.w r3,[r4,#0x186]", "cmp r3,#6", "bne finish",
        "ldrb r2,[r1]", "ldrb.w r0,[r4,#0x147]", "eors r3,r2,r0", "tst r3,#1",
        "bne advanced",
        f"ldr r3,={OUTSTANDING:#x}", "ldrb r3,[r3]", "cmp r3,#5", "beq reverse",
        "cmp r3,#2", "bne advance_state",
        "ldrb.w r3,[r4,#0xc8]", "cmp r3,#2", "bne advance_state",
        "ldrb.w r3,[r4,#0xc6]", "cmp r3,#7", "beq reverse", "cmp r3,#11", "beq reverse",
        "b advance_state",
        "advanced:",
        *([] if peer is None else ["push {r1,r2}", "mov r0,r4", f"bl #{peer:#x}", "pop {r1,r2}"]),
        "eor r2,r2,#1", "strb r2,[r1]",
        f"ldr r2,={OUTSTANDING:#x}", "ldrb r3,[r2]", "cmp r3,#2", "bls retire",
        f"ldr r1,={ACTIVE_KIND:#x}", "movs r3,#0", "strb r3,[r1]",
        "retire:", "movs r3,#0", "strb r3,[r2]", f"ldr r1,={MAY_SEND:#x}", "strb r3,[r1]",
        "advance_state:", f"ldr r3,={ACK_SEEN:#x}", "movs r2,#1", "strb r2,[r3]",
        "movs r3,#8", "strb.w r3,[r4,#0x186]",
        "reverse:", "ldrb.w r0,[r4,#0x146]", "cmp r0,#6", "bne finish",
        ".hword 0xf385,0x8810", "pop.w {r5,r6,ip,lr}",
        f"ldr.w pc,={runtime(DOWNLINK) | 1:#x}", ".ltorg",
        "finish:", ".hword 0xf385,0x8810", "pop.w {r5,r6,ip,lr}",
        f"ldr.w pc,={runtime(0x0E089988) | 1:#x}", ".ltorg",
    ])


def _short_complete(builder):
    # Short packets use the DMA directly, so only restore state ownership.
    # No copy or prefix repair is needed on this native split-buffer layout.
    return builder.code("pong_radio_short_complete", [
        "movs r3,#8", f"ldr r2,={OUTSTANDING:#x}", "ldrb r2,[r2]",
        "cmp r2,#5", "beq retry", "cmp r2,#2", "bne publish",
        "ldrb.w r2,[r4,#0xc8]", "cmp r2,#2", "bne publish",
        "ldrb.w r2,[r4,#0xc6]", "cmp r2,#7", "beq retry", "cmp r2,#11", "bne publish",
        "retry:", "movs r3,#6",
        "publish:", "movs r2,#0", "strb r2,[r1]", "strb.w r3,[r4,#0x186]",
        f"ldr.w pc,={runtime(TX_END + len(SITES[TX_END])) | 1:#x}", ".ltorg",
    ])


def _fast_guard(builder, site, test, capture, defer, suffix="", *, q5_only=False):
    # A short press cannot identify the missing reliable frame to its peer.
    # Keep it on the stock deferred path while the frozen PID is in flight.
    return builder.code("pong_radio_fast_guard" + suffix, [
        f"cmp {test},#0", "bne defer",
        f"ldr {test},={OUTSTANDING:#x}", f"ldrb {test},[{test}]",
        *([] if q5_only else [f"cmp {test},#2", "beq busy"]), f"cmp {test},#5", "beq busy",
        f"movs {test},#0", f"cmp {test},#0", f"ldr.w {capture},[r0,#0x55c]",
        f"ldr.w pc,={runtime(site + len(SITES[site])) | 1:#x}",
        "busy:", f"movs {test},#0", "defer:", f"ldr.w pc,={runtime(defer) | 1:#x}", ".ltorg",
    ])


def install_q5(builder):
    """Keep a Feature reply frozen until the native PID actually advances."""
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG Q5 reply requires the PONG Mouse APP")
    sites = (ACK_SITE, TX_END, FAST_GUARD, FAST_GUARD_8K)
    validate(builder.image, sites={site: SITES[site] for site in sites})
    ack = builder.code("pong_q5_ack", [
        "push {r0,r2,r3,lr}", f"ldr r3,={OUTSTANDING:#x}", "ldrb r3,[r3]", "cmp r3,#5", "bne native",
        "ldrb r2,[r1]", "ldrb.w r0,[r4,#0x147]", "eors r2,r0", "tst r2,#1", "bne native",
        # An unrelated downlink can still arrive while the Q5 PID is frozen.
        "pop.w {r0,r2,r3,lr}", "ldrb.w r0,[r4,#0x146]", "cmp r0,#6", "bne ignore",
        f"ldr.w pc,={runtime(DOWNLINK) | 1:#x}", "ignore:",
        f"ldr.w pc,={runtime(0x0E089988) | 1:#x}",
        "native:", "pop.w {r0,r2,r3,lr}", "movs r2,#1", f"ldr r3,={ACK_SEEN:#x}", "strb r2,[r3]",
        "movs r3,#8", "ldrb r2,[r1]", "strb.w r3,[r4,#0x186]",
        f"ldr.w pc,={runtime(ACK_SITE + len(SITES[ACK_SITE])) | 1:#x}", ".ltorg",
    ])
    complete = builder.code("pong_q5_short_complete", [
        f"ldr r3,={OUTSTANDING:#x}", "ldrb r3,[r3]", "cmp r3,#5",
        "ite eq", "moveq r3,#6", "movne r3,#8", "strb.w r3,[r4,#0x186]",
        "movs r3,#0", "strb r3,[r1]",
        f"ldr.w pc,={runtime(TX_END + len(SITES[TX_END])) | 1:#x}", ".ltorg",
    ])
    entries = (ack, complete,
               _fast_guard(builder, FAST_GUARD, "r7", "ip", 0x0E08A756, q5_only=True),
               _fast_guard(builder, FAST_GUARD_8K, "r6", "r7", 0x0E08A802, "_8k", q5_only=True))
    for site, entry in zip(sites, entries, strict=True):
        builder.patch(site, SITES[site], _branch(site, entry),
                      "retain native PONG Q5 replies until confirmed")
    return dict(ack=ack, tx_end=complete, fast_guard=entries[2], fast_guard_8k=entries[3])


def install(builder, *, on_rebuild=None):
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG fragment rotation requires the PONG Mouse APP")
    if getattr(builder, "session", {}).get("bytes", 0) < OFFSET + SIZE:
        raise ValueError("PONG fragment rotation requires its Mouse session byte")
    if on_rebuild is not None and on_rebuild != builder.symbols.get("pong_wired_phase_retire"):
        raise ValueError("PONG queue rebuild requires the installed wired-phase retire entry")
    validate(builder.image)
    entry = builder.code("pong_fragment_turn", [
        f"ldr r8,={ACTIVE:#x}", "ldrb.w r7,[r8]", "cmp r7,#0", "bne ordinary",
        "cmp r0,#5", "bne fragment", *lookup("r1"), "cbz r1,fragment", f"add.w r1,r1,#{OFFSET}",
        "ldrb r2,[r1]", "cbnz r2,due",
        f"ldr r2,={HANDSHAKE:#x}", "ldrb r2,[r2]", "cbnz r2,fragment",
        *input_busy("r2", "fragment"),
        f"ldr r2,={MOUSE_QUEUE2:#x}", f"ldrb r3,[r2,#{READ}]", f"ldrb r2,[r2,#{WRITE}]",
        "cmp r3,r2", "beq fragment", "movs r3,#1", "strb r3,[r1]",
        "ordinary:", f"ldr.w pc,={runtime(0x0E088F5A) | 1:#x}",
        "due:", "movs r2,#0", "strb r2,[r1]",
        "fragment:", f"ldr.w pc,={runtime(0x0E088F36) | 1:#x}", ".ltorg",
    ])
    retire = [] if on_rebuild is None else [f"bl #{on_rebuild:#x}"]
    rebuild = builder.code("pong_fragment_turn_rebuild", [
        "push {r0,lr}", f"ldr r0,={MOUSE_RADIO_SHIFT:#x}", "movs r1,#0",
        "str r1,[r0]", "str r1,[r0,#4]",
        *lookup("r0"), "cbz r0,native", "movs r1,#0", f"strb r1,[r0,#{OFFSET}]",
        *retire, "native:", "pop.w {r0,lr}", "pop {r4-r7,pc}", ".ltorg",
    ])
    peer = getattr(builder, "sync_peer", {}) or {}
    ack = _ack(builder, peer.get("ack"))
    metadata = dict(entry=entry, rebuild=rebuild, ack=ack, tx_end=_short_complete(builder),
                    fast_guard=_fast_guard(builder, FAST_GUARD, "r7", "ip", 0x0E08A756),
                    fast_guard_8k=_fast_guard(builder, FAST_GUARD_8K, "r6", "r7", 0x0E08A802, "_8k"),
                    queue=5, max_wait=1,
                    state_offset=OFFSET, state_bytes=SIZE)
    for site, key in HOOKS:
        builder.patch(site, SITES[site], _branch(site, metadata[key]),
                      "retain reliable PONG frames and rotate motion against Q5 replies")
    if on_rebuild is not None:
        metadata["wired_retire"] = on_rebuild
    return metadata


def verify_hooks(candidate, original, metadata):
    validate(original)
    for site, name in HOOKS:
        entry = metadata[name]
        if (entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem
                or candidate.get(site, len(SITES[site])) != _branch(site, entry)):
            raise ValueError("PONG fragment verification requires all recorded hooks")
