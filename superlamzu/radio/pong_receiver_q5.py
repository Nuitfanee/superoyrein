"""PONG target2 reply admission, using the native type-5 cursor and buffer."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.targets.pong_zero import RECEIVER_Q5_SITES as SITES, RECEIVER_STAGING_SITES
from superlamzu.updates import ota_protocol as ota

from . import pong_receiver_native as native
from .pong_receiver_queues import lock, unlock

SET, SEND, GET, DECODE = 0x0E0B2340, 0x0E0B2730, 0x0E0B23D2, 0x0E0C48A0
CURSOR, BUFFER, REPORT = 0x230083FB, 0x230083FC, native.REPORT
_DECODE_RETURN = 0x0E0C47D2
# Partial: bytes used (0..60), with bit 7 for op24. Complete: bit 6
# plus length minus one. A complete buffer is immutable until the next SET.
READY, OTA, CLOSED = 0x40, 0x80, 0xFF
_GUARDS = {
    **SITES,
    0x0E0B2338: bytes.fromhex("03f0ff088bb91b4b"),
    0x0E0B2344: bytes.fromhex("414610f0a9f822463146"),
    0x0E0B2728: bytes.fromhex("052001a98df80440"),
    0x0E0B2734: bytes.fromhex("01280ed0a4232b700be0013c"),
    0x0E0B23C4: bytes.fromhex("1288bff36f8f402928bf40220349"),
    _DECODE_RETURN: bytes.fromhex("30460ab0bde8f087"),
    0x0E0C48AC: bytes.fromhex("08bf39700021042a"),
    0x0E0B22C0: bytes.fromhex("70b504460d46eff311866023"),
    native.RX_POP: bytes.fromhex("70b5024600f080fe48b352b3174b1b79"),
    native.RX_CHECK_QUEUE: bytes.fromhex("0b4a12f8013bd2e88f2f9b1a03f0ff03202b"),
    native.RX_ACK_ONLY: bytes.fromhex("0026dff8589294f80a1199f80020"),
}


def native_guards(image):
    native.guard(image, _GUARDS, "Q5 reply")


def _ingest():
    # r0 = fragment (tag followed by 1..5 bytes), r1 = payload count.
    # Never touch the previous prefix on rejection: an unacknowledged
    # fragment can still be retransmitted. No copy of a full report in IRQ.
    return [
        "push {r4-r7,lr}", f"ldr r4,={CURSOR:#x}", "ldrb r5,[r4]",
        "and r7,r5,#0x7f", "cmp r7,#60", "bhi.w reject",
        "subs r2,r1,#1", "cmp r2,#4", "bhi.w reject",
        "ldrb r2,[r0]", "lsrs r3,r2,#4", "subs r3,#1", "add r3,r3,r3,lsl #2",
        "cmp r3,r7", "bne.w reject", "tst r2,#8", "bne last",
        "cmp r1,#5", "bne.w reject", "cmp r7,#60", "beq.w reject",
        "last:", "adds r3,r7,r1", "cmp r3,#64", "bhi.w reject",
        f"ldr r6,={BUFFER:#x}", f"cmp r5,#{OTA}", "blo copy",
        # The first fragment holds the envelope; the second identifies
        # the operation. Do not bind an old ARM reply to a new ENTER.
        "cmp r7,#0", "bne second", "cmp r1,#5", "bne.w reject",
        "ldrb r3,[r0,#1]", "cmp r3,#0xa1", "blo.w reject", "cmp r3,#0xa4", "bhi.w reject",
        "ldrb r3,[r0,#2]", "cmp r3,#0", "bne.w reject",
        "ldrb r3,[r0,#3]", "cmp r3,#2", "bne.w reject",
        "ldrb r3,[r0,#5]", f"cmp r3,#{protocol.GROUP}", "bne.w reject",
        "ldrb r3,[r0,#4]", "cmp r3,#3", "blo.w reject", "cmp r3,#58", "bhi.w reject",
        "tst r2,#8", "bne.w reject",
        "ldrb r2,[r0,#1]", "cmp r2,#0xa1", "bne copy",
        f"cmp r3,#{ota.MOUSE_REPLY_BYTES}", "bne.w reject", "b copy",
        "second:", "ldrb r2,[r6,#3]", "adds r2,#6", "cmp r3,r2", "bhi.w reject",
        "ldrb r2,[r0]", "beq check_last", "tst r2,#8", "bne.w reject", "b check_action",
        "check_last:", "tst r2,#8", "beq.w reject",
        "check_action:", "cmp r7,#5", "bne copy", "cmp r1,#4", "blo.w reject",
        f"ldr r2,={native.SHADOW:#x}", "ldrb r3,[r2,#5]", "ldrb r2,[r0,#1]", "cmp r2,r3", "bne.w reject",
        "ldrb r2,[r0,#2]", "cmp r2,#0", "bne.w reject",
        "ldrb r2,[r0,#3]", f"cmp r2,#{ota.OP}", "bne.w reject",
        f"ldr r2,={native.SHADOW:#x}", "ldrb r3,[r2,#8]", "ldrb r2,[r0,#4]", "cmp r2,r3", "bne.w reject",
        "copy:", "ldrb r2,[r0],#1", "adds r3,r7,r1", "add r7,r6",
        "loop:", "ldrb ip,[r0],#1", "strb ip,[r7],#1", "subs r1,#1", "bne loop",
        "tst r2,#8", "beq partial",
        # Non-SLZ1 factory commands have their own length conventions.
        f"ldr r0,={native.SHADOW:#x}", "ldrb r1,[r0,#4]", f"cmp r1,#{protocol.GROUP}", "bne publish",
        "ldrb r1,[r0,#5]", f"cmp r1,#{protocol.GET}", "beq slz1",
        f"cmp r1,#{protocol.SET}", "bne publish",
        "slz1:", "cmp r3,#8", "blo reject", "ldrb r2,[r6,#5]", "cmp r1,r2", "bne reject",
        "ldrb r2,[r6,#3]", "adds r2,#6", "cmp r3,r2", "bne reject",
        f"cmp r5,#{OTA}", "blo publish", "ldrb r2,[r6]", "cmp r2,#0xa1", "bne publish",
        "ldrb r2,[r7,#-1]", f"cmp r2,#{ota.MARKER}", "bne reject",
        # Match the active target2 request, as the .11 native publisher does.
        "publish:", "ldrb r0,[r6,#2]", "cmp r0,#2", "bne reject",
        f"ldr r0,={native.SHADOW:#x}", "ldrb r1,[r6,#4]", "ldrb r2,[r0,#4]", "cmp r1,r2", "bne reject",
        "ldrb r1,[r6,#5]", "ldrb r2,[r0,#5]", "cmp r1,r2", "bne reject",
        f"adds r3,#{READY - 1}", "dmb sy", "b store",
        "partial:", f"and r5,r5,#{OTA}", "orrs r3,r5",
        "store:", "strb r3,[r4]", "movs r0,#1", "pop {r4-r7,pc}",
        "reject:", "movs r0,#0", "pop {r4-r7,pc}", ".ltorg",
    ]


def install(builder):
    ingest = builder.code("pong_q5_ingest", _ingest())
    reset = builder.code("pong_q5_set", [
        f"ldr r0,={CURSOR:#x}", f"movs r2,#{CLOSED}", "strb r2,[r0]",
        "movs r2,#64", "mov r0,r3", f"b.w #{SET + 4:#x}", ".ltorg",
    ])
    start = builder.code("pong_q5_send", [
        "push {r4-r6,lr}", f"ldr r6,={native.SHADOW:#x}",
        "movs r2,#0", "ldrb r3,[r6,#4]", f"cmp r3,#{protocol.GROUP}", "bne arm",
        "ldrb r3,[r6,#5]", f"cmp r3,#{protocol.GET}", "beq group",
        f"cmp r3,#{protocol.SET}", "bne arm", "group:", "ldrb r3,[r6,#6]", "cbnz r3,arm",
        "ldrb r3,[r6,#7]", f"cmp r3,#{ota.OP}", "bne arm", f"movs r2,#{OTA}",
        "arm:", f"ldr r4,={CURSOR:#x}", "strb r2,[r4]", f"bl #{native.RADIO_ENQUEUE:#x}",
        "cmp r0,#1", "beq done", f"movs r2,#{CLOSED}", "strb r2,[r4]", "done:", "pop {r4-r6,pc}", ".ltorg",
    ])
    read = builder.code("pong_q5_get", [
        # Preserve the caller's BASEPRI scope, requested length and native tail.
        "push {r4-r6,lr}", "mov r4,r0", "mov r5,r2", f"bl #{native.COPY:#x}",
        f"ldr r1,={CURSOR:#x}", "ldrb r2,[r1]", f"subs r2,#{READY}", "cmp r2,#63", "bhi done",
        "dmb sy", "adds r2,#1", "cmp r2,r5", "it hi", "movhi r2,r5",
        "mov r0,r4", f"ldr r1,={BUFFER:#x}", f"bl #{native.COPY:#x}",
        "done:", "pop {r4-r6,pc}", ".ltorg",
    ])
    decoder = builder.code("pong_q5_decode", [
        "add.w r0,sp,#17", "mov r1,r4", *lock(5), f"bl #{ingest:#x}",
        unlock(5), f"ldr.w pc,={native.receiver_runtime(_DECODE_RETURN) | 1:#x}", ".ltorg",
    ])
    for site, entry, insn in ((SET, reset, "b.w"), (SEND, start, "bl"), (GET, read, "bl")):
        builder.patch(site, SITES[site], assemble(f"{insn} #{entry:#x}", site), "PONG Q5 Feature transaction")
    veneer = assemble(["ldr.w pc,[pc,#0]", f".word {decoder | 1:#x}"], native.receiver_runtime(DECODE))
    builder.patch(DECODE, SITES[DECODE], veneer, "bound and sequence PONG Q5 replies before publication")
    return dict(ingest=ingest, decoder=decoder, start=start, read=read, reset=reset)


def radio_gate(ingest, fallback, resume):
    # op24 only. A valid next fragment is stronger evidence than a one-bit
    # PID after idle traffic. A repeated fragment cannot advance the cursor.
    # Resume at the native r6=0 path so independent downlink ACKs retire
    # normally and this fragment does not enter the asynchronous RX ring.
    return [
        "push {r0,lr}",
        "ldrb.w r0,[r4,#0x10b]", "and r0,r0,#7", "cmp r0,#5", "bne ordinary",
        "ldrb.w r0,[r4,#0x109]", "cmp r0,#2", "bls ordinary",
        f"ldr r0,={CURSOR:#x}", "ldrb r0,[r0]", f"subs r0,#{OTA}", "cmp r0,#60", "bhi ordinary",
        "push.w {r3,r5,ip,lr}", *lock(5),
        "ldrb.w r1,[r4,#0x109]", "subs r1,#2", "addw r0,r4,#0x10b", f"bl #{ingest:#x}",
        "cbz r0,consumed", "ldrb.w r3,[r4,#0x10a]", "and r3,r3,#1",
        "eor r3,r3,#1", "strb r3,[r8]",
        "consumed:", unlock(5), "pop.w {r3,r5,ip,lr}", "pop.w {r0,lr}",
        f"ldr.w pc,={resume | 1:#x}",
        "ordinary:", "pop.w {r0,lr}", f"b.w #{fallback:#x}", ".ltorg",
    ]


def install_radio(builder, *, ingest):
    """Admit op24 replies without changing the native ordinary-report path."""
    gate, init = native.RX_GATE, native.RADIO_INIT
    sites = {address: RECEIVER_STAGING_SITES[address] for address in (gate, init)}
    native.guard(builder.image, sites | {
        init + 4: bytes.fromhex("f7f71cfc0120f7f719fcbde808400220f7f714bc"),
    }, "Q5 radio")
    if ingest not in builder.symbols.values():
        raise ValueError("PONG Q5 ingest must be emitted by this Builder")
    ram = native.receiver_runtime
    fallback = builder.code("pong_q5_native_radio", [
        "ldrb.w r3,[r4,#0x10a]", "ldrb.w r2,[r8]", "and r3,r3,#1", "cmp r2,r3",
        "beq accepted", f"ldr.w pc,={ram(native.RX_ACK_ONLY) | 1:#x}",
        "accepted:", f"ldr.w pc,={ram(native.RX_CHECK_QUEUE) | 1:#x}", ".ltorg",
    ])
    guard = builder.code("pong_q5_ota_radio", radio_gate(ingest, fallback, ram(native.RX_ACK_ONLY)))
    reset = builder.code("pong_q5_radio_reset", [
        "push {r3,lr}", "push {r1,r2,r4}", *lock(4),
        f"ldr r1,={CURSOR:#x}", f"movs r2,#{CLOSED}", "strb r2,[r1]",
        unlock(4), "pop.w {r1,r2,r4}", "movs r0,#0", f"b.w #{init + 4:#x}", ".ltorg",
    ])
    builder.patch(gate, sites[gate], absolute_jump(guard, ram(gate), len(sites[gate])),
                  "PONG op24 Q5 radio admission")
    builder.patch(init, sites[init], assemble(f"b.w #{reset:#x}", init),
                  "PONG op24 Q5 cursor reset")
    return dict(guard=guard, fallback=fallback, reset=reset)
