"""Integrate `.04.00` native target2 and RF IRQs with SUPER Q5 replies."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.radio import receiver_relay
from superlamzu.updates import ota_protocol as ota

from . import receiver_native as n


SET, SEND, GET, DECODE = 0x0E0B219C, 0x0E0B251A, 0x0E0B21CC, 0x0E0C3E30
CURSOR, BUFFER = 0x2300793B, 0x2300793E
READY, OTA, CLOSED = 0x40, 0x80, 0xFF
PATCH_SITES = {
    n.RELAY_HOOK: bytes.fromhex("1a46e078"),
    SET: bytes.fromhex("40220948"),
    SEND: bytes.fromhex("10f0f9f8"),
    GET: bytes.fromhex("0a460149"),
    DECODE: bytes.fromhex("1a4e1b4f42b90129"),
    n.RX_GATE: bytes.fromhex("81ea0302d0075cbf83f0010388f80030"),
    n.RADIO_INIT: bytes.fromhex("08b50020"),
}
_RELAY = dict(
    site=n.RELAY_HOOK, copy=0x0E0B2504, done=0x0E0B253A,
    guards={
        0x0E0B24E8: bytes.fromhex(
            "a378022b27d101f059fe08284ff000031dd11a46e0781a49984210d1"
            "951d2a4621460df1050010f05df8052001a98df8045010f0f9f80128dbd1"),
        0x0E0B2536: bytes.fromhex("a42222703370cde7"),
        n.RADIO_ENQUEUE: bytes.fromhex("5ff800f0c7150023"),
        0x0E0C464C: bytes.fromhex("2de9f043814614460f4685b089b382b3"),
        0x0E0C54A0: bytes.fromhex("2de9f0410646104631b31ab34ff42078"),
    },
)
_GUARDS = {
    **PATCH_SITES,
    0x0E0B2190: bytes.fromhex("0d463378044603f0ff017bb9"),
    0x0E0B21A0: bytes.fromhex("10f021fa2a462146064810f00ffa01233370"),
    0x0E0B21D0: bytes.fromhex("10f0fcb990630023"),
    0x0E0B2512: bytes.fromhex("052001a98df8045010f0f9f80128dbd1002309e0"),
    0x0E0C3D1E: bytes.fromhex("9df811309df81040c3f3c002190903f00703013c023be4b2"),
    0x0E0C3DAA: bytes.fromhex("0120d9e7"),
    0x0E0C3E9C: bytes.fromhex("3b7900233e790023"),
    0x0E0C4F3A: bytes.fromhex("98f8003094f80a11"),
    n.RX_CONTINUE: bytes.fromhex("337858bf012703f1010282ea510248bf0027d20705d4"),
    0x0E0C4F74: bytes.fromhex("4db9327898f8003043ea420384f84a31042384f88931"),
    n.RADIO_INIT + 4: bytes.fromhex("f7f70bfb0120f7f708fbbde808400220f7f703bb"),
}


def _ingest():
    # Admit only the next fragment. The old native report is the request owner.
    # Freeze a complete reply until a new admitted SET or a native RF rebuild.
    return [
        "push {r4-r7,lr}", f"ldr r4,={CURSOR:#x}", "ldrb r5,[r4]",
        "and r7,r5,#0x7f", "cmp r7,#60", "bhi.w reject",
        "subs r2,r1,#1", "cmp r2,#4", "bhi.w reject",
        "ldrb r2,[r0]", "lsrs r3,r2,#4", "subs r3,#1", "add r3,r3,r3,lsl #2",
        "cmp r3,r7", "bne.w reject", "tst r2,#8", "bne last",
        "cmp r1,#5", "bne.w reject", "cmp r7,#60", "beq.w reject",
        "last:", "adds r3,r7,r1", "cmp r3,#64", "bhi.w reject",
        f"ldr r6,={BUFFER:#x}", f"cmp r5,#{OTA}", "blo copy",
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
        f"ldr r2,={n.REPORT:#x}", "ldrb r3,[r2,#5]", "ldrb r2,[r0,#1]", "cmp r2,r3", "bne.w reject",
        "ldrb r2,[r0,#2]", "cmp r2,#0", "bne.w reject",
        "ldrb r2,[r0,#3]", f"cmp r2,#{ota.OP}", "bne.w reject",
        f"ldr r2,={n.REPORT:#x}", "ldrb r3,[r2,#8]", "ldrb r2,[r0,#4]", "cmp r2,r3", "bne.w reject",
        "copy:", "ldrb r2,[r0],#1", "adds r3,r7,r1", "add r7,r6",
        "loop:", "ldrb ip,[r0],#1", "strb ip,[r7],#1", "subs r1,#1", "bne loop",
        "tst r2,#8", "beq partial",
        # Non-SLZ1 native replies retain their original length convention.
        f"ldr r0,={n.REPORT:#x}", "ldrb r1,[r0,#4]", f"cmp r1,#{protocol.GROUP}", "bne publish",
        "ldrb r1,[r0,#5]", f"cmp r1,#{protocol.GET}", "beq slz1",
        f"cmp r1,#{protocol.SET}", "bne publish",
        "slz1:", "cmp r3,#8", "blo reject", "ldrb r2,[r6,#5]", "cmp r1,r2", "bne reject",
        "ldrb r2,[r6,#3]", "adds r2,#6", "cmp r3,r2", "bne reject",
        f"cmp r5,#{OTA}", "blo publish", "ldrb r2,[r6]", "cmp r2,#0xa1", "bne publish",
        "ldrb r2,[r7,#-1]", f"cmp r2,#{ota.MARKER}", "bne reject",
        "publish:", "ldrb r0,[r6,#2]", "cmp r0,#2", "bne reject",
        f"ldr r0,={n.REPORT:#x}", "ldrb r1,[r6,#4]", "ldrb r2,[r0,#4]", "cmp r1,r2", "bne reject",
        "ldrb r1,[r6,#5]", "ldrb r2,[r0,#5]", "cmp r1,r2", "bne reject",
        f"adds r3,#{READY - 1}", "dmb sy", "b store",
        "partial:", f"and r5,r5,#{OTA}", "orrs r3,r5",
        "store:", "strb r3,[r4]", "movs r0,#1", "pop {r4-r7,pc}",
        "reject:", "movs r0,#0", "pop {r4-r7,pc}", ".ltorg",
    ]


def _feature(builder, ingest):
    reset = builder.code("pong_q5_set", [
        f"ldr r0,={CURSOR:#x}", f"movs r2,#{CLOSED}", "strb r2,[r0]",
        "movs r2,#64", f"ldr r0,={n.REPORT:#x}", f"b.w #{SET + 4:#x}", ".ltorg",
    ])
    start = builder.code("pong_q5_send", [
        "movs r2,#0", "ldrb r3,[r4,#4]", f"cmp r3,#{protocol.GROUP}", "bne arm",
        "ldrb r3,[r4,#5]", f"cmp r3,#{protocol.GET}", "beq group",
        f"cmp r3,#{protocol.SET}", "bne arm", "group:", "ldrb r3,[r4,#6]", "cbnz r3,arm",
        "ldrb r3,[r4,#7]", f"cmp r3,#{ota.OP}", "bne arm", f"movs r2,#{OTA}",
        "arm:", "push {r4,lr}", f"ldr r4,={CURSOR:#x}", "strb r2,[r4]", f"bl #{n.RADIO_ENQUEUE:#x}",
        "cmp r0,#1", "beq done", f"movs r2,#{CLOSED}", "strb r2,[r4]", "done:", "pop {r4,pc}", ".ltorg",
    ])
    read = builder.code("pong_q5_get", [
        "push {r4-r6,lr}", "mov r4,r0", "mov r5,r1", "mov r2,r5", f"ldr r1,={n.REPORT:#x}",
        f"bl #{n.COPY:#x}",
        f"ldr r1,={CURSOR:#x}", "ldrb r2,[r1]", f"subs r2,#{READY}", "cmp r2,#63", "bhi done",
        "dmb sy", "adds r2,#1", "cmp r2,r5", "it hi", "movhi r2,r5",
        "mov r0,r4", f"ldr r1,={BUFFER:#x}", f"bl #{n.COPY:#x}",
        "done:", "pop {r4-r6,pc}", ".ltorg",
    ])
    decoder = builder.code("pong_q5_decode", [
        "add.w r0,sp,#17", "mov r1,r4", *n.lock(6), f"bl #{ingest:#x}",
        n.unlock(6), f"ldr.w pc,={n.runtime(0x0E0C3DAA) | 1:#x}", ".ltorg",
    ])
    for site, entry, insn in ((SET, reset, "b.w"), (SEND, start, "bl"), (GET, read, "b.w")):
        builder.patch(site, PATCH_SITES[site], assemble(f"{insn} #{entry:#x}", site),
                      "PONG target2 Feature transaction")
    builder.patch(DECODE, PATCH_SITES[DECODE],
                  absolute_jump(decoder, n.runtime(DECODE), len(PATCH_SITES[DECODE])),
                  "bound and sequence PONG Q5 replies before publication")
    return dict(ingest=ingest, decoder=decoder, start=start, read=read, reset=reset)


def _radio(builder, ingest):
    resume = f"ldr.w pc,={n.runtime(n.RX_CONTINUE) | 1:#x}"
    admit = builder.code("pong_q5_ota_radio", [
        "push {r0,lr}",
        "ldrb.w r0,[r4,#0x10b]", "and r0,r0,#7", "cmp r0,#5", "bne ordinary",
        "ldrb.w r0,[r4,#0x109]", "cmp r0,#2", "bls ordinary",
        f"ldr r0,={CURSOR:#x}", "ldrb r0,[r0]", f"subs r0,#{OTA}", "cmp r0,#60", "bhi ordinary",
        "push.w {r1,r5,ip,lr}", *n.lock(5),
        "ldrb.w r1,[r4,#0x109]", "subs r1,#2", "addw r0,r4,#0x10b", f"bl #{ingest:#x}",
        "cbz r0,consumed", "ldrb.w r3,[r4,#0x10a]", "and r3,r3,#1", "eor r3,r3,#1",
        "strb r3,[r8]", "consumed:", n.unlock(5),
        "pop.w {r1,r5,ip,lr}", "pop.w {r0,lr}",
        # The original continuation derives its stage eligibility from N.
        # Force native ACK bookkeeping without also staging a copy for EGU.
        "movs r0,#1", "lsls r0,#31", resume,
        "ordinary:", "pop.w {r0,lr}",
        # Exactly the native PID instructions displaced by the long jump.
        "eor.w r2,r1,r3", "lsls r0,r2,#31", "itt pl",
        "eorpl.w r3,r3,#1", "strbpl.w r3,[r8]", resume, ".ltorg",
    ])
    init = n.RADIO_INIT
    reset = builder.code("pong_q5_radio_reset", [
        "push {r3,lr}", "push {r1,r2,r4}", *n.lock(4),
        f"ldr r1,={CURSOR:#x}", f"movs r2,#{CLOSED}", "strb r2,[r1]",
        n.unlock(4), "pop.w {r1,r2,r4}", "movs r0,#0", f"b.w #{init + 4:#x}", ".ltorg",
    ])
    gate = n.RX_GATE
    builder.patch(gate, PATCH_SITES[gate], absolute_jump(admit, n.runtime(gate), len(PATCH_SITES[gate])),
                  "PONG op24 Q5 radio admission")
    builder.patch(init, PATCH_SITES[init], assemble(f"b.w #{reset:#x}", init),
                  "PONG op24 Q5 cursor reset")
    return dict(guard=admit, reset=reset)


def install(builder):
    n.guard(builder.image, _GUARDS, "Q5")
    receiver_relay.install(builder, _RELAY)
    ingest = builder.code("pong_q5_ingest", _ingest())
    return (dict(entry=builder.symbols["receiver_slz1_relay"], target=2,
                 max_payload=58, fragment_bytes=4, q5=_feature(builder, ingest)),
            _radio(builder, ingest))
