"""Reserve downstream motion capacity before the native .11 receive PID advances."""

from struct import pack

from superlamzu.builds.common import assemble
from superlamzu.platforms.thumb import absolute_jump, call
from superlamzu.targets.pong_zero import RECEIVER_CPURAD, RECEIVER_STAGING_SITES as PATCH_SITES

from . import pong_receiver_native as native, pong_receiver_q5 as q5
from .pong_receiver_queues import guard_padding, lock, unlock

GATE, RF_INIT = native.RX_GATE, native.RADIO_INIT
STAGE, RF_RING = native.RX_RING, native.RADIO_QUEUE1 - 640
# Native RF Q2 has 12 + 25 * 25 bytes of metadata and slots in a 640 B stride.
LAST_KEYS, PREVIEW, WAITING_PID = range(RF_RING + 3 * 640 - 3, RF_RING + 3 * 640)
WAITING, WAKE_PENDING = 1, 2
_BODY = {
    native.USB_RING_INIT: bytes.fromhex("40f2752300215843034a13181154192259709a70da707047"),
    native.RADIO_QUEUE_INIT: bytes.fromhex(
        "4ff420734ff480715843054b195041f61911c2180c30184491809060704700bfc8640023"),
    0x0E0B3DB2: bytes.fromhex("154b4363"),
    0x0E0B4312: bytes.fromhex("224618685968083303c2ab421446f7d1"),
    RF_INIT + 4: bytes.fromhex("f7f71cfc0120f7f719fcbde808400220f7f714bc"),
    0x0E0C47B4: bytes.fromhex("012c10d10023cdf8093003939df8123002a803f01f038df80830"),
    0x0E0C47DA: bytes.fromhex("052c01d0092cf7d100239df81220adf80e3002f01f038df80830"),
    0x0E0C3F44: bytes.fromhex("014608b50e4802f0e7f818b1bde8084002f01ab90b4b08220120"),
    0x0E0C4D6C: bytes.fromhex("0122014b1a60704700500253"),
    0x0E0C4D8C: bytes.fromhex("0022c3f800212c4b5b6b6bb198470128"),
    0x0E0C5B16: bytes.fromhex("0026dff85892"),
    0x0E0C5BA4: bytes.fromhex("7948054615f8011bd5e88f5f491b01f0ff01202917d00b260578013b"),
    0x0E0C5BE0: bytes.fromhex("0135c0e88f5ffff7c1f86a4b1b78"),
    0x0E0C5DD6: bytes.fromhex("98f80030012683f0010388f8003098e6"),
    native.USB_WAKE_REQUEST: bytes.fromhex("08b50a480af065ff70b10122084bd3e8ef1f002903d1c3e8e02f"),
}
ram = native.receiver_runtime


def native_guards(image):
    native.guard(image, _BODY | PATCH_SITES, "RF receive staging")
    guard_padding(image, range(LAST_KEYS, WAITING_PID + 1), "unconfirmed RF report")


def hook_bytes(entries):
    return {
        native.RX_EGU_DECODE_CB: pack("<I", entries["wake_decoder"] | 1),
        GATE: absolute_jump(entries["guard"], ram(GATE), len(PATCH_SITES[GATE])),
        RF_INIT: assemble(f"b.w #{entries['warm_reset']:#x}", RF_INIT),
    }


def _credit(full, blocked):
    # Up to two motion reports per RF record, including the decoder's one
    # already-popped record. Reserve two for the current frame as well.
    # The compact USB ring has one permanently unused slot.
    return [
        f"ldr r0,={native.USB_BLOCKED:#x}", "ldr r0,[r0]", "cmp r0,#0", f"bne.w {blocked}",
        f"ldr r0,={native.USB_MOTION_RING:#x}", "ldrh r1,[r0,#2]", "movw r2,#0x1919",
        "cmp r1,r2", f"bne.w {full}", "ldrb r1,[r0]", "ldrb r2,[r0,#1]", "subs r1,r1,r2",
        "it mi", "addmi r1,#25",
        f"ldr r0,={native.RX_RING:#x}", "ldrb r2,[r0,#1]", "ldrb r0,[r0]", "subs r0,r0,r2", "uxtb r0,r0",
        "add.w r1,r1,r0,lsl #1", "cmp r1,#20", f"bhi.w {full}",
    ]


def _admit():
    return [
        "ldrb.w r3,[r4,#0x10a]", "and r3,r3,#1",
        "ldrb.w r2,[r8]", "cmp r2,r3", "bne ack",
        "ldrb.w r0,[r4,#0x10b]", "and r0,r0,#7", "cmp r0,#2", "bne native_room",
        *_credit("full", "blocked"), "ldrb.w r0,[r4,#0x109]", "cmp r0,#3", "beq short",
        "cmp r0,#7", "beq report", "cmp r0,#11", "bne ack",
        # The reliable report is authoritative, including a release
        # immediately after a short press has already been enqueued.
        "report:", f"ldr r0,={PREVIEW:#x}", "ldrb.w r1,[r4,#0x10c]",
        "and r1,r1,#31", "strb r1,[r0,#-1]",
        "movs r2,#0", "strb r2,[r0]", "strb r2,[r0,#1]", "b native_room",
        "short:", "cmp r5,#0", "beq native_room", f"ldr r0,={WAITING_PID:#x}", "ldrb r0,[r0]",
        "cbnz r0,ack",
        # Append a new press after any earlier record, even when the
        # decoder has already popped it. The short frame cannot spend PID.
        f"ldr r0,={LAST_KEYS:#x}", "ldrb r2,[r0]", "ldrb.w r1,[r4,#0x10c]",
        "ldrb r3,[r0,#1]", "orrs r2,r3", "and r1,#31", "bics r3,r1,r2", "beq ack",
        "orrs r1,r2", "ldrb r2,[r0,#1]", "orrs r3,r2", "strb r3,[r0,#1]",
        "strb.w r1,[r4,#0x10c]", "movs r6,#1", f"ldr.w pc,={ram(native.RX_ACK_ONLY+2) | 1:#x}",
        "blocked:", "ldrb.w r0,[r4,#0x109]", "cmp r0,#3", "beq wake",
        "cmp r0,#7", "beq wake", "cmp r0,#11", "bne ack",
        "wake:", f"ldr r0,={native.USB_APP_STATE:#x}", "ldrb r0,[r0]", "cmp r0,#3", "bne full",
        f"ldr r0,={native.USB_WAKE_LATCH:#x}", "ldr r0,[r0]", "cmp r0,#0", "bne full",
        # Ask the native decoder IRQ to wake USB without admitting the report
        # or advancing the reliable PID while the downstream queue is blocked.
        f"ldr r0,={WAITING_PID:#x}", "ldrb r2,[r0]", f"tst r2,#{WAKE_PENDING}", "bne ack",
        f"movs r2,#{WAITING | WAKE_PENDING}", "strb r2,[r0]", "dmb sy",
        f"ldr r0,={native.RX_EGU_TASK:#x}", "movs r2,#1", "str r2,[r0]", "b ack",
        "full:", f"ldr r0,={WAITING_PID:#x}", "ldrb r2,[r0]", f"orr r2,#{WAITING}", "strb r2,[r0]",
        "ack:", f"ldr.w pc,={ram(native.RX_ACK_ONLY) | 1:#x}",
        "native_room:", f"ldr.w pc,={ram(native.RX_CHECK_QUEUE) | 1:#x}", ".ltorg",
    ]


def _wake_decoder():
    return [
        f"ldr r1,={WAITING_PID:#x}", "ldrb r2,[r1]", f"tst r2,#{WAKE_PENDING}", "beq decode",
        "push {r0,r4,r5,lr}", *lock(4), "movs r5,#0",
        "ldrb r2,[r1]", f"tst r2,#{WAKE_PENDING}", "beq consumed",
        f"bic r2,#{WAKE_PENDING}", "strb r2,[r1]",
        f"ldr r1,={native.USB_APP_STATE:#x}", "ldrb r5,[r1]",
        "consumed:", unlock(4), "cmp r5,#3", "bne finish",
        *call(native.USB_WAKE_REQUEST, target=RECEIVER_CPURAD),
        "finish:", "pop.w {r0,r4,r5,lr}",
        "decode:", f"ldr.w pc,={ram(native.RX_DECODER) | 1:#x}", ".ltorg",
    ]


def install(builder):
    if (builder.target.model, builder.target.role) != (RECEIVER_CPURAD.model, RECEIVER_CPURAD.role):
        raise ValueError("PONG RF staging requires the CPURAD role")
    native_guards(builder.image)
    if builder.extension_range is None:
        builder.prepare()
    admission = builder.code("pong_receiver_admit", _admit())
    ingest = builder.symbols.get("pong_q5_ingest")
    guard = admission if ingest is None else builder.code(
        "pong_q5_admit", q5.radio_gate(ingest, admission, ram(native.RX_ACK_ONLY)))
    epoch = getattr(builder, "pong_usb_epoch", None)
    reset = builder.code("pong_receiver_rf_warm_reset", [
        "push {r4,lr}", *lock(4),
        f"ldr r1,={native.RX_RING:#x}", "ldrb r2,[r1]", "strb r2,[r1,#1]",
        *([] if epoch is None else [f"ldr r1,={epoch:#x}", "ldr r2,[r1]", "adds r2,#1", "str r2,[r1]"]),
        f"ldr r1,={LAST_KEYS:#x}", "movs r2,#0", "strb r2,[r1]", "strb r2,[r1,#1]", "strb r2,[r1,#2]",
        *([] if ingest is None else [f"ldr r1,={q5.CURSOR:#x}", f"movs r2,#{q5.CLOSED}", "strb r2,[r1]"]),
        "bl rebuild", "dmb sy", unlock(4), "pop {r4,pc}",
        "rebuild:", "push {r3,lr}", "movs r0,#0", f"b.w #{RF_INIT+4:#x}", ".ltorg",
    ])
    entries = dict(stage=STAGE, ring=RF_RING, guard=guard, warm_reset=reset,
                   wake_decoder=builder.code("pong_receiver_rf_wake_decoder", _wake_decoder()),
                   usb_ring=native.USB_MOTION_RING, rx_depth=native.RX_DEPTH)
    for address, raw in hook_bytes(entries).items():
        builder.patch(address, PATCH_SITES[address], raw, "PONG CPURAD motion admission before RX PID commit")
    return entries
