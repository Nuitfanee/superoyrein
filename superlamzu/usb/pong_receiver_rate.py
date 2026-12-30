"""Keep the .04.11 CPURAD USB pacer in step with the negotiated RF link."""

from superlamzu.builds.common import assemble
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio.pong_receiver_queues import guard_padding, lock, unlock
from superlamzu.targets.pong_zero import RECEIVER_CPURAD, RECEIVER_USB_RATE_SITES as SITES

from .pong_receiver_delivery import BUFFER, BUSY, USB_DONE, USB_WAKE
from . import pong_receiver_pacer as pacer

RF_RATE = 0x23008633
USB_DIVIDER, USB_RATE = 0x23003AAC, 0x23003AAD
SYNC = 0x0E0B3C9C
SUSPEND, CONFIGURE_BUSY, COMPLETE, WATCHDOG = 0x0E0B1CF8, 0x0E0B2C8E, 0x0E0C2D58, 0x0E0C3D08
CONFIGURE, UNBLOCKED, LINK_MESSAGE = 0x0E0B2CA8, 0x0E0B2CB8, 0x0E0C4132
LINK_BLOCKED, QUEUE_PUT = 0x0E0B3C50, 0x0E0C610C
_SOF_CONFIG, _TIMER_CONFIG = pacer.SOF_CONFIG, pacer.TIMER_CONFIG
_SET_RATE, _APP_QUEUE = 0x0E0C3AE0, 0x23004C24
_PACE_CYCLE, _PACE_IDLE, _RATE_WAKE = pacer.PACE_CYCLE, 0x230074F2, 0x0E0C3B24
_PENDING_POP, _CONTROL_BUSY, _CLEAR_WORD = 0x23007520, 0x23006278, 0x0E0BCC20
_HID_POOL, _REQUEST_COUNT, _REQUEST_STRIDE = 0x23019994, 10, 36
_RATE_TABLE = 0x0E0C65A0
# Slots 11 and 15 have 16 payload bytes at +6 and four cold-zeroed
# trailing bytes untouched by the native records and warm init. The
# separate compact Q1 experiment owns the same slots and patch sites.
_HANDOFF = native.USB_MOTION_RING + 25 * 11 + 22
_EPOCHS = native.USB_MOTION_RING + 25 * 15 + 22
_PENDING, _LATEST = 0, 1
_ISSUED, _APPLIED = 0, 2
# Native fixed-size app records have 16 payload bytes and 2 unused tail bytes.
_TAG = 18
_RECOVERED_LINK = 1
ram = native.receiver_runtime


def _current_rate(builder):
    return builder.code("pong_receiver_current_rf_rate", [
        f"ldr r1,={native.RADIO_STATE:#x}", "ldr r2,[r1]", "cbz r2,invalid",
        "ldrb r2,[r1,#4]", "cmp r2,#1", "bne invalid",
        f"ldr r1,={RF_RATE:#x}", "ldrb r0,[r1]", "cbz r0,invalid",
        "subs r1,r0,#1", "tst r0,r1", "bne invalid", "bx lr",
        "invalid:", "movs r0,#0", "bx lr", ".ltorg",
    ])


def _keep_ep81_claim(builder):
    # HID keeps its request allocated from submission through the class
    # completion, including the gaps between queues. 8K also owns the Q1 head.
    return builder.code("pong_receiver_usb_keep_ep81_claim", [
        "push {r4,lr}", *lock(4), f"ldr r0,={_HID_POOL:#x}", f"movs r2,#{_REQUEST_COUNT}",
        f"ldr r3,={BUFFER:#x}",
        "scan:", "ldrb r1,[r0,#8]", "cbz r1,next",
        "ldrb r1,[r0,#24]", "cmp r1,#0x81", "bne next",
        "ldr r1,[r0,#20]", "cmp r1,r3", "beq owned",
        "next:", f"adds r0,#{_REQUEST_STRIDE}", "subs r2,#1", "bne scan",
        "movs r1,#0", f"ldr r0,={_PENDING_POP:#x}", "strb r1,[r0]", "b apply",
        "owned:", "movs r1,#1",
        "apply:", f"ldr r0,={BUSY:#x}", "str r1,[r0]", unlock(4), "pop {r4,pc}", ".ltorg",
    ])


def _kick_fast_queue(builder):
    # The 8K path does not get another paced timer wake if a pre-resume
    # signal was already consumed. Recheck Q1 after publishing USB state 2.
    return builder.code("pong_receiver_usb_kick_fast_queue", [
        f"ldr r0,={native.USB_APP_STATE:#x}", "ldrb r0,[r0]", "cmp r0,#2", "bne done",
        f"ldr r0,={native.USB_BLOCKED:#x}", "ldr r0,[r0]", "cbnz r0,done",
        f"ldr r0,={USB_RATE:#x}", "ldrb r0,[r0]", "cmp r0,#128", "bne done",
        f"ldr r0,={BUSY:#x}", "ldr r0,[r0]", "cbnz r0,done",
        f"ldr r0,={native.USB_MOTION_RING:#x}", "ldrb r1,[r0]", "ldrb r0,[r0,#1]",
        "cmp r0,r1", "beq done",
        f"ldr r0,={USB_WAKE:#x}", f"b.w #{native.WAKE:#x}",
        "done:", "bx lr", ".ltorg",
    ])


def _link_order(builder, current_rate):
    callback = builder.code("pong_receiver_usb_link_blocked", [
        # Only a stock RF-up callback actually skipped by USB owns a pending
        # record. Order it against EGU type-8 admission at the blocked read.
        *lock(2),
        f"ldr r3,={native.USB_BLOCKED:#x}", "ldr r4,[r3]", "dmb sy",
        f"ldr r3,={_HANDOFF:#x}",
        "cbz r4,native",
        f"ldr r1,={native.RADIO_STATE:#x}", "ldr r0,[r1]", "cbz r0,skip",
        "ldrb r0,[r1,#4]", "cmp r0,#1", "bne skip",
        f"ldr r1,={RF_RATE:#x}", "ldrb r0,[r1]", "cbz r0,skip",
        # Coalesce consecutive missed links when there is no enclosed
        # control to order between them.
        f"ldrb r1,[r3,#{_PENDING}]", f"strb r0,[r3,#{_PENDING}]", "cbz r1,new_epoch",
        f"ldrb r1,[r3,#{_LATEST}]", "cbnz r1,skip",
        "new_epoch:", "movs r0,#1", f"strb r0,[r3,#{_LATEST}]",
        f"ldr r3,={_EPOCHS:#x}", f"ldrh r0,[r3,#{_ISSUED}]", "adds r0,#1", f"strh r0,[r3,#{_ISSUED}]",
        "skip:", unlock(2), "b.w #0x0e0b3c8a",
        # Use the real native apply/enqueue path after unblock.
        "native:", f"strb r4,[r3,#{_PENDING}]", unlock(2), "b.w #0x0e0b3c58", ".ltorg",
    ])
    queue_put = builder.code("pong_receiver_usb_tag_control", [
        # Both native app producers pass the same 20-byte stack template.
        # Other queues and payloads reach the ordinary queue function.
        f"ldr r12,={_APP_QUEUE:#x}", "cmp r0,r12", "bne native",
        "ldrh r12,[r1]", "cmp.w r12,#0x408", "bne native",
        "ldrb r12,[r1,#2]", "cmp.w r12,#8", "bne native",
        "ldrb r12,[r1,#3]", "cmp.w r12,#0", "beq native",
        "push {r4,lr}", f"ldr r4,={_EPOCHS:#x}",
        f"ldrh r12,[r4,#{_ISSUED}]", f"strh r12,[r1,#{_TAG}]",
        "bl #0x0e0bb120", "cbnz r0,out",
        # At ingress the original producer runs in EGU; the RF and USB
        # worker threads cannot run between successful put and this store.
        f"ldr r4,={_HANDOFF:#x}", f"strb r0,[r4,#{_LATEST}]",
        "out:", "pop {r4,pc}",
        "native:", "b.w #0x0e0bb120", ".ltorg",
    ])
    notify = builder.code("pong_receiver_usb_recovered_link", [
        # Same native app message and FIFO as B3C9C. The trailer is
        # internal; forwarding only uses the first 8 payload bytes.
        "push {lr}", "sub sp,#20", "movs r3,#0", "str r3,[sp,#12]",
        f"mov.w r2,#{_RECOVERED_LINK << 16:#x}", "str r2,[sp,#16]",
        "movw r2,#0x0408", "strh r2,[sp]", "movw r2,#0x0106", "strh r2,[sp,#2]",
        "strb r0,[sp,#4]", "str.w r3,[sp,#5]", "str r3,[sp,#8]",
        f"ldr r0,={_APP_QUEUE:#x}", "mov r1,sp", "movs r2,#0",
        "bl #0x0e0bb120", "add sp,#20", "pop {pc}", ".ltorg",
    ])
    wake_rate = builder.code("pong_receiver_usb_rate_wake", [
        "push {r3,lr}", f"ldr.w pc,={ram(_RATE_WAKE) | 1:#x}", ".ltorg",
    ])
    consume = builder.code("pong_receiver_usb_apply_missed_link", [
        "push {r4-r6,lr}", f"ldr r4,={_HANDOFF:#x}", *lock(5),
        f"ldrb r6,[r4,#{_PENDING}]", "cbz r6,out",
        "movs r0,#0", f"strb r0,[r4,#{_PENDING}]",
        f"bl #{current_rate:#x}", "cmp r0,r6", "bne out",
        f"ldr r0,={_EPOCHS:#x}", f"ldrh r1,[r0,#{_ISSUED}]", f"strh r1,[r0,#{_APPLIED}]",
        f"ldrb r0,[r4,#{_LATEST}]", "cbz r0,current",
        # Mirror only the native setter's RAM stores in this critical
        # section. A later RF control can run as soon as PRIMASK is
        # restored; it must never be overwritten by this older rate.
        "cmp r6,#16", "blo slow", "rbit r1,r6", "lsrs r1,r1,#24", "b compare",
        "slow:", "lsls r1,r6,#3",
        "compare:", f"ldr r0,={USB_DIVIDER:#x}", "ldrh r2,[r0]",
        "orr.w r1,r1,r6,lsl #8", "cmp r1,r2", "beq current",
        "strh r1,[r0]", f"ldr r0,={_PACE_CYCLE:#x}", "movs r2,#0",
        "strb r2,[r0]", "strb r2,[r0,#1]", "strb r2,[r0,#2]",
        f"ldr r0,={_PACE_IDLE:#x}", "strh r2,[r0]",
        unlock(5), f"bl #{wake_rate:#x}", "b send",
        "current:", unlock(5),
        "send:", "mov r0,r6", f"bl #{notify:#x}", "pop {r4-r6,pc}",
        "out:", unlock(5), "pop {r4-r6,pc}", ".ltorg",
    ])
    return callback, queue_put, consume


def _pacing_matches(builder):
    # Non-resume RF notifications can complete after the native callback
    # already applied this exact divider. Keep the existing pacer phase.
    return builder.code("pong_receiver_usb_rate_matches", [
        f"ldr r1,={USB_DIVIDER:#x}", "ldrh r3,[r1]", "lsrs r2,r3,#8",
        "cmp r2,r0", "bne different", "cmp r0,#16", "blo slow",
        "rbit r1,r0", "lsrs r1,r1,#24", "b check",
        "slow:", "lsls r1,r0,#3",
        "check:", "uxtb r3,r3", "cmp r3,r1", "bne different", "movs r0,#1", "bx lr",
        "different:", "movs r0,#0", "bx lr", ".ltorg",
    ])


def install(builder):
    if builder.target != RECEIVER_CPURAD:
        raise ValueError("PONG USB rate handoff requires the .04.11 CPURAD")
    # The eight native rate records are 16 bytes each. Check the rate
    # keys and the native request and continuation code used by the hooks.
    native.guard(builder.image, {
        **SITES,
        **{_RATE_TABLE + 16*i: bytes((code,)) for i, code in enumerate((8, 4, 2, 16, 1, 32, 64, 128))},
        SYNC: bytes.fromhex("002330b585b08df80330134bd3e8af5ffdb9"),
        0x0E0B1CFC: bytes.fromhex("06480af08fff0022054b1a7008bd"),
        0x0E0B2C92: bytes.fromhex("c3e8e02f0028f9d1"),
        0x0E0B2CBC: bytes.fromhex("174b9847347004b0"),
        0x0E0B2D18: (ram(_SOF_CONFIG) | 1).to_bytes(4, "little") + (ram(_TIMER_CONFIG) | 1).to_bytes(4, "little"),
        0x0E0B58F2: bytes.fromhex("827a054b01fb02331a6a1b7d801a1b3323f00303"),
        0x0E0BF3E4: bytes.fromhex("daf818304bb1304661699847"),
        0x0E0C2F58: _HID_POOL.to_bytes(4, "little"),
        0x0E0C7C7C: _REQUEST_COUNT.to_bytes(4, "little"),
        0x0E0C7C88: _HID_POOL.to_bytes(4, "little"),
        0x0E0C413C: bytes.fromhex("08222b70"),
        0x0E0C414A: bytes.fromhex("304601f0f6ff"),
        0x0E0C4166: bytes.fromhex("01239df818002b70"),
        0x0E0C3E34: USB_DONE.to_bytes(4, "little") + BUSY.to_bytes(4, "little"),
        0x0E0C4678: BUSY.to_bytes(4, "little") + BUFFER.to_bytes(4, "little"),
        native.COLD_CLEAR: bytes.fromhex("08b50548054a0021121a06f0f8fdbde8084007f0b5ba00bff04e002354860023"),
        native.USB_RING_INIT: bytes.fromhex("40f2752300215843034a13181154192259709a70da707047"),
        0x0E0C43C0: bytes.fromhex("1926a31d16fb0a304a46"),
        0x0E0C41A8: USB_RATE.to_bytes(4, "little") + USB_DIVIDER.to_bytes(4, "little"),
        0x0E0C3B50: b"".join(addr.to_bytes(4, "little") for addr in
                            (USB_RATE, USB_DIVIDER, _PACE_CYCLE + 2, _PACE_CYCLE, _PACE_IDLE, _PACE_CYCLE + 1)),
        _SET_RATE: bytes.fromhex("08b5002832d00f2829d8c300dbb2"),
        _RATE_WAKE: bytes.fromhex("104802f0f9fa78b9"),
        0x0E0C4174: bytes.fromhex("082bd4d19df81700fff7b0fc"),
        0x0E0C493C: (ram(0x0E0C38B4) | 1).to_bytes(4, "little"),
        0x0E0C2C0C: bytes(20),
    }, "USB rate handoff")
    for cell in (_HANDOFF, _EPOCHS):
        guard_padding(builder.image, range(cell, cell + 4), "USB handoff")
    current_rate = _current_rate(builder)
    matches = _pacing_matches(builder)
    blocked, queue_put, recover_link = _link_order(builder, current_rate)
    keep_claim = _keep_ep81_claim(builder)
    kick_fast = _kick_fast_queue(builder)
    suspend = builder.code("pong_receiver_usb_suspend_claim", [
        f"bl #{keep_claim:#x}", f"ldr r0,={_CONTROL_BUSY:#x}", f"bl #{_CLEAR_WORD:#x}",
        "b.w #0x0e0b1d08", ".ltorg",
    ])
    configure_busy = builder.code("pong_receiver_usb_configure_claim", [
        f"bl #{keep_claim:#x}", "movs r2,#0", "b.w #0x0e0b2c9a", ".ltorg",
    ])
    watchdog = builder.code("pong_receiver_usb_claim_timeout", [
        "strh r1,[r2]", f"bl #{keep_claim:#x}",
        f"ldr.w pc,={ram(0x0E0C3CB6) | 1:#x}", ".ltorg",
    ])
    complete = builder.code("pong_receiver_usb_complete_report", [
        # The class callback receives the buffer in r1 and still holds the
        # request in r4. A canceled submission has not delivered the Q1 head.
        "ldrb r3,[r4,#24]", "cmp r3,#0x81", "bne native",
        f"ldr r3,={BUFFER:#x}", "cmp r1,r3", "bne native",
        "ldr.w r3,[r4,#30]", "cbz r3,native",
        "push {r4-r6,lr}", "mov r5,r3", *lock(6),
        f"ldr r0,={_PENDING_POP:#x}", "movs r2,#0", "strb r2,[r0]",
        f"ldr r0,={BUSY:#x}", "str r2,[r0]",
        # Count the failed request exactly once without retiring Q1. Retry
        # cancellation when ready; a driver refusal waits for new activity.
        f"ldr r0,={USB_DONE:#x}",
        "ldr r2,[r0]", "adds r2,#1", "str r2,[r0]", unlock(6),
        "cmn r5,#113", "bne failed",
        f"bl #{kick_fast:#x}", "failed:", "movs r0,#0", "pop {r4-r6,pc}",
        "native:", f"ldr.w pc,={ram(0x0E0C4738) | 1:#x}", ".ltorg",
    ])
    early = builder.code("pong_receiver_usb_configure_rate", [
        # Preserve stock configuration, including no-class suspend without
        # an RF/USB block. When blocked, only the joint resume path can
        # consume the missed callback; the stock sync still exits early.
        f"ldr r3,={native.USB_BLOCKED:#x}", "ldr r3,[r3]", "cbnz r3,native",
        f"ldr r3,={_HANDOFF:#x}", "movs r2,#0", f"strb r2,[r3,#{_PENDING}]",
        "native:", f"b.w #{SYNC:#x}", ".ltorg",
    ])
    resume = builder.code("pong_receiver_usb_resume_rate", [
        "push {r0-r4,lr}",
        f"ldr r3,={native.USB_APP_STATE:#x}", "ldrb r3,[r3]", "cmp r3,#3", "bne native",
        f"ldr r3,={native.USB_BLOCKED:#x}", "ldr r3,[r3]", "cbnz r3,native",
        # The native EP81 submit still sees state 3 until 0x0E0B2CC0.
        f"bl #{recover_link:#x}",
        "native:", "pop.w {r0-r4,lr}",
        f"ldr r3,={ram(_SOF_CONFIG) | 1:#x}", "blx r3",
        f"ldr r3,={ram(_TIMER_CONFIG) | 1:#x}", "blx r3",
        "ldrb r3,[r6]", "strb r4,[r6]", "cmp r3,#3", "bne done", "cmp r4,#2", "bne done",
        "push {r0-r4,lr}", f"bl #{kick_fast:#x}", "pop.w {r0-r4,lr}",
        "done:", "b.w #0x0e0b2cc2", ".ltorg",
    ])
    control = builder.code("pong_receiver_usb_current_link_message", [
        # The worker already forwarded the original type-8 payload. Only
        # fence its pacing effect when a subsequent missed link was applied.
        "cmp r3,#6", "beq link", "cmp r3,#8", "bne control",
        "ldrh.w r2,[sp,#20]", "cmp.w r2,#0x408", "bne control",
        f"ldrh.w r2,[sp,#{20 + _TAG}]", f"ldr r1,={_EPOCHS:#x}", f"ldrh r1,[r1,#{_APPLIED}]",
        "subs r2,r2,r1", "sxth r2,r2", "cmp r2,#0", "blt next",
        "control:", f"ldr.w pc,={ram(0x0E0C4174) | 1:#x}",
        "link:", "ldrb.w r3,[sp,#23]", "cbz r3,down",
        "push {r4,lr}", "ldrb.w r4,[sp,#32]", f"bl #{current_rate:#x}",
        "cbz r0,stale", "cmp r0,r4", "bne stale",
        f"ldrh.w r3,[sp,#{20 + 8 + _TAG}]", f"cmp r3,#{_RECOVERED_LINK}", "beq metadata",
        f"bl #{matches:#x}", "pop.w {r4,lr}", "cbz r0,apply", "b link_flag",
        "metadata:", "pop.w {r4,lr}",
        # The resumed notification only publishes the link flag and timer.
        "link_flag:",
        "movs r3,#1", "strb r3,[r5]", f"ldr.w pc,={ram(0x0E0C414A) | 1:#x}",
        "apply:", f"ldr.w pc,={ram(0x0E0C4166) | 1:#x}",
        "stale:", "pop.w {r4,lr}", "b next",
        "down:", f"ldr r1,={native.RADIO_STATE:#x}", "ldrb r1,[r1,#4]", "cbnz r1,next",
        f"ldr.w pc,={ram(0x0E0C413C) | 1:#x}",
        "next:", f"ldr.w pc,={ram(0x0E0C4122) | 1:#x}", ".ltorg",
    ])
    for site, entry, op in ((SUSPEND, suspend, "b.w"), (CONFIGURE_BUSY, configure_busy, "b.w"),
                            (CONFIGURE, early, "bl"), (UNBLOCKED, resume, "b.w"),
                            (LINK_BLOCKED, blocked, "b.w")):
        patch = assemble(f"{op} #{entry:#x}", site)
        builder.patch(site, SITES[site], patch + bytes.fromhex("00bf") * ((len(SITES[site]) - len(patch)) // 2),
                      "PONG USB resume RF rate sync")
    builder.patch(COMPLETE, SITES[COMPLETE], (complete | 1).to_bytes(4, "little"), "PONG USB report completion")
    builder.patch(WATCHDOG, SITES[WATCHDOG], absolute_jump(watchdog, ram(WATCHDOG), len(SITES[WATCHDOG])),
                  "PONG USB report claim timeout")
    builder.patch(LINK_MESSAGE, SITES[LINK_MESSAGE],
                  absolute_jump(control, ram(LINK_MESSAGE), len(SITES[LINK_MESSAGE])),
                  "PONG USB live RF link status")
    builder.patch(QUEUE_PUT, SITES[QUEUE_PUT],
                  absolute_jump(queue_put, ram(QUEUE_PUT), len(SITES[QUEUE_PUT])),
                  "PONG USB order explicit RF rate control")
    return dict(configure=early, resume=resume, link_message=control, pacer=pacer.install(builder))
