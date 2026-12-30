"""Qualify the .04.11 hardware SOF route without disturbing the 125 us fallback."""

from superlamzu.platforms.thumb import absolute_jump
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio.pong_receiver_queues import guard_padding
from superlamzu.targets.pong_zero import RECEIVER_USB_RATE_SITES as SITES

from .pong_receiver_delivery import BUSY


SOF_CONFIG, TIMER_CONFIG = 0x0E0C36BC, 0x0E0C36F0
FREE_RUN, REARM = 0x0E0C3760, 0x0E0C3838
TIMER, SOURCE, DPPIC = 0x5F9A2000, 0x5F9A3000, 0x5F9A1000
ROUTE, DSTS, SOF_ACTIVE = 0x80000004, 0x2F700808, 0x2300750F
PACE_CYCLE = 0x23007521
STABLE_FRAMES = 8
# Q1 slot 7, after the largest 16-byte envelope at +6. As for the rate
# handoff in slots 11/15, the four bytes are cold-cleared outside the payload.
# u16 frame; u8 capture phase; u8 0=unowned, 1=armed, 2..=consecutive hits + 1.
PROBE = native.USB_MOTION_RING + 25 * 7 + 22
ram = native.receiver_runtime


def _release(builder):
    # Both callers immediately restore the native publisher and channel state.
    return builder.code("pong_usb_release_capture", [
        f"ldr r0,={PROBE:#x}", "ldrb r1,[r0,#3]", "cbz r1,done",
        "movs r1,#0", "str r1,[r0]",
        f"ldr r2,={TIMER:#x}", "ldr r0,[r2,#0xcc]", f"ldr r3,={ROUTE:#x}",
        "cmp r0,r3", "bne done", "str r1,[r2,#0xcc]", "dsb sy",
        "str r1,[r2,#0x54c]", "str r1,[r2,#0x14c]",
        "done:", "bx lr", ".ltorg",
    ])


def _qualify(builder):
    # A USB class callback alone says nothing about delivery over DPPI.
    # Subscribe CAPTURE[3] instead of CLEAR. 0xff cannot be captured while
    # CC0 clears the counter every 125 ticks. Never modify the live divider.
    return builder.code("pong_usb_qualify_reference", [
        "push {r4-r6,lr}", f"ldr r4,={TIMER:#x}", f"ldr r5,={PROBE:#x}",
        f"ldr r6,={DSTS:#x}", "ldr r6,[r6]", "tst r6,#7", "bne invalid",
        "ubfx r6,r6,#8,#14", f"ldr r0,={native.USB_BLOCKED:#x}", "ldr r0,[r0]",
        "cmp r0,#0", "bne invalid",
        "ldr r0,[r4,#0x200]", "cmp r0,#1", "bne invalid",
        "ldr r0,[r4,#0x540]", "cmp r0,#125", "bne invalid",
        "ldr r0,[r4,#0x8c]", "cmp r0,#0", "bne invalid",
        "ldrb r2,[r5,#3]", "cmp r2,#0", "beq arm",
        "ldr r0,[r4,#0xcc]", f"ldr r1,={ROUTE:#x}", "cmp r0,r1", "bne invalid",
        "ldr r0,[r4,#0x54c]", "movs r1,#255", "str r1,[r4,#0x54c]",
        "ldrh r1,[r5]", "strh r6,[r5]", "cmp r0,#125", "bhs miss",
        "cmp r2,#1", "beq hit",
        "subs r1,r6,r1", "ubfx r1,r1,#0,#14", "cmp r1,#1", "bne miss",
        # Adjacent captures must agree to +/- 2 ticks, including 124 -> 0.
        "ldrb r1,[r5,#2]",
        "subs r1,r0,r1", "it mi", "rsbmi r1,r1,#0", "cmp r1,#2", "bls hit",
        "cmp r1,#123", "blo miss",
        "hit:", "strb r0,[r5,#2]", f"cmp r2,#{STABLE_FRAMES}", "bhs ready",
        "adds r2,#1", "strb r2,[r5,#3]", "b stay",
        "invalid:", "ldrb r2,[r5,#3]", "cbz r2,stay",
        "miss:", "movs r2,#1", "strb r2,[r5,#3]",
        "stay:", "movs r0,#0", "pop {r4-r6,pc}",
        "arm:",
        # Native boot zeroes CC3; decline any other owner or shortcut.
        "ldr r0,[r4,#0x300]", "tst r0,#0x80000", "bne stay",
        "ldr r0,[r4,#0x1cc]", "ldr r1,[r4,#0xcc]", "orrs r0,r1",
        "ldr r1,[r4,#0x54c]", "orrs r0,r1", "bne stay",
        f"ldr r2,={SOURCE:#x}", "ldr r0,[r2,#0x1d4]", "cmp r0,#0", "bne stay",
        f"ldr r3,={DPPIC:#x}", "ldr r0,[r3,#0x500]", "tst r0,#16", "bne stay",
        "strh r6,[r5]", "movs r0,#1", "strb r0,[r5,#3]",
        "movs r0,#255", "str r0,[r4,#0x54c]", f"ldr r0,={ROUTE:#x}",
        "str r0,[r4,#0xcc]", "str r0,[r2,#0x1d4]", "movs r0,#16",
        "str r0,[r3,#0x504]", "b stay",
        "ready:", "movs r0,#1", "pop {r4-r6,pc}", ".ltorg",
    ])


def install(builder):
    native.guard(builder.image, {
        0x0E0B1B28: bytes.fromhex("c3f810157d210824c3f84015"),
        0x0E0B1B40: bytes.fromhex("c3f84c25d86058601860"),
        0x0E0C3814: TIMER.to_bytes(4, "little"),
        0x0E0C3828: bytes.fromhex("08b5074b1b78022b08d1064b1b782bb9"),
        0x0E0C3844: bytes.fromhex("08bd"),
        0x0E0C3804: bytes.fromhex("fff7acff"),
        0x0E0C3782: bytes.fromhex("7d21c3f840150121c3f80012d960"),
        0x0E0C3724: bytes.fromhex("4b20d960c3f80022c3f84005"),
        0x0E0C3738: bytes.fromhex("c822c3f844254ff40032c3f80423"),
        0x0E0C61A0: (0x0E0B1AA5).to_bytes(4, "little"),
    }, "USB pacing")
    guard_padding(builder.image, range(PROBE, PROBE + 4), "USB pacing")
    release = _release(builder)
    qualify = _qualify(builder)
    configure = builder.code("pong_usb_begin_sync", [
        "push {r3,lr}", f"bl #{release:#x}", "bl #0x0e0b1aa4", "movs r1,#0",
        f"ldr.w pc,={ram(SOF_CONFIG + 8) | 1:#x}", ".ltorg",
    ])
    free = builder.code("pong_usb_begin_free_run", [
        "push {r3,lr}", f"bl #{release:#x}", "pop.w {r3,lr}",
        "movs r2,#0", "movs r0,#16", f"ldr r3,={SOURCE:#x}", f"ldr r1,={DPPIC:#x}",
        f"ldr.w pc,={ram(FREE_RUN + 8) | 1:#x}", ".ltorg",
    ])
    # The stock fast return for an already synchronized SOF stays in RAM.
    # Only the inactive path enters with the native {r3,lr} stack frame.
    # Match Q1's BASEPRI ceiling for the USB workers; keep radio IRQs live.
    # With no pulses, the unchanged sentinel needs no critical section.
    rearm = builder.code("pong_usb_rearm_when_idle", [
        f"ldr r0,={PROBE:#x}", "ldrb r0,[r0,#3]", "cmp r0,#1", "bne check",
        f"ldr r0,={TIMER:#x}", "ldr r0,[r0,#0x54c]", "cmp r0,#255", "beq done",
        "check:", "push {r4,lr}", ".hword 0xf3ef,0x8411",  # MRS r4,BASEPRI
        "movs r0,#96", ".hword 0xf380,0x8812", "isb sy",  # MSR BASEPRI_MAX,r0
        f"ldr r0,={native.USB_APP_STATE:#x}", "ldrb r0,[r0]", "cmp r0,#2", "bne out",
        f"ldr r0,={SOF_ACTIVE:#x}", "ldrb r0,[r0]", "cbnz r0,out",
        f"bl #{qualify:#x}", "cbz r0,out",
        f"ldr r0,={PACE_CYCLE:#x}", "ldrb r0,[r0]", "cbnz r0,out",
        f"ldr r0,={BUSY:#x}", "ldr r0,[r0]", "cbnz r0,out",
        f"ldr r0,={native.USB_MOTION_RING:#x}", "ldrb r1,[r0]", "ldrb r0,[r0,#1]",
        "cmp r0,r1", "bne out",
        f"ldr r3,={ram(SOF_CONFIG) | 1:#x}", "blx r3",
        f"ldr r3,={ram(TIMER_CONFIG) | 1:#x}", "blx r3",
        "out:", ".hword 0xf384,0x8811", "isb sy",  # MSR BASEPRI,r4
        "pop.w {r4,lr}", "done:", "pop {r3,pc}", ".ltorg",
    ])
    for site, entry in ((SOF_CONFIG, configure), (FREE_RUN, free), (REARM, rearm)):
        builder.patch(site, SITES[site], absolute_jump(entry, ram(site), len(SITES[site])),
                      "PONG USB timer fallback and qualified SOF recovery")
    return dict(rearm=rearm, probe=PROBE, stable_frames=STABLE_FRAMES)
