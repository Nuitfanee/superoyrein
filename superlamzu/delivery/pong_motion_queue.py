"""PONG Mouse native Q2 layout, input boundaries and motion format ownership."""

from superlamzu.config import protocol as P
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_ACCUMULATOR_OWNER as ACC_OWNER, MOUSE_LIVE_DELTA_OWNER, MOUSE_QUEUE2, MOUSE_QUEUE_BASE as QUEUE_BASE,
    MOUSE_QUEUE_STRIDE as QUEUE_STRIDE,
)


READ, WRITE, CAPACITY, WIDTH = range(4)
SLOTS, SLOT_BYTES, HEADER = 9, 12, 4
PADDING = MOUSE_QUEUE2 + HEADER + SLOTS * SLOT_BYTES
Q2_OWNER = MOUSE_LIVE_DELTA_OWNER
FAST_STATUS = 0x2300CE5E
MOTION_ACC, MOTION_ACC_Y, MACRO_STATE, MACRO_BUSY = 0x2300A990, 0x2300A98C, 0x2300A8AC, 0x20


def input_busy(scratch, target, *, spare="ip"):
    """Observe the native short-packet latch, key and wheel queues without popping them."""
    return [f"ldr {scratch},={FAST_STATUS:#x}", f"ldrb {scratch},[{scratch}]",
            f"cmp {scratch},#0", f"bne.w {target}",
            *[line for queue in (QUEUE_BASE, QUEUE_BASE + QUEUE_STRIDE)
              for line in (f"ldr {scratch},={queue:#x}", f"ldrb {spare},[{scratch},#{WRITE}]",
                           f"ldrb {scratch},[{scratch},#{READ}]", f"cmp {scratch},{spare}",
                           f"bne.w {target}")]]


def owner_gate(scratch, target):
    return [f"ldr {scratch},={Q2_OWNER:#x}", f"ldrb {scratch},[{scratch}]",
            f"cmp {scratch},#0", f"bne.w {target}"]


def geometry(base, scratch, reject):
    return [f"ldrb {scratch},[{base},#{CAPACITY}]", f"cmp {scratch},#{SLOTS}", f"bne {reject}",
            f"ldrb {scratch},[{base},#{WIDTH}]", f"cmp {scratch},#{SLOT_BYTES}", f"bne {reject}"]


def advance(reg):
    return [f"adds {reg},#1", f"cmp {reg},#{SLOTS}", "it hs", f"movhs {reg},#0"]


def format_control(b, name, *, mode, current, owners, publish, reply):
    """Change relative gathering only while no input or motion is pending.

    r4 holds the request, r5 the session, r6 the requested mode. An identical
    choice may return immediately; a change must wait for all XY producers.
    """
    return b.code(name, [
        "push {r4-r6,lr}", "mov r4,r0", "ldrb r1,[r4,#6]", "cmp r1,#0", "bne.w bad",
        "ldrb r3,[r4,#3]", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "beq get",
        f"cmp r2,#{P.SET}", "bne.w bad", "cmp r3,#3", "bne.w bad",
        "ldrb r6,[r4,#8]", "cmp r6,#1", "bhi.w bad", *lookup("r5"), "bne select",
        "cmp r6,#0", "beq reply", *call(b.session["ensure"], target=MOUSE),
        "cmp r0,#0", "beq.w bad", "mov r5,r0",
        "select:", ".hword 0xf3ef,0x8c10", "cpsid i",
        f"ldrb r2,[r5,#{mode}]", *current, "beq stable",
        # The static reservation also covers copies started before heap publication.
        *owners, *owner_gate("r0", "busy"),
        f"ldr r0,={ACC_OWNER:#x}", "ldrb r0,[r0]", "cmp r0,#0", "bne busy",
        f"ldr r1,={MOTION_ACC:#x}", "ldr r0,[r1]", "cmp r0,#0", "bne busy",
        f"ldr r1,={MOTION_ACC_Y:#x}", "ldr r0,[r1]", "cmp r0,#0", "bne busy",
        f"ldr r1,={MACRO_STATE:#x}", "ldr r0,[r1]", f"tst r0,#{MACRO_BUSY}", "bne busy",
        f"ldr r1,={MOUSE_QUEUE2:#x}", *geometry("r1", "r0", "busy"),
        f"ldrb r0,[r1,#{WRITE}]", f"cmp r0,#{SLOTS - 1}", "bhi busy",
        f"ldrb r2,[r1,#{READ}]", "cmp r0,r2", "bne busy",
        "movs r0,#0", *publish, f"strb r6,[r5,#{mode}]",
        "stable:", ".hword 0xf38c,0x8810", "b reply",
        "busy:", ".hword 0xf38c,0x8810", "b bad",
        "get:", "cmp r3,#2", "bne bad", "movs r6,#0", *lookup("r5"), "beq reply",
        f"ldrb r6,[r5,#{mode}]", "reply:", *reply,
        "movs r0,#1", "pop {r4-r6,pc}", "bad:", "movs r0,#0", "pop {r4-r6,pc}", ".ltorg",
    ])
