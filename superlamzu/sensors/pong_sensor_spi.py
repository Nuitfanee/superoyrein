"""PONG register SPI ownership, PM handoff and native optical settings recovery."""
from superlamzu.builds.common import assemble
from superlamzu.platforms.thumb import absolute_jump, call
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_CURRENT_THREAD, MOUSE_PAW_THREAD, MOUSE_SENSOR_SPI_ORIGINAL, MOUSE_SENSOR_SPI_SITES,
    MOUSE_TIMER_READY, MOUSE_WARM_SITES as WARM_SITES, mouse_runtime,
)

from . import pong_cpi
from .sensor_tune import BANK_RESTORE_ATTEMPTS
from .pong_sensor_state import (
    CPI_HELD, GATE, LOAD_PRIMASK, LOD_CHOICE, LOD_EVENT, LOD_PENDING, LOD_RECEIPT, NATIVE_SPI_STOP,
    NATIVE_BUS_ENTER, NATIVE_BUS_IDLE,
    OPTICS, OPTICS_PENDING, POST, READY, RECIPE_PENDING, RIPPLE_CHOICE, RIPPLE_EVENT, RIPPLE_LAST,
    RIPPLE_PENDING, RIPPLE_RECEIPT, SAVE_PRIMASK, SENSOR_BUSY, SENSOR_OWNED, STATE, WARM_ACTIVE,
    WARM_ATTACH, WARM_EVENT, WARM_PENDING, WARM_PROBE, WARM_REST, WARM_RESUME, WARM_SHUTDOWN,
    WARM_SHUTDOWN_RELEASE, WARM_STANDBY_RELEASE, WARM_STATUS, WARM_STOP, WARM_SUSPEND,
    WORK_BITS, WORK_HELD, WORK_PAUSED, WORK_RETIRED,
    WORKER_EVENT_STACK, _thumb_call, _thumb_tail,
)


def _bank_restore(b, name, *, warm=False, target=MOUSE):
    cancelled = ("ldrb r1,[r5,#6]", f"tst r1,#{WARM_ACTIVE}", "beq failed") if warm else ()
    return b.code(name, [
        "push {r4-r6,lr}" if warm else "push {r4,lr}", "sub sp,#8",
        *((f"ldr r5,={STATE:#x}",) if warm else ()), f"movs r4,#{BANK_RESTORE_ATTEMPTS}",
        "again:", "movs r0,#127", "movs r1,#0", *call(target.WR, target=target), *cancelled, "cbz r0,next",
        "movs r0,#127", "mov r1,sp", *call(target.RD, target=target), *cancelled, "cbz r0,next",
        "ldrb r0,[sp]", "cbnz r0,next", "movs r0,#1", "b done",
        "next:", "subs r4,#1", "bne again", *(("failed:",) if warm else ()), "movs r0,#0",
        "done:", "add sp,#8", "pop {r4-r6,pc}" if warm else "pop {r4,pc}", *((".ltorg",) if warm else ()),
    ])


def _spi_fence(b):
    for site, original in MOUSE_SENSOR_SPI_ORIGINAL.items():
        if any(b.image.mem.get(site + i) != value for i, value in enumerate(original)):
            raise ValueError(f"PONG register SPI preimage changed at {site:#x}")
    blocked = b.code("pong_sensor_spi_blocked", [
        f"ldr r0,={STATE:#x}", "ldrb r0,[r0,#5]", f"tst r0,#{WORK_RETIRED | WORK_PAUSED}",
        "beq allowed", ".hword 0xf3ef,0x8005", "cbnz r0,allowed",  # MRS r0, IPSR
        f"ldr r0,={MOUSE_CURRENT_THREAD:#x}", "ldr r0,[r0]", f"ldr r1,={MOUSE_PAW_THREAD:#x}",
        "cmp r0,r1", "ite eq", "moveq r0,#1", "movne r0,#0", "bx lr",
        "allowed:", "movs r0,#0", "bx lr", ".ltorg",
    ])
    # Fence the wire wrappers before they can claim the port or toggle CS.
    entries = {}
    for site, name, prologue in (
            (MOUSE.WR, "write", ("mov r2,r0", "push {r4-r6,lr}")),
            (MOUSE.RD, "read", ("push {r3-r7,lr}", "mov r2,r0"))):
        entries[site] = b.code(f"pong_sensor_spi_{name}", [
            "push {r0,r1,r12,lr}", *_thumb_call(blocked), "cmp r0,#0", "pop.w {r0,r1,r12,lr}", "bne stopped",
            *prologue, *_thumb_tail(site + 4),
            "stopped:", "movs r0,#0", "bx lr", ".ltorg",
        ])
        b.patch(site, MOUSE_SENSOR_SPI_SITES[site], assemble(f"b.w #{entries[site]:#x}", site),
                "fence native register SPI before its port claim")
    # Keep every backwards poll branch on its original instruction. Fence
    # both task writes, including a timeout from a worker superseded by PM.
    for site, task, native in (
            (0x0E087616, "start", ("movs r2,#1", "mov r8,r6", "mov r7,r6", "adds r5,#25",
                                   "str r2,[r4]", "lsls r5,r2")),
            (0x0E08764C, "timeout", ("movs r3,#1", "movs r5,#100", "str.w r9,[r4,#0x104]", "str r3,[r4,#4]"))):
        before, run = MOUSE_SENSOR_SPI_SITES[site], mouse_runtime(site)
        entries[site] = b.code(f"pong_sensor_spi_{task}", [
            "push.w {r0-r3,r12,lr}", SAVE_PRIMASK, "cpsid i", f"bl #{blocked:#x}", "cbnz r0,stopped",
            "pop {r0-r3}", *native, LOAD_PRIMASK, "pop.w {r12,lr}", *_thumb_tail(run + len(before)),
            "stopped:", LOAD_PRIMASK, "add sp,#24", "mov.w r0,#-1", "pop.w {r3-r9,pc}", ".ltorg",
        ])
        b.patch(site, before, absolute_jump(entries[site], run, len(before)),
                f"fence native SPIM {task} without changing the bounded poll")
    # The driver returns zero for a completed transfer; the outer wrappers
    # convert that to one only after native CS release.
    for register, sites in (("r6", (0x0E06BEDE, 0x0E06BEEE)), ("r7", (0x0E06BF6A, 0x0E06BF80))):
        complete = b.code(f"pong_sensor_spi_complete_{register}", [
            "push {r4,lr}", f"blx {register}", "mov r4,r0", "cbnz r0,done",
            f"bl #{blocked:#x}", "cmp r0,#0", "it ne", "movne.w r4,#-1",
            "done:", "mov r0,r4", "pop.w {r4,lr}", "mov r4,r0", "bx lr",
        ])
        for site in sites:
            entries[site] = complete
            b.patch(site, MOUSE_SENSOR_SPI_SITES[site], assemble(f"bl #{complete:#x}", site),
                    "reject completion from the retired native PAW worker")
    for site, name, native, cleanup in (
            (0x0E06BEF2, "write", ("movs r0,#2", *_thumb_call(0x0E0827C6)), "pop {r4-r6,pc}"),
            (0x0E06BF8C, "read", ("movs r0,#7", *_thumb_call(0x0E07D868)), "pop {r3-r7,pc}")):
        before = MOUSE_SENSOR_SPI_SITES[site]
        entries[site] = b.code(f"pong_sensor_spi_finish_{name}", [
            "push {r3,lr}", f"bl #{blocked:#x}", "cmp r0,#0", "pop.w {r3,lr}", "bne retired",
            # The original callsite's LR is not live beyond this native call.
            *native, *_thumb_tail(site + len(before)),
            "retired:", "movs r0,#0", cleanup,
        ])
        b.patch(site, before, assemble((f"b.w #{entries[site]:#x}", "nop"), site),
                "leave SPI port release to the live PM transaction after STOP")
    return {hex(site): entry for site, entry in entries.items()}


def _optics_receipt():
    # Keep the native cache even for high LOD codes that never touch SPI.
    event_at = 24 + WORKER_EVENT_STACK
    arg_at = event_at + 4
    return [
        f"ldr r2,[sp,#{event_at}]", f"cmp r2,#{LOD_EVENT}", "beq lod",
        f"cmp r2,#{RIPPLE_EVENT}", "bne optics_seen",
        f"ldr r3,[sp,#{arg_at}]", "cmp r3,#0", "ite eq", "moveq r3,#0", "movne r3,#1",
        f"ldr r2,={RIPPLE_CHOICE:#x}", "strb r3,[r2]", "adds r3,#1", "lsls r3,#3",
        f"ldrb r0,[r4,#{OPTICS}]", f"bic r0,r0,#{RIPPLE_RECEIPT}", "orrs r0,r3",
        f"orr r0,r0,#{RIPPLE_LAST}", f"tst r0,#{OPTICS_PENDING}", "it ne", f"orrne r0,r0,#{RIPPLE_PENDING}",
        "b optics_save",
        "lod:",
        f"ldrb.w r3,[sp,#{arg_at}]", f"ldr r2,={LOD_CHOICE:#x}", "strb r3,[r2]",
        "cmp r3,#0x87", "beq lod_low", "cmp r3,#0x80", "bhs optics_seen",
        "cmp r3,#2", "ite eq", "moveq r3,#3", "movne r3,#2", "b lod_record",
        "lod_low:", "movs r3,#1",
        "lod_record:", f"ldrb r0,[r4,#{OPTICS}]", f"bic r0,r0,#{LOD_RECEIPT | RIPPLE_LAST}", "orrs r0,r3",
        f"tst r0,#{OPTICS_PENDING}", "it ne", f"orrne r0,r0,#{LOD_PENDING}",
        "optics_save:", f"strb r0,[r4,#{OPTICS}]", "optics_seen:",
    ]


def _hold_optics(reg):
    return [
        f"tst {reg},#{LOD_RECEIPT}", "it ne", f"orrne {reg},{reg},#{LOD_PENDING}",
        f"tst {reg},#{RIPPLE_RECEIPT}", "it ne", f"orrne {reg},{reg},#{RIPPLE_PENDING}",
    ]


def _optics_recovery(b, transaction):
    lod = b.alloc("pong_policy_lod_rows", bytes(
        byte for value in (0x00, 0x85, 0x8F) for byte in (0x18, 0x7A, value, value)))
    ripple = b.alloc("pong_policy_ripple_rows", bytes(
        byte for value in (0x80, 0x82) for byte in (0x0D, 0x4F, value, value)))
    return b.code("pong_policy_recover_optics", [
        "push {r4,r6,r7,lr}", f"ldr r4,={STATE:#x}",
        # When both survived STOP, replay their latest requests in original order.
        "retry:", f"ldrb r3,[r4,#{OPTICS}]", f"tst r3,#{OPTICS_PENDING}", "beq done",
        f"tst r3,#{LOD_PENDING}", "beq ripple", f"tst r3,#{RIPPLE_PENDING}",
        "beq lod", f"tst r3,#{RIPPLE_LAST}", "beq ripple",
        "lod:", f"movs r6,#{LOD_RECEIPT | LOD_PENDING}", f"and r0,r3,#{LOD_RECEIPT}",
        f"ldr r2,={lod:#x}", "b selected",
        "ripple:", f"movs r6,#{RIPPLE_RECEIPT | RIPPLE_PENDING}", "ubfx r0,r3,#3,#2",
        "cmp r0,#2", "bhi done", f"ldr r2,={ripple:#x}",
        "selected:", "cbz r0,done", "subs r0,#1", "add r0,r2,r0,lsl #2",
        "movs r1,#1", "movs r2,#1", *_thumb_call(transaction),
        SAVE_PRIMASK, "cpsid i", "ldrb r1,[r4,#6]",
        "cmp r0,#1", "bne failed", f"tst r1,#{WARM_PENDING}", "bne failed",
        f"ldrb r2,[r4,#{OPTICS}]", "bic r2,r2,r6", f"strb r2,[r4,#{OPTICS}]",
        LOAD_PRIMASK, "b retry",
        "failed:", "cmp r0,#2", "itt eq", f"orreq r1,r1,#{pong_cpi.PAGE_UNKNOWN}", "strbeq r1,[r4,#6]",
        LOAD_PRIMASK, "pop {r4,r6,r7,pc}", "done:", "pop {r4,r6,r7,pc}", ".ltorg",
    ])


def _warm_recovery(b, restore, retire, *, motion=False):
    # A retained bank fault owns the burst gate. Check once, before the native
    # Product ID retry loop can read from an unqualified page.
    bank0 = b.code("pong_policy_warm_bank0", [
        "push {r4,lr}",
        f"ldr r2,={SENSOR_BUSY:#x}", "ldr r2,[r2]", "cbnz r2,failed",
        *_thumb_call(NATIVE_BUS_ENTER), *_thumb_call(restore), "mov r4,r0",
        f"ldr r0,={SENSOR_BUSY:#x}", "movs r1,#0", *_thumb_call(GATE),
        "mov r0,r4", "pop {r4,pc}", "failed:", "movs r0,#0", "pop {r4,pc}", ".ltorg",
    ])
    fault_test = [f"ldr r2,={STATE:#x}", "ldrb r2,[r2,#6]", f"tst r2,#{pong_cpi.PAGE_UNKNOWN}"]
    probe = b.code("pong_policy_warm_probe", [
        *fault_test, "beq stock", *_thumb_call(bank0),
        "cbz r0,unavailable",
        "stock:", "movs r4,#11", "movs r0,#0", *_thumb_tail(WARM_PROBE + 4),
        "unavailable:", "movs r4,#0", *_thumb_tail(0x0E0703F4), ".ltorg",
    ])
    # Both exit descriptors already suspended the sensor threads. The PM
    # caller disables SPIM only after these descriptors finish.
    suspend = b.code("pong_policy_warm_suspend", [
        f"ldr r3,={READY:#x}", "ldrb r3,[r3]", "cbz r3,empty",
        *fault_test, "beq stock", *_thumb_call(bank0), "cbz r0,empty",
        "movs r3,#1", "stock:", *_thumb_tail(WARM_SUSPEND + 4),
        "empty:", *_thumb_tail(0x0E07C8C0), ".ltorg",
    ])
    shutdown = b.code("pong_policy_warm_shutdown", [
        f"ldr r3,={READY:#x}", "ldrb r2,[r3]", "cbz r2,empty", *fault_test, "beq stock",
        *_thumb_call(bank0), "cbz r0,unavailable",
        "stock:", f"ldr r3,={READY:#x}", "ldrb r2,[r3]", *_thumb_tail(WARM_SHUTDOWN + 4),
        "unavailable:", f"ldr r3,={READY:#x}", "movs r2,#0", "strb r2,[r3]",
        "empty:", *_thumb_tail(0x0E07C804), ".ltorg",
    ])
    release = b.code("pong_policy_warm_exit_release", [
        f"ldr r3,={STATE:#x}", "ldrb r2,[r3,#6]", f"tst r2,#{pong_cpi.PAGE_UNKNOWN | WARM_PENDING}",
        "bne pending", f"ldrb r2,[r3,#{OPTICS}]", f"tst r2,#{OPTICS_PENDING}", "bne pending",
        *_thumb_tail(NATIVE_BUS_IDLE), "pending:", f"ldr r0,={SENSOR_BUSY:#x}", "movs r1,#0",
        *_thumb_tail(GATE), ".ltorg",
    ])
    # Native STOP can unblock the worker before the PM caller suspends it.
    # Retire its register work and any undelivered samples at the same boundary.
    drop_samples = []
    if motion:
        from superlamzu.delivery.pong_done_fifo import retire_lines

        drop_samples = retire_lines("r0", "r1")
    stop = b.code("pong_policy_warm_stop", [
        "push.w {r0-r5,r12,lr}", "mrs r4,apsr", f"ldr r2,={STATE:#x}", SAVE_PRIMASK, "cpsid i",
        *drop_samples,
        "ldrb r5,[r2,#5]", f"orr r5,r5,#{WORK_PAUSED}", f"tst r5,#{WORK_HELD}", "beq pause",
        f"orr r5,r5,#{WORK_RETIRED}", "ldrb r3,[r2,#6]",
        f"bic r3,r3,#{WARM_ACTIVE}", f"orr r3,r3,#{pong_cpi.PAGE_UNKNOWN | WARM_PENDING}",
        f"tst r5,#{WORK_BITS}", "it ne", f"orrne r3,r3,#{RECIPE_PENDING}",
        f"tst r5,#{CPI_HELD}", "it ne", f"orrne r3,r3,#{pong_cpi.CPI_BLOCKED}",
        "strb r3,[r2,#6]", f"ldrb r1,[r2,#{OPTICS}]", *_hold_optics("r1"), f"strb r1,[r2,#{OPTICS}]",
        f"tst r5,#{CPI_HELD}", "beq pause",
        *pong_cpi.unverified_status("no_cpi_receipt"),
        "pause:", f"ldr r2,={STATE:#x}", "strb r5,[r2,#5]", LOAD_PRIMASK,
        f"tst r5,#{WORK_HELD}", "beq stopped", *_thumb_call(retire),
        "stopped:", "msr apsr_nzcvq,r4", "pop.w {r0-r5,r12,lr}",
        *_thumb_tail(NATIVE_SPI_STOP), ".ltorg",
    ])

    # The PM descriptor has installed the callbacks but not resumed the
    # sensor threads. Leave all faulted warm SPI to the native queue consumer.
    attach = b.code("pong_policy_warm_attach", [
        f"ldr r2,={STATE:#x}", "ldrb r3,[r2,#6]", f"tst r3,#{pong_cpi.PAGE_UNKNOWN}",
        "bne pending", f"ldrb r3,[r2,#{OPTICS}]", f"tst r3,#{OPTICS_PENDING}", "beq stock",
        "pending:", "push {r4,lr}", SAVE_PRIMASK, "cpsid i",
        "ldrb r3,[r2,#6]", f"orr r3,r3,#{WARM_PENDING}", f"bic r3,r3,#{WARM_ACTIVE}", "strb r3,[r2,#6]",
        f"ldr r2,={WARM_REST:#x}", "movs r3,#0",
        "strb r3,[r2]", f"strb r3,[r2,#{pong_cpi.VARIANT - WARM_REST}]",
        f"strb r3,[r2,#{pong_cpi.MODE - WARM_REST}]", LOAD_PRIMASK,
        f"ldr r0,={SENSOR_OWNED:#x}", "movs r1,#1", *_thumb_call(GATE), *_thumb_call(retire),
        "sub sp,#16", f"movs r0,#{WARM_EVENT}", "movs r1,#0", "strd r0,r1,[sp]",
        "str r1,[sp,#8]", "mov r0,sp", "movs r2,#0", "movs r3,#0", *_thumb_call(POST),
        "add sp,#16", "pop.w {r4,lr}", "movs r4,#1", *_thumb_tail(WARM_RESUME),
        "stock:", *_thumb_tail(NATIVE_BUS_ENTER), ".ltorg",
    ])
    # Only this single native worker can enter an active apply. A new PM
    # attachment retires it while it is waiting for a native SPI transfer.
    warm_restore = _bank_restore(b, "pong_policy_warm_restore", warm=True)
    checked = ("cmp r0,#0", "beq failed", "ldrb r1,[r4,#6]", f"tst r1,#{WARM_ACTIVE}", "beq out")
    apply = b.code("pong_policy_warm_apply", [
        "push {r4,lr}", "sub sp,#8", f"ldr r4,={STATE:#x}", SAVE_PRIMASK, "cpsid i",
        # STOP clears native TIMER130 readiness before waking the SPI waiter.
        # The same worker can dequeue again before the PM stack suspends it.
        f"ldr r1,={MOUSE_TIMER_READY:#x}", "ldrb r1,[r1]", "cmp r1,#0", "beq stale",
        "ldrb r1,[r4,#6]", f"orr r1,r1,#{WARM_ACTIVE}", "strb r1,[r4,#6]", LOAD_PRIMASK,
        *_thumb_call(warm_restore), *checked,
        "movs r0,#0x5b", "movs r1,#0x40", *_thumb_call(MOUSE.WR), *checked,
        "movs r0,#0x15", "mov r1,sp", *_thumb_call(MOUSE.RD), *checked,
        "movs r0,#0x40", "add r1,sp,#4", *_thumb_call(MOUSE.RD), *checked,
        "ldrb.w r1,[sp,#4]", "orr r1,r1,#0x80", "movs r0,#0x40",
        *_thumb_call(MOUSE.WR), "cbz r0,failed",
        SAVE_PRIMASK, "cpsid i", "ldrb r1,[r4,#6]", f"tst r1,#{WARM_ACTIVE}", "beq stale",
        f"ldr r3,={WARM_STATUS:#x}", "ldrb.w r2,[sp]", "strb r2,[r3]",
        "movs r0,#1", f"strb r0,[r3,#{READY - WARM_STATUS}]",
        f"bic r1,r1,#{WARM_ACTIVE | WARM_PENDING | pong_cpi.PAGE_UNKNOWN}", "strb r1,[r4,#6]",
        LOAD_PRIMASK, "b success", "stale:", LOAD_PRIMASK, "b out",
        "failed:", SAVE_PRIMASK, "cpsid i", "ldrb r1,[r4,#6]",
        f"bic r1,r1,#{WARM_ACTIVE}", "strb r1,[r4,#6]", LOAD_PRIMASK,
        "out:", "movs r0,#0", "success:", "add sp,#8", "pop {r4,pc}", ".ltorg",
    ])
    for site, entry, reason in (
            (WARM_PROBE, probe, "qualify PAW3950 Bank 0 before native warm product detection"),
            (WARM_SUSPEND, suspend, "guard PAW3950 Bank 0 standby after native suspend"),
            (WARM_SHUTDOWN, shutdown, "guard PAW3950 Bank 0 shutdown after native suspend")):
        b.patch(site, WARM_SITES[site], assemble(f"b.w #{entry:#x}", site), reason)
    b.patch(WARM_ATTACH, WARM_SITES[WARM_ATTACH], assemble(f"bl #{attach:#x}", WARM_ATTACH),
            "defer faulted PAW3950 warm attach to the native sensor worker")
    b.patch(WARM_STOP, WARM_SITES[WARM_STOP], assemble(f"bl #{stop:#x}", WARM_STOP),
            "retire in-flight PAW3950 warm restore before native PM stops SPI")
    for site, branch in ((WARM_SHUTDOWN_RELEASE, "b.w"), (WARM_STANDBY_RELEASE, "bl")):
        b.patch(site, WARM_SITES[site], assemble(f"{branch} #{release:#x}", site),
                "retain the sample gate until deferred PAW3950 warm recovery commits")
    return dict(bank0=bank0, probe=probe, attach=attach, apply=apply, suspend=suspend, shutdown=shutdown, stop=stop,
                release=release, spi=_spi_fence(b),
                event=WARM_EVENT)
