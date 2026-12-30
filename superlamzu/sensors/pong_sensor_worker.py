"""Install the PONG PAW3950 queue consumer, recipe and CPI commit chain."""
from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_CPI_SITES, MOUSE_POLICY_STATE_BYTES, MOUSE_RECIPE_GENERATION, MOUSE_SESSION_POINTER,
    MOUSE_TIMER_READY,
)

from . import pong_ceilite as ce, pong_cpi, pong_fps, pong_recipe, pong_smoothing
from .sensor_tune import install_transaction
from .pong_sensor_spi import _bank_restore, _hold_optics, _optics_receipt, _optics_recovery, _warm_recovery
from .pong_sensor_state import (
    CE_RECIPE, CPI_HELD, EVENT, GATE, LOAD_PRIMASK, LOD_EVENT, LOD_PENDING, LOD_RECEIPT,
    MODE5_RECIPE, MODE5_WAIT, MODE5_WAIT_US, NATIVE_BUS_IDLE, NATIVE_MODE5, NATIVE_QUEUE_INIT, OPTICS, OPTICS_NATIVE,
    OPTICS_PENDING, POST, QUEUE_REBUILD_CALL, RATE_FLAG, READY, RECIPES, RECIPE_PENDING, REPOST, RIPPLE_CHOICE, RIPPLE_EVENT,
    RIPPLE_PENDING, RIPPLE_RECEIPT, SAVE_PRIMASK, SENSOR_BUSY, STATE, WAIT_TO_POST, WARM_PENDING, WORKER_DISPATCH,
    WORKER_EVENT_STACK, WORKER_RELEASE,
    WARM_REST, WORKER_SWITCH, WORK_ACTIVE, WORK_BITS, WORK_HELD, WORK_PAUSED, WORK_RETIRED, _patch, _rate_flag,
    _request, _retire_work, _thumb_call, _thumb_tail,
)


def _overlay(low):
    return bytes((5, 0x44, 5, 0x45,
                  0, 0x4F, low, 0x57, 0, 0x4E, 0, 2,
                  0, 0x52, low, 0x57, 0, 0x51, 0, 2, 0, 0x47, 0, 1))


def _config_enqueue(b):
    return b.code("pong_sensor_enqueue", [
        f"ldr r0,={READY:#x}", "ldrb r0,[r0]", "cbz r0,out", "push {r4,lr}",
        "sub sp,#16", f"movs r0,#{EVENT}", "movs r1,#0", "strd r0,r1,[sp]",
        "str r1,[sp,#8]", "post:", "mov r0,sp", "movs r2,#0", "movs r3,#0",
        *_thumb_call(POST), "cbz r0,queued", *_thumb_call(WAIT_TO_POST), "b post",
        "queued:", "add sp,#16", "pop {r4,pc}", "out:", "bx lr", ".ltorg",
    ])


def _write_timing_rows(b, *, target=MOUSE):
    # These rows are write-only: bank, address, reserved, value.
    return b.code("pong_fps_write_rows", [
        "push {r4-r8,lr}", "mov r4,r0", "mov r5,r1", "movs r6,#255",
        "row:", "ldrb r1,[r4]", "cmp r1,r6", "beq selected", "mov r6,r1",
        "movs r0,#127", *call(target.WR, target=target), "cbz r0,failed",
        "selected:", "ldrb r0,[r4,#1]", "ldrb r1,[r4,#3]", *call(target.WR, target=target), "cbz r0,failed",
        "adds r4,#4", "subs r5,#1", "bne row", "movs r7,#1", "b restore",
        "failed:", "movs r7,#0", "restore:", "movs r5,#3",
        "bank0:", "movs r0,#127", "movs r1,#0", *call(target.WR, target=target), "cbnz r0,done",
        "subs r5,#1", "bne bank0", "movs r7,#2", "done:", "mov r0,r7", "pop {r4-r8,pc}",
    ])


def _native_worker(b, enqueue, *, fps=False, recipe=False):
    # Keep the native jump table and CPI commits; event 14 owns overlay work.
    current, next_mode = pong_recipe.CURRENT_MODE, pong_recipe.NEXT_MODE
    m4_probe, m4_forced, reset, rest_on = 0x08, 0x04, 0x10, 0x60
    fresh, prior_rest = pong_recipe.MODE_RELOAD, pong_recipe.REST_UPDATE
    event_at = 32 + WORKER_EVENT_STACK
    mode_at = event_at + 4
    variant_at_release = 24 + WORKER_EVENT_STACK + 8
    timing = pong_fps.install(b, transaction=_write_timing_rows(b), enqueue=enqueue, lean=True) if fps else None
    overlay = None
    if recipe:
        restore = _bank_restore(b, "pong_recipe_restore")
        transaction = install_transaction(b, MOUSE, restore, verify_bank=True)
        overlay = pong_recipe.install(b, generation=MOUSE_RECIPE_GENERATION, enqueue=enqueue,
                                      transaction=transaction, restore=restore)
    check_optics = ([
        f"cmp r3,#{RIPPLE_EVENT}", "beq ripple", "cmp r3,#9", "beq rest_on",
    ] if overlay else [])
    handle_optics = ([
        # Shadow the independent stock Ripple selection while the override is active.
        "ripple:", f"ldrb r0,[r4,#{pong_recipe.DIRTY}]", f"tst r0,#{pong_recipe.HIGH_DPI_DIRTY}", "beq native",
        f"ldrb r0,[r4,#{pong_recipe.EFFECT}]", f"tst r0,#{pong_recipe.HIGH_DPI_MASK}", "beq native",
        f"ldr r0,[sp,#{mode_at}]", "cmp r0,#0", "it ne", "movne r0,#1",
        f"ldr r1,={RIPPLE_CHOICE:#x}", "strb r0,[r1]", "b requested_release",
        "rest_on:", f"ldrb r0,[r4,#{pong_recipe.DIRTY}]", f"tst r0,#{pong_recipe.LANDING_DIRTY}", "beq native",
        f"ldr r0,[sp,#{mode_at}]", "cmp r0,#0", "beq native",
        f"movs r0,#{rest_on}", "b record",
    ] if overlay else [])
    dispatch = b.code("pong_native_sensor_dispatch", [
        "push.w {r0-r5,r12,lr}", f"ldr r4,={STATE:#x}", f"ldr r3,[sp,#{event_at}]",
        f"cmp r3,#{EVENT}", "beq.w requested", "cmp r3,#2", "beq cpi", "cmp r3,#3", "beq native_mode",
        *check_optics,
        "cmp r3,#1", "beq reset_event", "cmp r3,#10", "bne native",
        "reset_event:", f"movs r0,#{reset}", "b record", "native_mode:",
        f"ldr r0,[sp,#{mode_at}]", "cmp r0,#5", "beq mode5", "cmp r0,#4", "beq mode4",
        "subs r2,r0,#1", "cmp r2,#2", "bhi native", "lsls r0,#4", "adds r0,#1", "b reload",
        "mode5:", "movs r0,#0x53", "b reload",
        "mode4:", f"movs r0,#{m4_probe | m4_forced}", "b note_rest",
        "cpi:", f"ldr r2,={pong_cpi.MODE:#x}", "ldrb r2,[r2]", "cmp r2,#4", "bne native",
        f"movs r0,#{m4_probe}", "b variant",
        "note_rest:", f"ldr r2,={pong_cpi.VARIANT:#x}", "ldrb r2,[r2]", "cmp r2,#3",
        "it eq", f"orreq r0,r0,#{fresh}",
        "variant:", f"ldr r2,={pong_cpi.VARIANT:#x}", "ldrb r2,[r2]", "and r2,r2,#3", "orrs r0,r2", "b record",
        "reload:", f"orr r0,r0,#{fresh}", "record:", f"strb r0,[r4,#{next_mode}]", "b native",
        *handle_optics,
        "requested:", f"ldrb r0,[r4,#{current}]", "cbz r0,requested_release",
        f"ldr r2,={pong_cpi.MODE:#x}", "ldrb r2,[r2]", "lsrs r1,r0,#4", "cmp r1,r2",
        "beq store_requested", f"movs r0,#{reset}", "store_requested:", f"strb r0,[r4,#{next_mode}]",
        "requested_release:",
        "pop.w {r0-r5,r12,lr}", *_thumb_tail(WORKER_RELEASE),
        "native:", "pop.w {r0-r5,r12,lr}", f"ldr r3,[sp,#{WORKER_EVENT_STACK}]", "subs r3,#1", "cmp r3,#12",
        "bls switch", *_thumb_tail(WORKER_RELEASE), "switch:", *_thumb_tail(WORKER_SWITCH), ".ltorg",
    ])
    release = b.code("pong_native_sensor_finish", [
        "push {r2-r6,lr}", f"ldr r2,={STATE:#x}", f"ldrb r0,[r2,#{next_mode}]", "cmp r0,#0", "beq.w native",
        "movs r3,#0", f"strb r3,[r2,#{next_mode}]",
        *((f"cmp r0,#{rest_on}", "beq restore_rest") if overlay else ()),
        f"tst r0,#{m4_probe}", "beq known_mode",
        # The native CPI event chose the actual variant before its native commit.
        f"ldr r4,={pong_cpi.VARIANT:#x}", "ldrb r4,[r4]", "subs r3,r4,#1", "cmp r3,#1", "bhi native",
        "and r1,r0,#3", "cmp r1,r4", "bne native_m4", f"tst r0,#{m4_forced}", "beq native",
        f"ldr r1,[sp,#{variant_at_release}]", "cmp r1,r4", "bne native",
        "native_m4:", "orr r4,r4,#0x40", f"movs r5,#{fresh}", f"tst r0,#{fresh}",
        "it ne", f"orrne r5,r5,#{prior_rest}", "b apply",
        "known_mode:", f"cmp r0,#{reset}", "beq reset_state", f"bic r4,r0,#{fresh}", f"and r5,r0,#{fresh}",
        "apply:", f"strb r4,[r2,#{current}]",
        *(line for stage in (overlay, timing) if stage for line in
          ("mov r0,r4", "mov r1,r5", *_thumb_call(stage["finish"]))),
        "b native",
        *(("restore_rest:", f"ldrb r0,[r2,#{current}]", "cbz r0,native",
           f"movs r1,#{pong_recipe.SNAP_REST}", *_thumb_call(overlay["finish"]), "b native") if overlay else ()),
        "reset_state:", "movs r0,#0", f"strb r0,[r2,#{current}]",
        *(pong_recipe.pending_lines() if overlay else ()),
        *(_thumb_call(timing["invalidate"]) if timing else ()),
        "native:", "pop.w {r2-r6,lr}", *_thumb_tail(NATIVE_BUS_IDLE), ".ltorg",
    ])
    _patch(b, WORKER_DISPATCH, (f"b.w #{dispatch:#x}", "nop", "nop"),
           "observe native sensor recipes and admit explicit overlay requests")
    _patch(b, WORKER_RELEASE, f"bl #{release:#x}", "apply selected sensor overrides before native release")
    return (dict(dispatch=dispatch, release=release, state=STATE, state_bytes=MOUSE_POLICY_STATE_BYTES,
                 stock_path="native", event=EVENT), timing, overlay)


def _worker(b, enqueue, *, fps=False, smoothing=False, cpi=False, warm_recovery=False, motion=False):
    if warm_recovery:
        if MOUSE_POLICY_STATE_BYTES != OPTICS + 1 or STATE + MOUSE_POLICY_STATE_BYTES > MOUSE_SESSION_POINTER - 1:
            raise ValueError("PONG sensor state overlaps the aligned shared pointer")
        if not cpi:  # Full CPI installation already checks the native sites.
            pong_cpi.native_guards(b.image)
    restore = _bank_restore(b, "pong_policy_restore")
    txn = install_transaction(b, MOUSE, restore, verify_bank=True)
    cpi = pong_cpi.install(b, transaction=txn, warm_pending=WARM_PENDING if warm_recovery else 0) if cpi else None
    timing = pong_fps.install(b, transaction=txn, enqueue=enqueue) if fps else None
    landing = pong_smoothing.install(b, transaction=txn, enqueue=enqueue) if smoothing else None
    stages = tuple(stage for stage in (landing, timing) if stage is not None)
    invalidate = [line for stage in stages for line in _thumb_call(stage["invalidate"])]
    normal = b.alloc("pong_policy_normal_rows", _overlay(0x4F))
    high = b.alloc("pong_policy_high_rows", _overlay(0x95))
    ceilite, ce_count = ce.allocate_rows(b)
    recipes = b.alloc("pong_policy_native_recipes", b"".join(
        (address | 1).to_bytes(4, "little") for address in RECIPES), alignment=4)
    # Rebuilding the radio queues invalidates readback, not the PAW mode.
    # Only sensor reset/PM may retire the recipe used for the next SET.
    retire_readback = b.code("pong_policy_retire_readback", [
        *(("push {r0,lr}",) if stages else ()),
        f"ldr r1,={STATE:#x}", SAVE_PRIMASK, "cpsid i", "movs r2,#0",
        "strb r2,[r1,#1]", "strh r2,[r1,#2]",
        "cbnz r0,keep_recipe",
        *(("ldrb r3,[r1,#6]", f"tst r3,#{RECIPE_PENDING}", "it eq", "strbeq r2,[r1,#4]")
          if warm_recovery else ("strb r2,[r1,#4]",)),
        "keep_recipe:", *_retire_work("r2", "r1"), f"bic r2,r2,#{RATE_FLAG | REPOST}", "strb r2,[r1,#5]",
        LOAD_PRIMASK, *invalidate, "pop {r0,pc}" if stages else "bx lr", ".ltorg",
    ])
    retire = b.code("pong_policy_retire", ["movs r0,#0", *_thumb_tail(retire_readback)])
    recovery = _warm_recovery(b, restore, retire, motion=motion) if warm_recovery else None
    if recovery:
        recovery["native_optics"] = dict(restore=_optics_recovery(b, txn), state_address=STATE + OPTICS, state_bytes=1)
    mark_page_unknown = [
        *((SAVE_PRIMASK, "cpsid i") if recovery else ()),
        *(("ldrb r0,[r4,#6]", f"orr r0,r0,#{pong_cpi.PAGE_UNKNOWN}") if cpi or recovery
          else (f"movs r0,#{pong_cpi.PAGE_UNKNOWN}",)),
        "strb r0,[r4,#6]", *((LOAD_PRIMASK,) if recovery else ()),
    ]
    landing_fault = (["bne landing_failed", *mark_page_unknown, "landing_failed:"] if recovery
                     else ["itt eq", "moveq r0,#1", "strbeq r0,[r4,#6]"])
    # Both rate work and the worker itself may retry one pending post. The
    # native nonblocking queue API owns the sleep/wake and BASEPRI protocol.
    post_rate = b.code("pong_policy_post_rate", [
        "push {r4,lr}", f"ldr r4,={STATE:#x}", SAVE_PRIMASK, "cpsid i",
        "ldrb r0,[r4,#5]", f"tst r0,#{REPOST}", "beq out",
        f"ldr r1,={READY:#x}", "ldrb r1,[r1]", "cbz r1,out",
        f"bic r0,r0,#{REPOST}", "strb r0,[r4,#5]", LOAD_PRIMASK,
        "sub sp,#16", f"movs r0,#{EVENT}", "movs r1,#0", "strd r0,r1,[sp]",
        "str r1,[sp,#8]", "mov r0,sp", "movs r2,#0", "movs r3,#0", *_thumb_call(POST),
        "add sp,#16", "cbz r0,done", SAVE_PRIMASK, "cpsid i",
        "ldrb r0,[r4,#5]", f"orr r0,r0,#{REPOST}", "strb r0,[r4,#5]",
        "out:", LOAD_PRIMASK, "done:", "pop {r4,pc}", ".ltorg",
    ])
    retire_rate = b.code("pong_policy_retire_rate", [
        f"ldr r1,={STATE:#x}", SAVE_PRIMASK, "cpsid i", "movs r0,#0",
        "ldrb r2,[r1,#4]", f"cmp r2,#{CE_RECIPE}", "bne out",
        *_request("r2", "r1"), f"tst r2,#{P.TUNE_CE_LITE}", "beq out",
        "strb r0,[r1,#1]", "strb r0,[r1,#2]", *_retire_work("r2", "r1"),
        f"orr r2,r2,#{REPOST}", "strb r2,[r1,#5]", "movs r0,#1",
        "out:", LOAD_PRIMASK, "bx lr", ".ltorg",
    ])
    begin = b.code("pong_policy_begin", [
        *(("push {r0,lr}", *(line for stage in stages for line in _thumb_call(stage["begin"])),
           "pop.w {r0,lr}") if stages else ()),
        f"ldr r1,={STATE:#x}", SAVE_PRIMASK, "cpsid i", "strb r0,[r1,#4]",
        *_rate_flag("r2", "r3"), f"orr r2,r2,#{WORK_ACTIVE}",
        *(("ldrb r3,[r1,#5]", f"and r3,r3,#{WORK_HELD | CPI_HELD | WORK_RETIRED | WORK_PAUSED}", "orrs r2,r3")
          if recovery else ()),
        "strb r2,[r1,#5]",
        "movs r0,#0", "strb r0,[r1,#1]", "strb r0,[r1,#2]", *_request("r0", "r1"),
        LOAD_PRIMASK, "bx lr", ".ltorg",
    ])
    finish = b.code("pong_policy_finish", [
        "push {r4-r7,r10,lr}", f"ldr r4,={STATE:#x}", "mov r5,r0", "mov r7,r1", "mov r6,r2",
        *(("ldrb r0,[r4,#6]", f"tst r0,#{WARM_PENDING}", "bne.w abort") if recovery else ()),
        *_thumb_call(restore), "cmp r0,#0", "beq.w unsafe",
        "ldrb r0,[r4,#5]", f"ands r0,r0,#{WORK_BITS}", f"cmp r0,#{WORK_ACTIVE}", "bne.w abort",
        "cmp r7,#0", "beq.w failed",
        *(("mov r0,r5", *_thumb_call(landing["finish"]), "cmp r0,#1", "beq overlays",
           "cmp r0,#2", *landing_fault,
           *(_thumb_call(timing["invalidate"]) if timing else ()),
           "movs r7,#3", "movs r6,#0", "b.w publish", "overlays:") if landing else ()),
        f"ldr r0,={normal:#x}", "cmp r5,#0x42", "beq high",
        "cmp r5,#0x53", "bne transact", "high:", f"ldr r0,={high:#x}",
        "transact:", "movs r1,#6", f"and r2,r6,#{P.TUNE_FIX_AB}", *_thumb_call(txn),
        "cmp r0,#2", "beq.w unsafe", "cmp r0,#0", "beq.w failed",
        "movs r7,#2", "mov r10,r6", f"and r6,r6,#{P.TUNE_FIX_AB}",
        f"cmp r5,#{CE_RECIPE}", "bne timing", "ldrb r0,[r4,#5]",
        f"tst r0,#{RATE_FLAG}", "ite ne", f"andne r2,r10,#{P.TUNE_CE_LITE}", "moveq r2,#0",
        "orrs r6,r2", "lsrs r2,#2", f"ldr r0,={ceilite:#x}", f"movs r1,#{ce_count}",
        *_thumb_call(txn), "cmp r0,#2", "beq unsafe", "cbz r0,failed",
        "timing:", *(("mov r0,r5", *_thumb_call(timing["finish"]), "cmp r0,#2", "beq unsafe")
                     if timing else ()),
        # A warm replay with a session must also confirm its FPS transaction.
        *(("cmp r0,#0", "bne publish", "ldrb r1,[r4,#6]", f"tst r1,#{RECIPE_PENDING}",
           "beq publish", *lookup("r1"), "bne failed") if timing and recovery else ()),
        "b publish",
        "unsafe:", *mark_page_unknown, "failed:", "movs r7,#3", "movs r6,#0",
        "abort:", *invalidate,
        "publish:", SAVE_PRIMASK, "cpsid i", "ldrb r0,[r4,#5]", f"and r1,r0,#{WORK_BITS}",
        f"cmp r1,#{WORK_ACTIVE}", "bne stale",
        f"cmp r5,#{CE_RECIPE}", "bne checked_rate", *_request("r1", "r4"),
        f"tst r1,#{P.TUNE_CE_LITE}", "beq checked_rate",
        *_rate_flag("r1", "r2"), "eors r1,r0", f"tst r1,#{RATE_FLAG}", "beq checked_rate",
        f"orr r0,r0,#{REPOST}", "b stale",
        "checked_rate:",
        *(("cmp r7,#2", "bne keep_pending", "ldrb r1,[r4,#6]", f"bic r1,r1,#{RECIPE_PENDING}",
           "strb r1,[r4,#6]", "keep_pending:") if recovery else ()),
        f"and r1,r0,#{RATE_FLAG}", "orrs r7,r1",
        "strb r6,[r4,#1]", "strb r7,[r4,#2]", "strb r5,[r4,#3]",
        "stale:", f"bic r0,r0,#{WORK_BITS | RATE_FLAG}", "strb r0,[r4,#5]",
        LOAD_PRIMASK, "pop {r4-r7,r10,pc}",
        ".ltorg",
    ])
    core = b.code("pong_policy_apply", [
        "push {r4-r7,r10,lr}", "mov r5,r0", *_thumb_call(begin), "mov r6,r0",
        "lsrs r1,r5,#4", "subs r1,#1", "cmp r5,#0x42", "it eq", "addeq r1,#1",
        f"ldr r2,={recipes:#x}", "ldr.w r2,[r2,r1,lsl #2]", "blx r2", "mov r1,r0",
        *((f"ldr r2,={STATE:#x}", "ldrb r2,[r2,#6]", f"tst r2,#{WARM_PENDING}", "bne finish")
          if recovery else ()),
        "cmp r5,#0x41", "blo finish", f"ldr r2,={pong_cpi.VARIANT:#x}", "and r0,r5,#15",
        "strb r0,[r2]", "finish:", "mov r0,r5", "mov r2,r6", "pop.w {r4-r7,r10,lr}",
        *_thumb_tail(finish), ".ltorg",
    ])
    if cpi:
        event = pong_cpi.install_event(b, metadata=cpi, recipe=core, warm_pending=WARM_PENDING if recovery else 0,
                                      recipe_pending=RECIPE_PENDING if recovery else 0)
        cpi["event"] = event
        final_cpi = [
            *pong_cpi.requested_pair(), *_thumb_call(cpi["apply"]), f"ldr r4,={STATE:#x}",
            *((SAVE_PRIMASK, "cpsid i", "ldrb r1,[r4,#6]", f"tst r1,#{WARM_PENDING}",
               "bne cpi_interrupted") if recovery else ()),
            f"cmp r0,#{pong_cpi.VERIFIED}", "beq cpi_verified",
            f"cmp r0,#{pong_cpi.PAGE_FAULT}", "ite eq",
            f"moveq r2,#{pong_cpi.CPI_BLOCKED | pong_cpi.PAGE_UNKNOWN}",
            f"movne r2,#{pong_cpi.CPI_BLOCKED}",
            *((f"and r1,r1,#{RECIPE_PENDING}", "orrs r2,r1") if recovery else ()),
            "strb r2,[r4,#6]", "movs r1,#0", "b cpi_done", "cpi_verified:",
            *((f"bic r1,r1,#{pong_cpi.CPI_BLOCKED}", "strb r1,[r4,#6]") if recovery else ()),
            "movs r1,#1", "cpi_done:",
            *((LOAD_PRIMASK,) if recovery else ()),
        ]
    else:
        final_cpi = [
            *pong_cpi.requested_pair(), "cmp r0,#50", "blo cpi_missing", "cmp r1,#50", "blo cpi_missing",
            "movs r2,#50", ".hword 0xfbb0,0xf6f2,0xfbb1,0xf7f2",
            "subs r6,#1", "subs r7,#1",
            *(line for reg, axis, upper in ((0x48, "r6", False), (0x49, "r6", True),
                                            (0x4A, "r7", False), (0x4B, "r7", True))
              for line in (f"{'lsrs' if upper else 'uxtb'} r1,{axis}" + (",#8" if upper else ""),
                           f"movs r0,#{reg}", *_thumb_call(MOUSE.WR))),
            "movs r1,#1", "movs r0,#0x47", *_thumb_call(MOUSE.WR), "mov r1,r0",
            "b cpi_result", "cpi_missing:", "movs r1,#0", "cpi_result:", f"ldr r4,={STATE:#x}",
        ]
    # Mode 5 joins the native event-2 CPI path; take ownership before that join.
    complete5 = b.code("pong_policy_complete_mode5", [
        "push {r4,r6,r7,lr}", *final_cpi, *_request("r2", "r4"), "movs r0,#0x53", *_thumb_call(finish),
        "out:", "pop {r4,r6,r7,pc}",
        *(("cpi_interrupted:", f"orr r1,r1,#{pong_cpi.CPI_BLOCKED}", "strb r1,[r4,#6]",
           *pong_cpi.unverified_status("cpi_no_session"), LOAD_PRIMASK, "b out") if recovery and cpi else ()),
        ".ltorg",
    ])
    commit5 = b.code("pong_policy_commit_mode5", [*_thumb_call(complete5), *_thumb_tail(WORKER_RELEASE), ".ltorg"])
    commit_site = pong_cpi.MODE5_RESTORE
    b.patch(commit_site, MOUSE_CPI_SITES[commit_site], assemble(f"b.w #{commit5:#x}", commit_site),
            "verify the mode 5 CPI restore before applying overlays")
    reapply5 = None
    if recovery and cpi:
        reapply5 = b.code("pong_policy_reapply_mode5", [
            "push {r4,lr}", "movs r0,#0x53", *_thumb_call(begin), *_thumb_call(MODE5_RECIPE),
            f"ldr r3,={STATE:#x}", "ldrb r3,[r3,#6]", f"tst r3,#{WARM_PENDING}", "bne out",
            f"ldr r3,={pong_cpi.VARIANT:#x}", "movs r2,#3", "strb r2,[r3]",
            f"movw r0,#{MODE5_WAIT_US}", *_thumb_call(MODE5_WAIT), *_thumb_call(complete5),
            "out:", "pop {r4,pc}", ".ltorg",
        ])
    cpi_preflight, cpi_dispatch = [], []
    event_at = 24 + WORKER_EVENT_STACK
    axis_x_at, axis_y_at = event_at + 4, event_at + 8
    cpi_hold = ([
        SAVE_PRIMASK, "cpsid i", "ldrb r2,[r4,#5]", f"orr r2,r2,#{CPI_HELD}", "strb r2,[r4,#5]", LOAD_PRIMASK,
    ] if recovery and cpi else [])
    needed = pong_cpi.PAGE_UNKNOWN | pong_cpi.CPI_BLOCKED | WARM_PENDING
    if cpi:
        cpi_preflight = [
            f"ldr r3,[sp,#{event_at}]", f"cmp r3,#{pong_cpi.EVENT}", "beq.w queued_cpi",
            f"tst r0,#{pong_cpi.CPI_BLOCKED}", "beq bank",
            *cpi_hold, *pong_cpi.requested_pair(), *_thumb_call(event), "ldrb r0,[r4,#6]",
            f"tst r0,#{needed}", "bne.w release", "bank:",
        ]
        cpi_dispatch = [
            "queued_cpi:", *cpi_hold, f"ldr r0,[sp,#{axis_x_at}]", f"ldr r1,[sp,#{axis_y_at}]",
            *_thumb_call(event), "b release",
        ]
    reapply = ([
        f"tst r0,#{RECIPE_PENDING}", "beq checked_recipe",
        f"tst r0,#{pong_cpi.PAGE_UNKNOWN}", "beq recipe_bank",
        *_thumb_call(restore), "cmp r0,#0", "beq.w release",
        SAVE_PRIMASK, "cpsid i", "ldrb r0,[r4,#6]", f"tst r0,#{WARM_PENDING}", "itt eq",
        f"biceq r0,r0,#{pong_cpi.PAGE_UNKNOWN}", "strbeq r0,[r4,#6]", LOAD_PRIMASK,
        f"tst r0,#{WARM_PENDING}", "bne.w release",
        "recipe_bank:", "ldrb r0,[r4,#4]",
        "cmp r0,#0x53", "bne reapply_recipe",
        *([*cpi_hold, *_thumb_call(reapply5), "b recovered"] if reapply5 is not None else ["b.w mode5"]),
        "reapply_recipe:",
        *((f"ldrb r1,[r4,#6]", f"tst r1,#{pong_cpi.CPI_BLOCKED}", "beq recipe_ready",
           *cpi_hold, *pong_cpi.requested_pair(), *_thumb_call(event), "ldrb r0,[r4,#6]",
           f"tst r0,#{needed}", "bne.w release", "ldrb r0,[r4,#4]",
           "recipe_ready:", "cmp r0,#0x41", "beq select_variant", "cmp r0,#0x42", "bne replay",
           "select_variant:", "and r0,r0,#15", *_thumb_call(cpi["variant"]), "orr r0,r0,#0x40", "replay:") if cpi else ()),
        *_thumb_call(core),
        "recovered:", "ldrb r0,[r4,#6]", f"tst r0,#{RECIPE_PENDING | needed}", "bne.w release",
        f"ldr r2,={pong_cpi.MODE:#x}", "ldrb r1,[r2]", "cbnz r1,checked_recipe",
        "ldrb r1,[r4,#4]", "lsrs r1,#4", "strb r1,[r2]", "checked_recipe:",
    ] if recovery else [])
    recover_optics = ([
        f"ldrb r0,[r4,#{OPTICS}]", f"tst r0,#{OPTICS_PENDING}", "beq dispatch_event",
        *_thumb_call(recovery["native_optics"]["restore"]),
        "ldrb r0,[r4,#6]", f"tst r0,#{pong_cpi.PAGE_UNKNOWN | WARM_PENDING}", "bne.w release",
        f"ldr r3,[sp,#{event_at}]", f"cmp r3,#{LOD_EVENT}", "beq.w release",
        f"cmp r3,#{RIPPLE_EVENT}", "beq.w release",
        "dispatch_event:",
    ] if recovery else [])
    dispatch = b.code("pong_policy_worker", [
        "push {r0-r4,lr}", f"ldr r4,={STATE:#x}", "ldrb r0,[r4,#6]",
        *((SAVE_PRIMASK, "cpsid i", "ldrb r1,[r4,#5]", *_optics_receipt(), f"tst r1,#{WORK_PAUSED}", "beq claim",
           f"ldr r2,={MOUSE_TIMER_READY:#x}", "ldrb r2,[r2]", "cmp r2,#0", "bne claim",
           LOAD_PRIMASK, "b release",
           "claim:", f"bic r1,r1,#{WORK_PAUSED}", f"orr r1,r1,#{WORK_HELD}", "strb r1,[r4,#5]", LOAD_PRIMASK,
           "ldrb r0,[r4,#6]", f"tst r0,#{WARM_PENDING}", "beq checked_warm", *_thumb_call(recovery["apply"]),
           "cmp r0,#0", "beq.w release", "ldrb r0,[r4,#6]", "checked_warm:", *reapply) if recovery else ()),
        *cpi_preflight, f"tst r0,#{pong_cpi.PAGE_UNKNOWN}", "beq admit",
        *_thumb_call(restore), "cmp r0,#0", "beq.w release",
        *((SAVE_PRIMASK, "cpsid i", "ldrb r0,[r4,#6]", f"tst r0,#{WARM_PENDING}",
           "bne keep_warm", f"bic r0,r0,#{pong_cpi.PAGE_UNKNOWN}", "strb r0,[r4,#6]",
           "keep_warm:", LOAD_PRIMASK, "cmp r0,#0", "bne.w release") if recovery
          else ("movs r0,#0", "strb r0,[r4,#6]")),
        "admit:", *recover_optics, f"ldr r3,[sp,#{event_at}]", f"cmp r3,#{EVENT}", "beq.w requested", "cmp r3,#1",
        "beq.w invalidate", "cmp r3,#10", "beq.w invalidate", "cmp r3,#3", "bne.w native",
        f"ldr r0,[sp,#{axis_x_at}]", "cmp r0,#5",
        "beq.w mode5", "subs r2,r0,#1", "cmp r2,#3", "bhi.w native", "cmp r0,#4",
        "bne low_variant", f"ldr r1,[sp,#{axis_y_at}]", "subs r2,r1,#1", "cmp r2,#1", "bhi.w native",
        *(("mov r0,r1", *_thumb_call(cpi["variant"]), "mov r1,r0", "movs r0,#4") if cpi else ()),
        "b recipe", "low_variant:", "movs r1,#1", "recipe:", "orr r0,r1,r0,lsl #4",
        "b apply", "requested:", "ldrb r0,[r4,#4]", "cmp r0,#0", "beq.w release", "cmp r0,#0x53", "beq mode5",
        "apply:", *_thumb_call(core), "b release",
        "mode5:", *cpi_hold, *(_thumb_call(cpi["invalidate"]) if cpi else ()),
        "movs r0,#0x53", *_thumb_call(begin), "pop.w {r0-r4,lr}", *_thumb_tail(NATIVE_MODE5),
        "invalidate:", *_thumb_call(retire), *(_thumb_call(cpi["invalidate"]) if cpi else ()),
        "native:",
        *((f"ldr r2,[sp,#{event_at}]", f"cmp r2,#{LOD_EVENT}", "beq native_optics", f"cmp r2,#{RIPPLE_EVENT}",
           "bne native_dispatch", "native_optics:", SAVE_PRIMASK, "cpsid i", f"ldrb r2,[r4,#{OPTICS}]",
           f"orr r2,r2,#{OPTICS_NATIVE}", f"strb r2,[r4,#{OPTICS}]", LOAD_PRIMASK, "native_dispatch:")
          if recovery else ()),
        "pop.w {r0-r4,lr}", f"ldr r3,[sp,#{WORKER_EVENT_STACK}]", "subs r3,#1", "cmp r3,#12",
        "bls native_switch", *_thumb_tail(WORKER_RELEASE), "native_switch:", *_thumb_tail(WORKER_SWITCH),
        *cpi_dispatch,
        "release:", "pop.w {r0-r4,lr}", *_thumb_tail(WORKER_RELEASE), ".ltorg",
    ])
    _patch(b, WORKER_DISPATCH, (f"b.w #{dispatch:#x}", "nop", "nop"),
           "run PONG policy work only after native acquisition of the PAW bus and sample gate")
    release = b.code("pong_policy_release", [
        f"ldr r2,={STATE:#x}",
        *((SAVE_PRIMASK, "cpsid i", f"ldrb r3,[r2,#{OPTICS}]", f"tst r3,#{OPTICS_NATIVE}", "bne optics_retire",
           *_hold_optics("r3"), "optics_retire:", f"bic r3,r3,#{OPTICS_NATIVE}", f"tst r3,#{LOD_PENDING}",
           "it eq", f"biceq r3,r3,#{LOD_RECEIPT}", f"tst r3,#{RIPPLE_PENDING}", "it eq", f"biceq r3,r3,#{RIPPLE_RECEIPT}",
           f"tst r3,#{OPTICS_PENDING}", "it eq", "moveq r3,#0", f"strb r3,[r2,#{OPTICS}]",
           "ldrb r3,[r2,#5]", f"bic r3,r3,#{WORK_HELD | CPI_HELD | WORK_RETIRED}",
           "strb r3,[r2,#5]", LOAD_PRIMASK, f"tst r3,#{WORK_PAUSED}", "bne blocked") if recovery else ()),
        "ldrb r2,[r2,#5]", f"tst r2,#{REPOST}", "beq gate",
        "push {r0-r4,lr}", *_thumb_call(post_rate), "pop.w {r0-r4,lr}",
        "gate:", f"ldr r2,={STATE:#x}",
        *((SAVE_PRIMASK, "cpsid i", "ldrb r3,[r2,#5]", f"tst r3,#{WORK_PAUSED}", "bne locked",
           f"ldrb r3,[r2,#{OPTICS}]", f"tst r3,#{OPTICS_PENDING}", "bne locked",
           "ldrb r2,[r2,#6]", "cbnz r2,locked", "push.w {r4,r5,r12,lr}", "mov r4,r12",
           *_thumb_call(NATIVE_BUS_IDLE), ".hword 0xf384,0x8810", "pop.w {r4,r5,r12,pc}", "locked:", LOAD_PRIMASK)
          if recovery else ("ldrb r2,[r2,#6]", "cbnz r2,blocked", *_thumb_tail(NATIVE_BUS_IDLE))),
        "blocked:", f"ldr r0,={SENSOR_BUSY:#x}", "movs r1,#0", *_thumb_tail(GATE), ".ltorg",
    ])
    _patch(b, WORKER_RELEASE, f"bl #{release:#x}", "keep native sampling gate closed when PAW3950 bank is unknown")
    warm = b.code("pong_policy_warm", [
        "push {r0,lr}", "movs r0,#2", *_thumb_call(retire_readback), "pop.w {r0,lr}",
        *_thumb_tail(NATIVE_QUEUE_INIT),
    ])
    _patch(b, QUEUE_REBUILD_CALL, f"bl #{warm:#x}", "invalidate PONG sensor readback on native queue rebuild")
    rate_edge = ce.install_rate_hook(b, retire_rate, post_rate)
    return (dict(restore=restore, transaction=txn, apply=core, finish=finish, commit5=commit5, commit_site=commit_site,
                 dispatch=dispatch, release=release, warm=warm, rate_edge=rate_edge,
                 rate_post=post_rate, rate_retire=retire_rate, ce_rates=[2000, 4000],
                 ce_recipe=CE_RECIPE, ce_rows=ce_count,
                 **({"warm_recovery": recovery} if recovery else {})), timing, landing, cpi)
