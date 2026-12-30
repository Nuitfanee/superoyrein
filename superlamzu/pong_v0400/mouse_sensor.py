"""PAW3950 settings on the PONG_ZERO 00.00.04.00 native worker."""

from functools import partial

from superlamzu.builds.common import assemble
from superlamzu.config import pong_settings
from superlamzu.platforms.thumb import call
from superlamzu.sensors import pong_fps, pong_lod, pong_recipe
from superlamzu.sensors.pong_sensor_spi import _bank_restore
from superlamzu.sensors.pong_sensor_worker import _write_timing_rows
from superlamzu.sensors.sensor_tune import install_transaction

READY, MODE, VARIANT, RIPPLE = 0x2300BC02, 0x2300BC00, 0x2300BBFF, 0x2300BBFB
QUEUE, SAMPLE_GATE = 0x2300A708, 0x2300A7A8
POST, WAIT_TO_POST, SET_GATE = 0x0E07C54C, 0x0E07C540, 0x0E08365E
WORKER, DISPATCH, SWITCH = 0x0E07CE90, 0x0E07CF06, 0x0E07CF0E
RELEASE_ARGS, RELEASE = 0x0E07CFE8, 0x0E07CFEC
STATE, STATE_BYTES = 0x2300B66C, 8
Q2, Q2_TAIL = 0x2300B5FF, 0x2300B729
SESSION_POINTER, GENERATION, LANDING_SNAPSHOT = 0x2300B675, 0x2300B678, 0x2300B67C
STANDBY_WRITE = 0x0E07CA28
NATIVE_LOAD, LOAD_SITE = 0x0E070E9C, 0x0E06C872
NATIVE_READ, NATIVE_WRITE = 0x0E070B30, 0x0E070B4C
LOD_PROFILE_GATE, LOD_REJECT = 0x0E06EDDE, 0x0E06E9CE
LOD_EVENT_APPLY, LOD_EVENT_QUALITY = 0x0E07D0F6, 0x0E07D11C
LOD_SPI_APPLY, LOD_SPI_SEQUENCE = 0x0E0835EE, 0x0E0835FC
EVENT, RESET_RECEIPT, REST_RECEIPT = 14, 0x10, 0x60

PATCH_SITES = {
    DISPATCH: bytes.fromhex("009b013b0c2b6cd8"),
    RELEASE: bytes.fromhex("06f037fb"),
    STANDBY_WRITE: bytes.fromhex("eef756ff"),
    LOAD_SITE: bytes.fromhex("04f013fb"),
    LOD_PROFILE_GATE: bytes.fromhex("00f07f02551e012d02d9072a7ff4f0ad"),
    LOD_EVENT_APPLY: bytes.fromhex("03f07f0357d4022b"),
    LOD_SPI_APPLY: bytes.fromhex("030610b5"),
}
NATIVE_GUARDS = {
    0x0E06B8D8: bytes.fromhex("38b5044616480d46"),
    0x0E06B948: bytes.fromhex("70b504461c480e46"),
    POST: bytes.fromhex("01460148fef778bc"),
    WAIT_TO_POST: bytes.fromhex("014806f011bc00bf"),
    SET_GATE: bytes.fromhex("d0e8ef3fc0e8e21f"),
    WORKER: bytes.fromhex("2de9f047b34fb44d"),
    0x0E07C6E4: bytes.fromhex("1fb51a4b1b7833b3"),
    LOD_SPI_SEQUENCE: bytes.fromhex("18217f20e8f76af9"),
}


def _patch(b, at, source, description):
    b.patch(at, PATCH_SITES[at], assemble(source, at), description)


def _enqueue(b, invoke):
    return b.code("pong_sensor_enqueue", [
        f"ldr r0,={READY:#x}", "ldrb r0,[r0]", "cbz r0,exit", "push {r4,lr}",
        "sub sp,#16", f"movs r0,#{EVENT}", "movs r1,#0", "strd r0,r1,[sp]",
        "str r1,[sp,#8]", "post:", "mov r0,sp", "movs r2,#0", "movs r3,#0",
        *invoke(POST), "cbz r0,queued", *invoke(WAIT_TO_POST), "b post",
        "queued:", "add sp,#16", "pop {r4,pc}", "exit:", "bx lr", ".ltorg",
    ])


def _worker(b, timing, overlay, invoke):
    current, next_mode = pong_recipe.CURRENT_MODE, pong_recipe.NEXT_MODE
    reload = pong_recipe.MODE_RELOAD
    # The original worker already owns SAMPLE_GATE and has stopped the
    # asynchronous burst before dispatch. Its message starts at the original SP.
    dispatch = b.code("pong_native_sensor_dispatch", [
        "push.w {r0-r5,r12,lr}", f"ldr r4,={STATE:#x}", "ldr r3,[sp,#32]",
        f"cmp r3,#{EVENT}", "beq.w requested", "cmp r3,#3", "beq mode", "cmp r3,#7",
        "beq ripple", "cmp r3,#9", "beq rest", "cmp r3,#1", "beq reset", "cmp r3,#10", "bne native",
        "reset:", f"movs r0,#{RESET_RECEIPT}", "b record",
        "mode:", "ldr r0,[sp,#36]", "cmp r0,#5", "beq mode5", "cmp r0,#4", "beq mode4",
        "subs r2,r0,#1", "cmp r2,#2", "bhi native", "lsls r0,#4", "adds r0,#1", "b fresh",
        "mode5:", "movs r0,#0x53", "b fresh",
        # Both .04.00 mode-4 recipes inherit the underlying native REST
        # registers, even on the first mode-4 recipe after mode 5.
        "mode4:", "ldr r0,[sp,#40]", "subs r2,r0,#1", "cmp r2,#1", "bhi native", "orr r0,r0,#0x40",
        "fresh:", f"orr r0,r0,#{reload}",
        "record:", f"strb r0,[r4,#{next_mode}]", "b native",
        # CPI event 2 posts a separate mode-4 event if a new variant is needed.
        # Apply after that native commit, never after the CPI event itself.
        "ripple:", f"ldrb r0,[r4,#{pong_recipe.DIRTY}]", f"tst r0,#{pong_recipe.HIGH_DPI_DIRTY}",
        "beq native", f"ldrb r0,[r4,#{pong_recipe.EFFECT}]", f"tst r0,#{pong_recipe.HIGH_DPI_MASK}",
        "beq native", "ldr r0,[sp,#36]", "cmp r0,#0", "it ne", "movne r0,#1",
        f"ldr r1,={RIPPLE:#x}", "strb r0,[r1]", "b release",
        "rest:", f"ldrb r0,[r4,#{pong_recipe.DIRTY}]", f"tst r0,#{pong_recipe.LANDING_DIRTY}",
        "beq native", "ldr r0,[sp,#36]", "cbz r0,native", f"movs r0,#{REST_RECEIPT}", "b record",
        "requested:", f"ldrb r0,[r4,#{current}]", "cbz r0,release", f"ldr r2,={MODE:#x}",
        "ldrb r2,[r2]", "lsrs r1,r0,#4", "cmp r1,r2", "it ne", f"movne r0,#{RESET_RECEIPT}",
        f"strb r0,[r4,#{next_mode}]",
        "release:", "pop.w {r0-r5,r12,lr}", f"b.w #{RELEASE_ARGS:#x}",
        "native:", "pop.w {r0-r5,r12,lr}", "ldr r3,[sp]", "subs r3,#1", "cmp r3,#12",
        "bhi.w failed", f"b.w #{SWITCH:#x}", "failed:", f"b.w #{RELEASE_ARGS:#x}", ".ltorg",
    ])

    release = b.code("pong_native_sensor_finish", [
        "push {r0-r6,lr}", f"ldr r2,={STATE:#x}", f"ldrb r0,[r2,#{next_mode}]",
        "cmp r0,#0", "beq.w native", "movs r3,#0", f"strb r3,[r2,#{next_mode}]",
        f"cmp r0,#{RESET_RECEIPT}", "beq reset_state", f"cmp r0,#{REST_RECEIPT}", "beq restore_rest",
        f"bic r4,r0,#{reload}", f"and r5,r0,#{reload}",
        f"strb r4,[r2,#{current}]",
        *(line for stage in (overlay, timing) for line in ("mov r0,r4", "mov r1,r5", *invoke(stage["finish"]))),
        "b native", "restore_rest:", f"ldrb r0,[r2,#{current}]", "cbz r0,native",
        f"movs r1,#{pong_recipe.SNAP_REST}", *invoke(overlay["finish"]), "b native",
        "reset_state:", "movs r0,#0", f"strb r0,[r2,#{current}]", *pong_recipe.pending_lines(),
        *invoke(timing["invalidate"]),
        "native:", "pop.w {r0-r6,lr}", f"b.w #{SET_GATE:#x}", ".ltorg",
    ])
    _patch(b, DISPATCH, (f"b.w #{dispatch:#x}", "nop", "nop"), "observe PONG .04.00 native sensor recipe work")
    _patch(b, RELEASE, f"bl #{release:#x}", "apply PONG .04.00 settings inside native sample gate")
    return dict(dispatch=dispatch, release=release, state=STATE, state_bytes=STATE_BYTES,
                stock_path="native", event=EVENT)


def install(b):
    from .mouse_ota import DRIVER_GUARDS
    from .mouse_sensor_checks import verify_lod, verify_saved, verify_sensor
    from .mouse_session import lookup

    for site, expected in NATIVE_GUARDS.items():
        if b.image.get(site, len(expected)) != expected:
            raise ValueError(f"PONG .04.00 PAW/worker preimage changed at {site:#x}")
    invoke = partial(call, target=b.target)
    enqueue = _enqueue(b, invoke)
    timing = pong_fps.install(b, transaction=_write_timing_rows(b, target=b.target), enqueue=enqueue,
                              lean=True, session_lookup=lookup, target=b.target)
    restore = _bank_restore(b, "pong_recipe_restore", target=b.target)
    transaction = install_transaction(b, b.target, restore, verify_bank=True)
    recipe_layout = pong_recipe.NativeRecipeLayout(
        b.target, STATE, STATE_BYTES, Q2, 10, 8, Q2_TAIL, SESSION_POINTER, LANDING_SNAPSHOT,
        RIPPLE, STANDBY_WRITE, PATCH_SITES[STANDBY_WRITE],
    )
    recipe = pong_recipe.install(b, generation=GENERATION, enqueue=enqueue, transaction=transaction,
                                 restore=restore, native_layout=recipe_layout)
    policy = _worker(b, timing, recipe, invoke)
    saved_layout = pong_settings.NativeSavedLayout(
        b.target, NATIVE_READ, NATIVE_WRITE, NATIVE_LOAD, LOAD_SITE, PATCH_SITES[LOAD_SITE],
        {**DRIVER_GUARDS,
         0x0E070C70: bytes.fromhex("fff76cfffff740ffd0630023905b080e00701a00"),
         NATIVE_LOAD: bytes.fromhex("f8b53a4cfff744ff50222146")},
    )
    saved = pong_settings.install(b, timing=timing, recipe=recipe, layout=saved_layout, session_lookup=lookup)
    lod = pong_lod.install(b, layout=pong_lod.NativeLodLayout(
        LOD_PROFILE_GATE, LOD_REJECT, LOD_EVENT_APPLY, LOD_EVENT_QUALITY, LOD_SPI_APPLY, LOD_SPI_SEQUENCE,
        PATCH_SITES,
    ))
    timing["persistence"] = recipe["persistence"] = "advanced-save"
    meta = dict(fps=timing, recipe=recipe, policy=policy, saved_settings=saved, lod=lod)
    return dict(**meta, handlers=(
        *pong_fps.command_lines(timing, target=b.target),
        pong_recipe.command_lines(recipe, target=b.target),
        pong_settings.handler(saved, target=b.target),
    ), checks={
        ("M-OP02", "M-OP05", "M-OP26"): partial(verify_sensor, metadata=meta),
        ("M-OP08", "P-SAVED"): partial(verify_saved, metadata=saved),
        "M-LOD": partial(verify_lod, metadata=lod),
    })
