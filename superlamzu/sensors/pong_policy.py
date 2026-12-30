"""PONG Mouse admission, configuration dispatch and SLZ1 feature assembly."""
from superlamzu.config import protocol as P
from superlamzu.config.product_version import reply_lines, version_bytes
from superlamzu.inputs import pong_debounce
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_POLICY_STATE_BYTES, MOUSE_RECIPE_GENERATION, MOUSE_WARM_SITES as WARM_SITES,
)

from . import pong_fps, pong_recipe, pong_smoothing
from .paw3950 import CPI_MAX
from .sensor_tune import BANK_RESTORE_ATTEMPTS
from .pong_sensor_worker import _config_enqueue, _native_worker, _worker

# Preserve the existing feature and fixture imports used by other PONG checks.
from .pong_policy_checks import (
    _FeatureReplay, _PolicyReplay, _SensorReplay, _native_recipe_prefix, _packet, _slz1_hooks,
    _verify_hooks, replay_layout, verify_capabilities, verify_lean, verify_policy, verify_version,
)
from .pong_sensor_state import (
    CE_RECIPE, COMMAND_CALL, CONFIG_MUTEX, CONFIG_RELEASED, CONFIG_SIGNAL, CONFIG_WORKER, CPI_HELD, DEFAULT, EVENT,
    FIRST_ORIGIN, GATE, LOAD_PRIMASK, LOD_CHOICE, LOD_EVENT, LOD_PENDING, LOD_RECEIPT, MAILBOX,
    INGRESS_SOURCE, MAILBOX_BUSY, MODE5_COMMIT, MODE5_RECIPE, MODE5_WAIT, MODE5_WAIT_US, NATIVE_GROUP1,
    NATIVE_INGRESS, NATIVE_MODE5, NATIVE_QUEUE_INIT, NATIVE_SPI_STOP, OPTICS, OPTICS_NATIVE,
    OPTICS_PENDING, POLICY_FIELDS, POST, PROFILE_RATE, RATE_FLAG, RATE_WORK_HANDLER, RATE_WORK_INIT,
    READY, RECIPES, RECIPE_PENDING, REPOST, REQUEST_TAG, RF_LRS, RIPPLE_CHOICE, RIPPLE_EVENT,
    RIPPLE_LAST, RIPPLE_PENDING, RIPPLE_RECEIPT, SAVE_PRIMASK, SECOND_ORIGIN, SENSOR_BUFFER,
    SENSOR_BUSY, SENSOR_OWNED, SENSOR_QUEUE, SENSOR_RELEASED, SENSOR_WORKER, SPI_READY, SPI_READ_BUF,
    SPI_TRANSFER, SPI_WRITE_BUF, STATE, SUPPORT, USB_BUFFER, USB_DEVICE, USB_GET, USB_LR, USB_SET,
    WAIT_TO_POST, WARM_ACTIVE, WARM_ATTACH, WARM_EVENT, WARM_PENDING, WARM_PROBE, WARM_REST,
    WARM_RESUME, WARM_SHUTDOWN, WARM_STATUS, WARM_STOP, WARM_SUSPEND, WORKER_RELEASE, WORKER_SWITCH,
    WORK_ACTIVE, WORK_BITS, WORK_HELD, WORK_PAUSED, WORK_RETIRED, WORK_STALE, _patch, _rate_flag,
    _request, _retire_work, _thumb_call, _thumb_tail,
)


def _ingress(b, operations, *, allow_relay=False, ota_update=None):
    selectors = [line for op in operations for line in (f"cmp r2,#{op}", "beq slz1")]
    guard = []
    if ota_update is not None:
        from superlamzu.delivery import pong_session
        from superlamzu.updates.ota_mouse import ingress_lock
        guard = ingress_lock(pong_session.lookup("r2"), ota_update["owner_offset"])
    sources = ["bne drop"]
    if allow_relay:
        sources = ["beq usb", f"ldr r3,={RF_LRS[0]:#x}", "cmp lr,r3", "bne drop",
                   "cmp r2,#2", "beq check", "b drop", "usb:"]
    entry = b.code("pong_slz1_ingress", [
        "push {r2,r3}", "cmp r1,#8", "blo legacy", "ldrb r2,[r0,#4]",
        f"cmp r2,#{P.GROUP}", "bne legacy", "ldrb r2,[r0,#5]", f"cmp r2,#{P.GET}",
        "beq op", f"cmp r2,#{P.SET}", "bne legacy", "op:", "ldrb r2,[r0,#7]",
        *selectors, "b legacy", "slz1:", "ldrb r2,[r0,#3]",
        "cmp r2,#2", "blo legacy", "adds r2,#6", "cmp r1,#64", "bhi drop",
        "cmp r1,r2", "blo drop", "ldrb r2,[r0,#2]", f"ldr r3,={USB_LR:#x}", "cmp lr,r3",
        *sources, "cbnz r2,drop", "check:", *guard, "old:",
        "legacy:", "pop {r2,r3}", "subs r3,r1,#6", "cmp r3,#58",
        "push {r4-r6,lr}", "mov r4,r0", *_thumb_tail(NATIVE_INGRESS + 8),
        "drop:", "pop {r2,r3}", "bx lr", ".ltorg",
    ])
    _patch(b, INGRESS_SOURCE, ("ldr.w pc,[pc,#0]", f".word {entry | 1:#x}"),
           "qualify installed PONG SLZ1 operations before native mailbox admission",
           runtime=NATIVE_INGRESS)
    return entry


def _policy_command(enqueue, recipe):
    return [
        "policy:", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "beq get",
        f"cmp r2,#{P.SET}", "bne.w legacy", "ldrb r2,[r4,#6]", "cmp r2,#0", "bne.w bad",
        "cmp r3,#4", "bne.w bad", "ldrb r0,[r4,#8]", "cmp r0,#0", "beq.w bad",
        f"bic r2,r0,#{SUPPORT}", "cmp r2,#0", "bne.w bad",
        "ldrb r3,[r4,#9]", "bic r2,r3,r0", "cmp r2,#0", "bne.w bad", f"ldr r2,={STATE:#x}",
        SAVE_PRIMASK, "cpsid i", *_request("r1", "r2"), "bics r1,r0", "orrs r1,r3",
        f"orr r1,r1,#{REQUEST_TAG}", "strb r1,[r2]", "movs r3,#0",
        "strb r3,[r2,#2]", "strb r3,[r2,#1]", *_retire_work("r3", "r2"),
        "strb r3,[r2,#5]", *(pong_recipe.changed_lines(recipe["generation"]) if recipe else ()),
        LOAD_PRIMASK, *_thumb_call(enqueue),
        "b reply", "get:", "ldrb r2,[r4,#6]", "cmp r2,#0", "bne.w bad",
        "cmp r3,#2", "bne.w bad", "reply:", f"ldr r2,={STATE:#x}", SAVE_PRIMASK, "cpsid i",
        *_request("r0", "r2"), "strb r0,[r4,#10]", "ldrb r1,[r2,#1]", "ldrb r3,[r2,#2]",
        f"tst r0,#{P.TUNE_CE_LITE}", "beq status", "ldrb r0,[r2,#4]", f"cmp r0,#{CE_RECIPE}",
        "bne status", *_rate_flag("r0", "r1"), "eors r0,r3", f"tst r0,#{RATE_FLAG}",
        "ite ne", "movne r3,#1", "ldrbeq r1,[r2,#1]", "it ne", "movne r1,#0",
        "status:", "ands r0,r3,#3", "it eq", "moveq r0,#1",
        "strb r1,[r4,#11]", "strb r0,[r4,#12]",
        "ldrb r0,[r2,#3]", "strb r0,[r4,#13]", LOAD_PRIMASK,
        f"movw r0,#{P.SENSOR_POLICY_VERSION | SUPPORT << 8}", "strh r0,[r4,#8]",
        "movs r0,#8", "strb r0,[r4,#3]", "pop {r0-r4,pc}",
    ]


def _readonly_command(label, response):
    return [
        f"{label}:", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "bne.w bad",
        "ldrb r2,[r4,#6]", "cmp r2,#0", "bne.w bad", "cmp r3,#2", "bne.w bad",
        *response, "pop {r0-r4,pc}",
    ]


def _caps_payload(*, fps=False, debounce=False, smoothing=False, motion_path=False, lock_timing=False,
                  saved_settings=False):
    flags = ((pong_fps.CAPS_FLAGS if fps else 0) | (P.F_DB if debounce else 0)
             | (pong_smoothing.CAPS_FLAGS if smoothing else 0)
             | (P.F_MOTION_PATH if motion_path else 0)
             | ((P.F_LOCK | P.F_IDLE_TRACKING) if lock_timing else 0)
             | (P.F_ADV_SAVED if saved_settings else 0))
    return P.capabilities(flags=flags, preset_count=1, cpi_max=CPI_MAX)


def _caps_reply_lines(payload):
    lines = []
    for index in range(0, len(payload), 2):
        word = int.from_bytes(payload[index:index + 2], "little")
        lines.extend((f"movw r0,#{word}", f"strh r0,[r4,#{index + 6}]"))
    return [*lines, f"movs r0,#{len(payload)}", "strb r0,[r4,#3]"]


def _command(b, handlers):
    selectors = [line for op, name, _ in handlers for line in (f"cmp r2,#{op}", f"beq.w {name}")]
    entry = b.code("pong_slz1_command", [
        "push {r0-r4,lr}", f"ldr r4,={MAILBOX:#x}", "ldrb r3,[r4,#3]", "cmp r3,#2",
        "blo.w legacy", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "beq operation",
        f"cmp r2,#{P.SET}", "bne.w legacy", "operation:", "ldrb r2,[r4,#7]", *selectors, "b.w legacy",
        *(line for _, _, source in handlers for line in source),
        "bad:", "movs r0,#0xa2",
        "strb r0,[r4]", "pop {r0-r4,pc}", "legacy:", "pop.w {r0-r4,lr}",
        f"ldr.w pc,={NATIVE_GROUP1 | 1:#x}", ".ltorg",
    ])
    _patch(b, COMMAND_CALL, f"bl #{entry:#x}", "dispatch PONG SLZ1 in native configuration worker")
    return entry


def install(b, *, sensor_policy=True, product_version=False, capabilities=False, allow_relay=False,
            fps=False, debounce=False, smoothing=False, recipe=False, live_delta=False,
            wired_phase=False, motion_path=False, done_fifo=None, lock_timing=None, slot_sampling=False,
            cpi=False, link_policy=False, warm_recovery=False,
            saved_settings=False, ota_query=None, ota_update=None, lean=False):
    if (b.target.model, b.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG Mouse SLZ1 requires the PONG Mouse APP")
    if lean and any((smoothing, live_delta, wired_phase, motion_path, done_fifo, lock_timing,
                     slot_sampling, cpi, link_policy, warm_recovery)):
        raise ValueError("PONG native configuration only supports FPS and sensor recipe overlays")
    if saved_settings and not lean:
        raise ValueError("PONG Mouse SLZ2 requires the native sensor configuration")
    if not sensor_policy:
        for enabled, feature in ((fps, "FPS"), (smoothing, "smoothing"), (recipe, "recipe"),
                                 (cpi, "CPI"), (warm_recovery, "warm recovery")):
            if enabled:
                raise ValueError(f"PONG {feature} requires the PONG policy worker")
    if slot_sampling and (lock_timing is None or "slot_phase" not in lock_timing):
        raise ValueError("PONG slot sampling requires the installed wireless phase controller")
    if link_policy and not slot_sampling:
        raise ValueError("PONG Mouse link policy requires installed slot sampling")
    if ota_update is not None and ota_query is None:
        raise ValueError("PONG OTA update requires the installed op24 query")
    if done_fifo is not None and not motion_path:
        raise ValueError("PONG done FIFO requires the shared motion producer")
    if not any((sensor_policy, product_version, capabilities, debounce, live_delta, wired_phase, motion_path,
                lock_timing, ota_query)):
        raise ValueError("PONG Mouse SLZ1 requires at least one operation")
    if b.extension_range is None:
        b.prepare()
    handlers, timing, landing, recipe_metadata, cpi_metadata, worker = [], None, None, None, None, None
    if lean and (fps or recipe):
        enqueue = _config_enqueue(b)
        worker, timing, recipe_metadata = _native_worker(b, enqueue, fps=fps, recipe=recipe)
        if recipe_metadata:
            handlers.append(pong_recipe.command_lines(recipe_metadata))
    elif sensor_policy and not lean:
        enqueue = _config_enqueue(b)
        worker, timing, landing, cpi_metadata = _worker(
            b, enqueue, fps=fps, smoothing=smoothing, cpi=cpi, warm_recovery=warm_recovery,
            motion=motion_path)
        if recipe:
            recipe_metadata = pong_recipe.install(b, generation=MOUSE_RECIPE_GENERATION, enqueue=enqueue)
            handlers.append(pong_recipe.command_lines(recipe_metadata))
        handlers.append((P.SENSOR_POLICY, "policy", _policy_command(enqueue, recipe_metadata)))
    if timing:
        handlers.extend(pong_fps.command_lines(timing))
    if landing:
        handlers.append(pong_smoothing.command_lines(landing))
    if debounce:
        handlers.append((P.DEBOUNCE, "debounce", pong_debounce.command_lines()))
    delta = None
    if live_delta:
        from superlamzu.radio import pong_live_delta

        delta = pong_live_delta.install(b)
        handlers.append(pong_live_delta.handler(delta))
    wired, motion = None, None
    if wired_phase:
        from superlamzu.sampling import pong_wired_phase

        wired = pong_wired_phase.install(b)
        handlers.append((P.WIRED_PHASE, "wired_phase", pong_wired_phase.command_lines(wired)))
    if motion_path:
        from superlamzu.delivery import pong_motion

        motion = pong_motion.install(b, fifo=done_fifo)
        handlers.append(pong_motion.handler(motion))
    if lock_timing is not None:
        from superlamzu.sampling import pong_plock

        handlers.extend(pong_plock.handlers(lock_timing))
    slot = None
    if slot_sampling:
        from superlamzu.sampling import pong_slot

        slot = pong_slot.install_command(b, metadata=lock_timing)
        handlers.append(pong_slot.handler(slot))
    link = None
    if link_policy:
        from superlamzu.radio import pong_mouse_link

        link = pong_mouse_link.install(b, lock=lock_timing, direct=motion is not None,
                                      recipe=recipe_metadata is not None, persistent=saved_settings)
        handlers.append(pong_mouse_link.handler(link))
    saved = None
    if saved_settings:
        from superlamzu.config import pong_settings

        saved = pong_settings.install(b, timing=timing, recipe=recipe_metadata)
        handlers.append(pong_settings.handler(saved))
    if ota_query is not None:
        from superlamzu.updates import pong_ota

        handlers.append(pong_ota.handler(ota_query, ota_update))
    if product_version:
        handlers.append((P.PRODUCT_VERSION, "version", _readonly_command("version", reply_lines('PONG_ZERO'))))
    if capabilities:
        payload = _caps_payload(fps=fps, debounce=debounce, smoothing=smoothing, motion_path=motion_path,
                                lock_timing=lock_timing is not None,
                                saved_settings=saved is not None)
        handlers.append((P.CAPS, "caps", _readonly_command("caps", _caps_reply_lines(payload))))
    operations = [op for op, _, _ in handlers]
    if not operations:
        raise ValueError("PONG Mouse SLZ1 requires at least one operation")
    b.slz1 = dict(ingress=_ingress(b, operations, allow_relay=allow_relay, ota_update=ota_update),
                  command=_command(b, handlers), allow_relay=allow_relay)
    if lean:
        b.slz1["operations"] = sorted(operations)
    if worker is not None and lean:
        b.policy = worker
        b.slz1["policy"] = worker
    elif sensor_policy and not lean:
        # Request tag/mask, active, status/category, last recipe, current
        # recipe, worker latch/category/repost, recovery flags and native optics receipt.
        b.policy = dict(state=STATE, state_bytes=MOUSE_POLICY_STATE_BYTES if warm_recovery else OPTICS,
                        supported=SUPPORT, default=DEFAULT, **worker)
        b.slz1["policy"] = b.policy
        if cpi_metadata is not None:
            b.slz1["cpi"] = cpi_metadata
    if timing:
        b.slz1["fps"] = timing
    if landing:
        b.slz1["smoothing"] = landing
    if recipe_metadata:
        b.slz1["recipe"] = recipe_metadata
    if delta:
        b.slz1["live_delta"] = delta
    if wired:
        b.slz1["wired_phase"] = dict(wired, ingress=b.slz1["ingress"], command=b.slz1["command"],
                                     default="off" if saved else "auto", persistence="advanced-save" if saved else "session")
    if motion:
        b.slz1["motion_path"] = motion
    if lock_timing is not None:
        b.slz1["lock_timing"] = lock_timing
    if slot is not None:
        b.slz1["slot_sampling"] = dict(slot, ingress=b.slz1["ingress"], command=b.slz1["command"])
    if link is not None:
        b.slz1["link_policy"] = dict(link, ingress=b.slz1["ingress"], command=b.slz1["command"])
    if debounce:
        b.slz1["debounce"] = dict(operation=P.DEBOUNCE, profiles=P.PROFILE_COUNT, persistence="native",
                                  ingress=b.slz1["ingress"], command=b.slz1["command"])
    if product_version:
        b.slz1["product_version"] = dict(operation=P.PRODUCT_VERSION, version=list(version_bytes('PONG_ZERO')))
    if capabilities:
        b.slz1["capabilities"] = dict(operation=P.CAPS, **P.decode_capabilities(payload))
    if saved is not None:
        b.slz1["saved_settings"] = saved
    if ota_query is not None:
        b.slz1["ota_query"] = ota_query
        if ota_update is not None:
            b.slz1["ota_update"] = ota_update
    return b.slz1
