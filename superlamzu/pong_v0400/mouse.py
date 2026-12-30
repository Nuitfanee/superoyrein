"""Attach the SUPER Mouse feature set to the DM196 .04.00 factory ABI."""

from functools import partial

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.config.product_version import reply_lines, version_bytes
from superlamzu.delivery.pong_session import describe_regions
from superlamzu.inputs import pong_debounce
from superlamzu.platforms.performance import install_global_clock
from superlamzu.platforms.performance_checks import verify_clock_images
from superlamzu.platforms.thumb import absolute_jump, call, tail
from superlamzu.sensors.paw3950 import CPI_MAX
from superlamzu.sensors.pong_fps import CAPS_FLAGS
from superlamzu.updates.ota_mouse import ingress_lock

from . import mouse_native as n, mouse_ota, mouse_session


PATCH_SITES = n.COMMAND_SITES | n.SESSION_SITES | n.OTA_SITES


def _readonly(label, response):
    return [
        f"{label}:", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "bne.w bad",
        "ldrb r2,[r4,#6]", "cmp r2,#0", "bne.w bad", "cmp r3,#2", "bne.w bad",
        *response, "pop {r0-r4,pc}",
    ]


def _caps_reply(payload):
    return [
        *(line for offset in range(0, len(payload), 2)
          for line in (f"movw r0,#{int.from_bytes(payload[offset:offset+2], 'little')}",
                       f"strh r0,[r4,#{offset + 6}]")),
        f"movs r0,#{len(payload)}", "strb r0,[r4,#3]",
    ]


def _ingress(builder, operations, ota):
    selectors = [line for op in operations for line in (f"cmp r2,#{op}", "beq slz1")]
    from_rf = [line for lr in n.RF_LRS for line in (f"ldr r3,={lr:#x}", "cmp lr,r3", "beq rf")]
    entry = builder.code("pong_slz1_ingress", [
        "push {r2,r3}", "cmp r1,#8", "blo legacy", "ldrb r2,[r0,#4]",
        f"cmp r2,#{P.GROUP}", "bne legacy", "ldrb r2,[r0,#5]", f"cmp r2,#{P.GET}",
        "beq op", f"cmp r2,#{P.SET}", "bne legacy", "op:", "ldrb r2,[r0,#7]",
        *selectors, "b legacy", "slz1:", "ldrb r2,[r0,#3]",
        "cmp r2,#2", "blo legacy", "adds r2,#6", "cmp r1,#64", "bhi drop",
        "cmp r1,r2", "blo drop", "ldrb r2,[r0,#2]", f"ldr r3,={n.USB_LR:#x}", "cmp lr,r3",
        "beq usb", *from_rf, "b drop", "rf:", "cmp r2,#2", "beq check", "b drop",
        "usb:", "cbnz r2,drop", "check:",
        *ingress_lock(mouse_session.lookup("r2"), ota["owner_offset"]),
        "old:", "legacy:", "pop {r2,r3}", "push {r4-r6,lr}", f"ldr r6,={n.MAILBOX_BUSY:#x}",
        "mov r5,r1", "ldrb r3,[r6]", *tail(n.NATIVE_INGRESS + 8, target=builder.target),
        "drop:", "pop {r2,r3}", "bx lr", ".ltorg",
    ])
    expected = PATCH_SITES[n.INGRESS_SITE]
    builder.patch(n.INGRESS_SITE, expected, absolute_jump(entry, n.NATIVE_INGRESS, len(expected)),
                  "qualify wired and radio SLZ1 before native mailbox admission")
    return entry


def _command(builder, handlers):
    selectors = [line for op, name, _ in handlers for line in (f"cmp r2,#{op}", f"beq.w {name}")]
    entry = builder.code("pong_slz1_command", [
        "push {r0-r4,lr}", f"ldr r4,={n.MAILBOX:#x}", "ldrb r3,[r4,#3]", "cmp r3,#2",
        "blo.w legacy", "ldrb r2,[r4,#5]", f"cmp r2,#{P.GET}", "beq operation",
        f"cmp r2,#{P.SET}", "bne.w legacy", "operation:", "ldrb r2,[r4,#7]", *selectors, "b.w legacy",
        *(line for _, _, source in handlers for line in source),
        "bad:", "movs r0,#0xa2", "strb r0,[r4]", "pop {r0-r4,pc}",
        "legacy:", "pop.w {r0-r4,lr}", f"ldr.w pc,={n.NATIVE_GROUP1 | 1:#x}", ".ltorg",
    ])
    site = n.COMMAND_SITE
    builder.patch(site, PATCH_SITES[site], assemble(f"bl #{entry:#x}", site),
                  "dispatch admitted SLZ1 requests in the native group 1 worker")
    return entry


def install(builder):
    from . import mouse_checks, mouse_sensor

    target = builder.target
    if target != n.target.MOUSE:
        raise ValueError("PONG .04.00 Mouse requires its separate factory input")
    if builder.extension_range is None:
        builder.prepare()
    session = mouse_session.install(builder)
    query, ota = mouse_ota.install(builder, session)
    sensor = mouse_sensor.install(builder)
    timing, recipe, saved = (sensor[key] for key in ("fps", "recipe", "saved_settings"))
    timing["persistence"] = recipe["persistence"] = "advanced-save"
    caps = P.capabilities(flags=CAPS_FLAGS | P.F_DB | P.F_ADV_SAVED, preset_count=1, cpi_max=CPI_MAX)
    ota_op = query["operation"]
    handlers = [*sensor["handlers"],
                (P.DEBOUNCE, "debounce", pong_debounce.command_lines(
                    profiles=n.PROFILES, reload_db=n.RELOAD_DB, schedule_save=n.SCHEDULE_SAVE)),
                (P.CAPS, "caps", _readonly("caps", _caps_reply(caps))),
                (P.PRODUCT_VERSION, "version", _readonly("version", reply_lines('PONG_ZERO'))),
                (ota_op, "ota_update", [
                    "ota_update:", "mov r0,r4", *call(ota["command"], target=target),
                    "cmp r0,#0", "beq.w bad", "pop {r0-r4,pc}",
                ])]
    operations = sorted(op for op, _, _ in handlers)
    expected_ops = {P.CAPS, P.DEBOUNCE, P.FPS, P.FPS_CUSTOM, P.SAVE_ADVANCED,
                    P.PRODUCT_VERSION, ota_op, P.SENSOR_RECIPE}
    if len(operations) != len(expected_ops) or set(operations) != expected_ops:
        raise ValueError("PONG .04.00 Mouse feature surface has diverged")
    ingress = _ingress(builder, operations, ota)
    command = _command(builder, handlers)
    meta = builder.slz1 = dict(
        ingress=ingress, command=command, allow_relay=True, operations=operations,
        fps=timing, recipe=recipe, saved_settings=saved, policy=sensor["policy"],
        ota_query=query, ota_update=ota,
        debounce=dict(operation=P.DEBOUNCE, profiles=P.PROFILE_COUNT, persistence="native",
                      ingress=ingress, command=command),
        product_version=dict(operation=P.PRODUCT_VERSION, version=list(version_bytes('PONG_ZERO'))),
        capabilities=dict(operation=P.CAPS, **P.decode_capabilities(caps)),
    )
    builder.policy = sensor["policy"]
    spec = n.target.GLOBAL_CLOCK[target.role]
    clock = install_global_clock(builder, spec, patch=builder.patch)
    mouse_ota.finalize(builder, query)

    regions, occupied = describe_regions(session, (
        ("fps", timing["state_offset"], timing["state_bytes"]),
        ("ota_owner", ota["owner_offset"], ota["owner_bytes"]),
    ))
    padding = n.QUEUE2 + 10 + 8 * 12
    queue2 = dict(base=padding, bytes=n.QUEUE2 + n.QUEUE_STRIDE - padding)
    owners = (("recipe", recipe["state"], recipe["state_bytes"]),
              ("session_pointer", session["pointer"], 3),
              ("generation", recipe["generation"], 4),
              ("landing_snapshot", recipe["landing_snapshot"], recipe["landing_snapshot_bytes"]))
    queue2["regions"], _ = describe_regions(
        queue2, ((name, address - padding, size) for name, address, size in owners))
    features = {
        "settings": {"M-CAPS": meta["capabilities"], "M-OP08": saved, "P-SAVED": saved,
                     "M-OP23": meta["product_version"]},
        "updates": {"M-OP24": dict(query, update_command=ota["command"]),
                    "P-OTA": dict(ota, coverage="partial", slice="mouse_handoff_and_isolated_install")},
        "sensor": {"M-OP02": timing, "M-OP05": timing, "M-OP26": recipe, "M-LOD": sensor["lod"],
                   "M-MATRIX-CLOCK": clock},
        "buttons": {"M-OP01": meta["debounce"]},
        "session": {"M-MATRIX-SESSION": dict(session, regions=regions, queue2=queue2)},
    }
    checks = {
        **sensor["checks"],
        ("M-CAPS", "M-OP23"): partial(mouse_checks.verify_identity, metadata=meta),
        "M-OP01": mouse_checks.verify_debounce,
        ("M-OP24", "P-OTA"): partial(mouse_checks.verify_ota, metadata=meta),
        "M-MATRIX-CLOCK": partial(verify_clock_images, spec=spec),
        "M-MATRIX-SESSION": partial(mouse_checks.verify_session, metadata=session, occupied_prefix=occupied),
    }
    return features, checks
