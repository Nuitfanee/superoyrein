"""Build the PONG Mouse from stock with only its configuration and OTA hooks."""
from functools import partial

from superlamzu.config import protocol as P
from superlamzu.platforms.performance import install_global_clock
from superlamzu.platforms.performance_checks import verify_clock_images
from superlamzu.targets.pong_zero import GLOBAL_CLOCK, MOUSE_QUEUE2, MOUSE_QUEUE_STRIDE


def install(builder):
    from superlamzu.config import pong_settings_checks
    from superlamzu.delivery import pong_session
    from superlamzu.delivery.pong_motion_queue import PADDING
    from superlamzu.inputs import pong_debounce
    from superlamzu.sensors import pong_lod, pong_lod_checks, pong_policy, pong_policy_checks
    from superlamzu.updates import pong_ota

    session = pong_session.install(builder)
    query = pong_ota.install_query(builder)
    ota = pong_ota.install_update(builder, query, session=session)
    meta = pong_policy.install(builder, lean=True, product_version=True, capabilities=True,
                               allow_relay=True, fps=True, debounce=True, recipe=True,
                               saved_settings=True, ota_query=query, ota_update=ota)
    lod = pong_lod.install(builder)
    pong_ota.finalize_query(builder, query)

    timing, recipe, saved = (meta[key] for key in ("fps", "recipe", "saved_settings"))
    timing["persistence"] = recipe["persistence"] = "advanced-save"
    spec = GLOBAL_CLOCK[builder.target.role]
    clock = install_global_clock(builder, spec, patch=builder.patch)
    regions, occupied = pong_session.describe_regions(session, (
        ("fps", timing["state_offset"], timing["state_bytes"]),
        ("ota_owner", ota["owner_offset"], ota["owner_bytes"]),
    ))
    queue2 = dict(base=PADDING, bytes=MOUSE_QUEUE2 + MOUSE_QUEUE_STRIDE - PADDING)
    owners = (("recipe", recipe["state"], recipe["state_bytes"]),
              ("session_pointer", session["pointer"], 3),
              ("generation", recipe["generation"], 4),
              ("landing_snapshot", recipe["landing_snapshot"], recipe["landing_snapshot_bytes"]))
    queue2["regions"], _ = pong_session.describe_regions(
        queue2, ((name, address - PADDING, size) for name, address, size in owners))
    features = {
        "settings": {"M-CAPS": meta["capabilities"], "M-OP08": saved, "P-SAVED": saved,
                     "M-OP23": meta["product_version"]},
        "updates": {"M-OP24": dict(query, update_command=ota["command"]),
                    "P-OTA": dict(ota, coverage="partial", slice="mouse_handoff_and_isolated_install")},
        "sensor": {"M-OP02": timing, "M-OP05": timing, "M-OP26": recipe, "M-LOD": lod,
                   "M-MATRIX-CLOCK": clock},
        "buttons": {"M-OP01": meta["debounce"]},
        "session": {"M-MATRIX-SESSION": dict(session, regions=regions, queue2=queue2)},
    }
    checks = {
        "M-CAPS": partial(pong_policy_checks.verify_capabilities, metadata=meta),
        "M-OP01": partial(pong_debounce.verify, metadata=meta["debounce"]),
        ("M-OP02", "M-OP05", "M-OP26"): partial(pong_policy.verify_lean, metadata=meta),
        "M-LOD": partial(pong_lod_checks.verify, metadata=lod),
        ("M-OP08", "P-SAVED"): partial(pong_settings_checks.verify, metadata=meta),
        "M-OP23": partial(pong_policy_checks.verify_version, metadata=meta),
        ("M-OP24", "P-OTA"): partial(pong_ota.verify_query, metadata=meta),
        "M-MATRIX-CLOCK": partial(verify_clock_images, spec=spec),
        "M-MATRIX-SESSION": partial(pong_session.verify, metadata=session, occupied_prefix=occupied),
    }
    expected_ops = {P.CAPS, P.DEBOUNCE, P.FPS, P.FPS_CUSTOM, P.SAVE_ADVANCED,
                    P.PRODUCT_VERSION, query["operation"], P.SENSOR_RECIPE}
    if set(meta["operations"]) != expected_ops:
        raise ValueError("PONG Mouse has an operation outside its build scope")
    return features, checks
