"""Independent PONG_ZERO 00.00.04.00 SUPER pair; no managed release writes."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import (
    RETAINED_CPUAPP, VARIANT, Builder as NativeBuilder, _regular_bytes, _role_artifacts,
)
from superlamzu.builds.releases import super_version
from superlamzu.targets import pong_zero_0400 as T
from superlamzu.targets.firmware_catalog import component


KIND = "independent-super-pair"
MANIFEST = "pair.json"

# The public operation set and verification scope follow the .04.11 SUPER pair.
_FEATURES = {
    "mouse": {
        "settings": {"M-CAPS", "M-OP08", "P-SAVED", "M-OP23"},
        "updates": {"M-OP24", "P-OTA"},
        "sensor": {"M-OP02", "M-OP05", "M-OP26", "M-LOD", "M-MATRIX-CLOCK"},
        "buttons": {"M-OP01"},
        "session": {"M-MATRIX-SESSION"},
    },
    "receiver_cpurad": {
        "link": {"R-OP23", "P-SLZ1", "R-MATRIX-LINK"},
        "channels": {"R-OP17", "R-MATRIX-CHANNELS"},
        "updates": {"P-OTA"},
    },
}


class Builder(NativeBuilder):
    images = T.IMAGES
    factory_data_ranges = T.FACTORY_DATA_RANGES

    def patch_sites(self):
        if self.target.role == T.MOUSE.role:
            from superlamzu.pong_v0400 import mouse, mouse_sensor
            groups = (mouse.PATCH_SITES, mouse_sensor.PATCH_SITES)
        else:
            from superlamzu.pong_v0400 import receiver
            groups = (receiver.PATCH_SITES,)
        boot = T.GLOBAL_CLOCK[self.target.role]["boot"]
        sites = {boot: b"\x03"}
        for group in groups:
            for start, preimage in group.items():
                if start in sites and sites[start] != preimage:
                    raise ValueError(f"conflicting .04.00 patch anchor at {start:#x}")
                sites[start] = preimage
        return sites


def output_dir(workspace):
    directory = Path(workspace).resolve() / "build" / "variants" / T.MODEL / T.FACTORY_VERSION
    if directory.resolve() != directory:
        raise ValueError("PONG_ZERO independent output resolves outside its canonical path")
    return directory


def _name(role):
    return f"LAMZU_{T.MODEL}_{role.upper()}_SUPER_{VARIANT}_{T.FACTORY_VERSION}.hex"


def describe(workspace):
    return dict(target=T.MODEL, model=T.MODEL, variant=VARIANT, artifact_kind=KIND,
                super_version=super_version(T.MODEL), factory_version=T.FACTORY_VERSION,
                roles=list(T.IMAGES), directory=str(output_dir(workspace)))


def _identity(role):
    return component(T.MODEL, role, version=T.FACTORY_VERSION)


def build_role(role, *, paired_mouse=None):
    builder = Builder(role)
    if role == T.MOUSE.role:
        from superlamzu.pong_v0400 import mouse
        features, checks = mouse.install(builder)
    else:
        from superlamzu.pong_v0400 import receiver
        features, checks = receiver.install(builder, Builder(T.MOUSE.role).image, paired_mouse)
    if {group: set(ids) for group, ids in features.items()} != _FEATURES[role]:
        raise ValueError(f"PONG_ZERO .04.00 feature parity failed: {role}")
    return builder, features, checks


def _paired_checks(directory, rows):
    from superlamzu.pong_v0400 import ota_pair_checks, report_checks

    mouse, receiver = rows
    mouse_image = Image(directory / mouse["hex"])
    receiver_image = Image(directory / receiver["hex"])
    stock_mouse = Image(T.MOUSE.stock)
    stock_receiver = Image(T.RECEIVER_CPURAD.stock)
    mouse_result, receiver_result = (row["verification"]["features"] for row in rows)
    relay = receiver_result["P-SLZ1"]
    if not relay["paired_reads"] or not relay["paired_writes"] or relay["paired_lod"]["result"] != "PASS":
        raise ValueError("PONG_ZERO .04.00 paired configuration and LOD checks did not pass")
    update = mouse["implementation"]["features"]["updates"]
    install = ota_pair_checks.verify_install(
        receiver_image, mouse_image, stock_mouse, update["M-OP24"], update["P-OTA"], mouse_image)
    if install["installed_crc32"] != mouse_result["M-OP24"]["running_crc32"]:
        raise ValueError("PONG_ZERO .04.00 paired install and running APP CRC32 disagree")
    return dict(result="PASS", hardware="not run", receiver_cpuapp=dict(RETAINED_CPUAPP),
                paired_configuration=dict(result="PASS", reads=relay["paired_reads"], writes=relay["paired_writes"],
                                          native_lod=relay["paired_lod"]),
                ordinary_reports=report_checks.verify(mouse_image, receiver_image, stock_mouse, stock_receiver),
                fast_ota_pair=dict(install, result="PASS",
                                   hex_sha256={row["hex"]: row["hex_sha256"] for row in rows}))


def _bundle(directory, *, verify):
    names = [(role, _name(role)) for role in T.IMAGES]
    recorded, hashes = None, None
    if verify:
        recorded = json.loads(_regular_bytes(directory / MANIFEST))
        rows = recorded.get("artifacts", ()) if isinstance(recorded, dict) else ()
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows) or [
                (row.get("role"), row.get("hex")) for row in rows] != names:
            raise ValueError("PONG_ZERO .04.00 manifest roles or filenames changed")
        hashes = {row["hex"]: row.get("hex_sha256") for row in rows}
    rows = _role_artifacts(directory, names, hashes=hashes, build_role=build_role, identity=_identity)
    manifest = dict(schema=1, model=T.MODEL, variant=VARIANT, artifact_kind=KIND,
                    super_version=super_version(T.MODEL), factory_version=T.FACTORY_VERSION,
                    roles=list(T.IMAGES), artifacts=rows, verification=_paired_checks(directory, rows))
    for row in rows:
        path = (directory / row["hex"]).with_suffix(".json")
        if verify:
            if json.loads(_regular_bytes(path)) != row:
                raise ValueError(f"PONG_ZERO .04.00 sidecar differs from rebuild: {path.name}")
        else:
            path.write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    if verify:
        if recorded != manifest:
            raise ValueError("PONG_ZERO .04.00 manifest differs from independent rebuild")
    else:
        (directory / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def _summary(directory, manifest, operation):
    return dict(operation=operation, result="PASS", directory=str(directory), manifest=MANIFEST,
                model=manifest["model"], factory_version=manifest["factory_version"],
                super_version=manifest["super_version"],
                artifacts=[{key: row[key] for key in ("role", "hex", "hex_sha256")} for row in manifest["artifacts"]],
                verification=manifest["verification"])


def build(workspace):
    directory = output_dir(workspace)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".stage-", dir=directory.parent) as staging:
        stage = Path(staging)
        manifest = _bundle(stage, verify=False)
        files = [path for path in sorted(stage.iterdir()) if path.name != MANIFEST]
        output_dir(workspace).mkdir(exist_ok=True)
        for path in (*files, stage / MANIFEST):
            path.replace(directory / path.name)
    return _summary(directory, manifest, "build")


def verify(workspace):
    directory = output_dir(workspace)
    return _summary(directory, _bundle(directory, verify=True), "verify")
