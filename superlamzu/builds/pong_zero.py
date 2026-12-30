"""Role-specific PONG_ZERO image guards for offline SUPER construction."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from superlamzu.builds.common import Builder as SparseBuilder, assemble
from superlamzu.builds.hexfile import Image
from superlamzu.builds import releases
from superlamzu.targets.firmware_catalog import FACTORY_ROOT, VERSIONS, component
from superlamzu.targets.pong_zero import (
    FACTORY_DATA_RANGES, IMAGES, MRAM_BASE, MRAM_BYTES, PATCH_SITES, image_for_role,
)

BASE_KIND = "factory-derived-base"
BASE_MANIFEST = f"{BASE_KIND}.json"
CANDIDATE_KIND = "super-candidate"
CANDIDATE_MANIFEST = "candidate.json"
MODEL = "PONG_ZERO"
VARIANT = "NATIVE"
RETAINED_CPUAPP = dict(disposition="retain_factory", image_included=False,
                       paired_compatibility="not_verified")


class Builder(SparseBuilder):
    images = IMAGES
    factory_data_ranges = FACTORY_DATA_RANGES

    def __init__(self, role, source=None):
        try:
            target = self.images[role]
        except KeyError:
            raise ValueError(f"unsupported PONG_ZERO image role: {role}") from None
        if sha256(target.stock.read_bytes()).hexdigest() != target.sha256:
            raise ValueError(f"PONG_ZERO original HEX SHA-256 mismatch: {role}")
        super().__init__(target.stock if source is None else source, target=target)

    def patch_sites(self):
        return PATCH_SITES[self.target.role]

    def add_pool(self, start, end):
        raise ValueError("PONG_ZERO code allocation requires a registered APP tail")

    def add_extension(self, start, limit):
        owned = self.target.app_extension
        if owned is None:
            raise ValueError(f"PONG_ZERO APP extension range has not been registered: {self.target.role}")
        if (start, limit) != owned:
            raise ValueError("PONG_ZERO APP extension must match the registered role range")
        tail = (self.image.end + 15) & ~15
        if start != tail or not MRAM_BASE <= start < limit <= MRAM_BASE + MRAM_BYTES or limit & 15:
            raise ValueError("PONG_ZERO APP extension must be a 16-byte aligned range after the original HEX")
        self._check_factory_data(start - MRAM_BASE, limit - MRAM_BASE)
        if self.extension_range is not None or self.pools or self.changes:
            raise ValueError("PONG_ZERO APP extension requires a fresh role builder")
        super().add_pool(start, limit)
        self.extension_range = owned

    def edit(self, address, data, label=""):
        raise ValueError("PONG_ZERO patch sites have not been registered")

    def prepare(self):
        """Open the target's verified tail before installing any hooks."""
        owned = self.target.app_extension
        if owned is None:
            raise ValueError(f"PONG_ZERO APP extension range has not been registered: {self.target.role}")
        self.add_extension(*owned)

    def _check_factory_data(self, start, end):
        if any(start < high and low < end for low, high in self.factory_data_ranges[self.target.role]):
            raise ValueError("PONG_ZERO MRAM allocation overlaps factory data")

    def check_mram_record(self, offset, size):
        """Validate a runtime record's write extent against the role's known owners."""
        end = offset + size
        if (offset | size) & 15 or not 0 <= offset < end <= MRAM_BYTES:
            raise ValueError("PONG_ZERO MRAM write requires an aligned, bounded extent")
        self._check_factory_data(offset, end)
        app_end = self.target.app_extension[1] if self.target.app_extension else self.image.end
        if offset < app_end - MRAM_BASE and self.image.base - MRAM_BASE < end:
            raise ValueError("PONG_ZERO MRAM write overlaps the APP")

    def patch(self, address, original, data, label):
        expected = self.patch_sites().get(address)
        if not self.extension_range or expected is None or original != expected:
            raise ValueError(f"PONG_ZERO patch site has not been registered: {address:#x}")
        data = bytes(data)
        if len(data) != len(original) or any(
                self.image.mem.get(address + i) != byte for i, byte in enumerate(original)):
            raise ValueError(f"PONG_ZERO patch preimage or size changed: {address:#x}")
        if any(self.changes.get(address + i, byte) != byte for i, byte in enumerate(data)):
            raise ValueError(f"PONG_ZERO patch conflicts with an existing edit: {address:#x}")
        super().edit(address, data, label)

    def branch(self, runtime_entry, target, reason):
        site = self.target.flash_source(runtime_entry)
        original = self.patch_sites().get(site)
        self.patch(site, original, assemble(f"b.w #{target:#x}", runtime_entry), reason)

    def _emit_allocation(self, address, data, name):
        if not self.extension_range or address < self.image.end:
            raise ValueError(f"PONG_ZERO allocation requires the registered APP tail: {name}")
        super()._emit_allocation(address, data, name)

    def image_layout(self):
        if self.extension_range != self.target.app_extension and self.extension_range is not None:
            raise ValueError("PONG_ZERO APP extension does not match the registered role range")
        allowed = {a for site, data in self.patch_sites().items()
                   for a in range(site, site + len(data))}
        if self.changes and (not self.extension_range or any(
                a < self.image.end and a not in allowed for a in self.changes)):
            raise ValueError("PONG_ZERO HEX contains an unregistered write")
        return super().image_layout()

    def write(self, destination):
        destination = Path(destination).resolve()
        factory = (FACTORY_ROOT / MODEL).resolve()
        if destination.is_relative_to(factory) or destination == self.source:
            raise ValueError("refusing to overwrite original firmware")
        if destination.is_file() and any(
                original.is_file() and destination.samefile(original)
                for original in (self.source, *factory.rglob("*"),
                                 *(target.stock for target in self.images.values()))):
            raise ValueError("refusing to overwrite original firmware")
        return super().write(destination)


def base_dir(workspace):
    return Path(workspace).resolve() / "build" / BASE_KIND / MODEL / VARIANT


def describe_base(workspace):
    return dict(target=MODEL, model=MODEL, variant=VARIANT, artifact_kind=BASE_KIND,
                factory_version=VERSIONS[MODEL], roles=list(IMAGES), directory=str(base_dir(workspace)))


def _checked_dir(workspace):
    directory = base_dir(workspace)
    if directory.resolve() != directory:
        raise ValueError("PONG_ZERO base directory resolves outside its canonical path")
    return directory


def _expected_base():
    builders = {role: Builder(role) for role in IMAGES}
    version = VERSIONS[MODEL]
    artifacts = []
    for role, builder in builders.items():
        if builder.changes or builder.allocations or builder.extension_range:
            raise ValueError(f"PONG_ZERO base requires an unmodified image: {role}")
        target = builder.target
        artifacts.append(dict(
            role=role, hex=f"{MODEL}_{role.upper()}_FACTORY_DERIVED_BASE_{version}.hex",
            hex_sha256=target.sha256, source_hex=target.stock.name,
            base=hex(target.base), end=hex(builder.image.end), defined_bytes=len(builder.image.mem),
            entry=builder.image.entry, initial_sp=hex(target.sp), reset=hex(target.reset),
            changed_bytes=0))
    manifest = dict(schema=1, model=MODEL, variant=VARIANT, artifact_kind=BASE_KIND,
                    factory_version=version, roles=list(builders), artifacts=artifacts)
    return builders, manifest


def _verify_base(directory, builders, manifest):
    manifest_path = directory / BASE_MANIFEST
    if manifest_path.is_symlink() or json.loads(manifest_path.read_bytes()) != manifest:
        raise ValueError("PONG_ZERO base manifest differs from the expected roles or metadata")
    for row in manifest["artifacts"]:
        path = directory / row["hex"]
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"PONG_ZERO base artifact must be a regular file: {path}")
        contents = path.read_bytes()
        if sha256(contents).hexdigest() != row["hex_sha256"]:
            raise ValueError(f"PONG_ZERO base HEX SHA-256 mismatch: {row['role']}")
        rebuilt = builders[row["role"]]
        image = Image(path, contents=contents)
        if image.mem != rebuilt.output_mem() or image.entry != rebuilt.image.entry:
            raise ValueError(f"PONG_ZERO base differs from rebuilt sparse image: {row['role']}")


def build_base(workspace):
    directory = _checked_dir(workspace)
    builders, manifest = _expected_base()
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".stage-", dir=directory.parent) as staging:
        stage = Path(staging)
        for row in manifest["artifacts"]:
            builders[row["role"]].write(stage / row["hex"])
        (stage / BASE_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        _verify_base(stage, builders, manifest)
        directory.mkdir(exist_ok=True)
        for row in manifest["artifacts"]:
            (stage / row["hex"]).replace(directory / row["hex"])
        (stage / BASE_MANIFEST).replace(directory / BASE_MANIFEST)
    return dict(operation="build", result="PASS", directory=str(directory), **manifest)


def verify_base(workspace):
    directory = _checked_dir(workspace)
    builders, manifest = _expected_base()
    _verify_base(directory, builders, manifest)
    return dict(operation="verify", result="PASS", directory=str(directory), **manifest)


def _candidate_roles(selection):
    if selection == "all":
        return tuple(IMAGES)
    return (image_for_role(selection).role,)


def candidate_dir(workspace, selection):
    _candidate_roles(selection)
    directory = Path(workspace).resolve() / "build" / "candidates" / MODEL / VARIANT / selection
    if directory.resolve() != directory:
        raise ValueError("PONG_ZERO candidate directory resolves outside its canonical path")
    return directory


def describe_candidate(workspace, selection):
    return dict(target=MODEL, model=MODEL, variant=VARIANT, artifact_kind=CANDIDATE_KIND,
                super_version=releases.super_version(MODEL), roles=list(_candidate_roles(selection)),
                directory=str(candidate_dir(workspace, selection)))


def _candidate_name(role):
    return f"{MODEL}_{role.upper()}_SUPER_{releases.super_version(MODEL)}.hex"


def _require_candidate_bounds(selection):
    missing = [role for role in _candidate_roles(selection)
               if image_for_role(role).app_extension is None]
    if missing:
        raise ValueError(f"PONG_ZERO APP extension range has not been registered: {', '.join(missing)}")


def _build_candidate_role(role, *, paired_mouse=None):
    builder = Builder(role)
    if role == "mouse":
        from . import pong_mouse
        features, checks = pong_mouse.install(builder)
    elif role == "receiver_cpurad":
        from . import pong_receiver
        features, checks = pong_receiver.install(builder, Builder("mouse").image, paired_mouse)
    else:
        raise ValueError(f"PONG_ZERO has no candidate implementation for {role}")
    return builder, features, checks


def _replay(role, features, checks, image, original):
    installed = [key for group in features.values() for key in group]
    groups = [(key if isinstance(key, tuple) else (key,), fn) for key, fn in checks.items()]
    covered = [key for keys, _ in groups for key in keys]
    if len(set(installed)) != len(installed) or sorted(installed) != sorted(covered):
        raise ValueError(f"PONG_ZERO candidate implementation differs from Thumb coverage: {role}")
    results = {}
    for ids, replay in groups:
        checked = replay(image, original)
        if checked.get("result") != "PASS":
            raise ValueError(f"PONG_ZERO candidate Thumb replay failed: {role}/{', '.join(ids)}")
        results.update(dict.fromkeys(ids, checked))
    return results


def _regular_bytes(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"PONG_ZERO candidate artifact must be a regular file: {path}")
    return path.read_bytes()


def _role_artifacts(directory, names, *, hashes=None, build_role=_build_candidate_role, identity=None):
    artifacts = []
    paired_mouse = None
    for role, name in names:
        path = directory / name
        if hashes is not None:
            contents = _regular_bytes(path)
            if sha256(contents).hexdigest() != hashes.get(name):
                raise ValueError(f"PONG_ZERO candidate HEX SHA-256 mismatch: {role}")
        builder, features, checks = build_role(role, paired_mouse=paired_mouse)
        if hashes is None:
            contents = builder.write(path).read_bytes()
        image = Image(path, contents=contents)
        if image.mem != builder.output_mem() or image.entry != builder.image.entry:
            raise ValueError(f"PONG_ZERO candidate differs from rebuilt sparse image: {role}")
        verification = _replay(role, features, checks, image, builder.image)
        if role == "mouse":
            paired_mouse = (image, builder.slz1)
        artifact = builder.manifest("SUPER")
        artifacts.append(dict(role=role, hex=path.name, hex_sha256=sha256(contents).hexdigest(),
                              source_hex=builder.target.stock.name, source_sha256=builder.target.sha256,
                              entry=builder.image.entry, base=artifact["base"], span=artifact["span"],
                              image_layout=artifact["image_layout"], allocations=artifact["allocations"],
                              symbols=artifact["symbols"], edits=artifact["edits"],
                              implementation=dict(schema=1,
                                                  identity=component(MODEL, role) if identity is None else identity(role),
                                                  features=features),
                              verification=dict(result="PASS", features=verification)))
    return artifacts


def _candidate_manifest(directory, selection, *, emit):
    roles = _candidate_roles(selection)
    names = [(role, _candidate_name(role)) for role in roles]
    hashes = None
    if not emit:
        recorded = json.loads(_regular_bytes(directory / CANDIDATE_MANIFEST))
        rows = recorded.get("artifacts", ()) if isinstance(recorded, dict) else ()
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows) or [
                (row.get("role"), row.get("hex")) for row in rows] != names:
            raise ValueError("PONG_ZERO candidate manifest differs from the expected roles or names")
        hashes = {row["hex"]: row.get("hex_sha256") for row in rows}
    artifacts = _role_artifacts(directory, names, hashes=hashes)
    manifest = dict(schema=1, model=MODEL, variant=VARIANT, artifact_kind=CANDIDATE_KIND,
                    super_version=releases.super_version(MODEL), factory_version=VERSIONS[MODEL],
                    roles=list(roles), artifacts=artifacts)
    if "receiver_cpurad" in roles:
        manifest["receiver_cpuapp"] = dict(RETAINED_CPUAPP)
    if not emit and recorded != manifest:
        raise ValueError("PONG_ZERO candidate manifest differs from independent verification")
    return manifest


def build_candidate(workspace, selection):
    _require_candidate_bounds(selection)
    directory = candidate_dir(workspace, selection)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".stage-", dir=directory.parent) as staging:
        stage = Path(staging)
        manifest = _candidate_manifest(stage, selection, emit=True)
        (stage / CANDIDATE_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        directory.mkdir(exist_ok=True)
        for row in manifest["artifacts"]:
            (stage / row["hex"]).replace(directory / row["hex"])
        (stage / CANDIDATE_MANIFEST).replace(directory / CANDIDATE_MANIFEST)
    return dict(operation="build", result="PASS", directory=str(directory), **manifest)


def verify_candidate(workspace, selection):
    _require_candidate_bounds(selection)
    directory = candidate_dir(workspace, selection)
    manifest = _candidate_manifest(directory, selection, emit=False)
    return dict(operation="verify", result="PASS", directory=str(directory), **manifest)


def _managed_bundle(directory, *, hashes=None):
    from .selection import declarations, resolve

    names = [(role, releases.artifact_name(MODEL, role)) for role in releases.get_spec(MODEL).roles]
    rows = _role_artifacts(directory, names, hashes=hashes)
    sidecars = {}
    for row in rows:
        origin = row["implementation"]["identity"]
        features = row["implementation"]["features"]
        wiring = {"ota" if group == "updates" else group: sorted(operations)
                  for group, operations in features.items()}
        output = row["hex"]
        sidecars[output] = dict(
            {key: value for key, value in row.items() if key not in ("hex", "hex_sha256", "implementation")},
            output=output, profile="SUPER", firmware_variant=VARIANT, changed_bytes=len(row["edits"]),
            implementation=resolve(origin, declarations(origin), wiring), native_features=features)
    mouse, receiver = (row["verification"]["features"] for row in rows)
    query, ota = mouse["M-OP24"], receiver["P-OTA"]
    install = ota["paired_install"]
    if install["installed_crc32"] != query["running_crc32"]:
        raise ValueError("PONG_ZERO paired install and running APP CRC32 disagree")
    relay = receiver["P-SLZ1"]
    lod = relay["paired_lod"]
    if not (relay["paired_reads"] and relay["paired_writes"]):
        raise ValueError("PONG_ZERO paired configuration is missing")
    if lod["result"] != "PASS":
        raise ValueError("PONG_ZERO paired LOD replay did not pass")
    verification = dict(
        result="PASS", hardware="not run", receiver_cpuapp=dict(RETAINED_CPUAPP),
        paired_configuration=dict(result="PASS", check="P-SLZ1",
                                  reads=relay["paired_reads"], writes=relay["paired_writes"],
                                  native_lod=lod),
        fast_ota_pair=dict(result="PASS", model=MODEL, install_bytes=query["image_len"],
                           installed_crc32=install["installed_crc32"],
                           boot_copy=install["boot_copy"],
                           hex_sha256={row["hex"]: row["hex_sha256"] for row in rows}))
    return sidecars, verification


def build_latest(workspace):
    _require_candidate_bounds("all")
    build_inputs = releases.begin_build(MODEL, workspace)
    with TemporaryDirectory(prefix="pong-release-") as staging:
        stage = Path(staging)
        sidecars, verification = _managed_bundle(stage)
        files = {}
        for name, sidecar in sidecars.items():
            path = stage / name
            metadata = path.with_suffix(".json")
            metadata.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
            files[path.name], files[metadata.name] = path, metadata
        return releases.publish_release(MODEL, files, verification, workspace=workspace,
                                        build=build_inputs)


def verify_latest(workspace):
    _require_candidate_bounds("all")
    directory = releases.latest_dir(MODEL, workspace)
    hashes = releases.verify_release_hashes(MODEL, workspace, require_ota_pair=True)
    sidecars, verification = _managed_bundle(directory, hashes=hashes)
    for name, expected in sidecars.items():
        actual = json.loads(_regular_bytes((directory / name).with_suffix(".json")))
        if actual != expected:
            raise ValueError(f"PONG_ZERO sidecar differs from independent verification: {name}")
    release = json.loads(_regular_bytes(directory / "release.json"))
    if release.get("verification") != verification:
        raise ValueError("PONG_ZERO release differs from independent paired verification")
    return dict(directory=str(directory), **verification)
