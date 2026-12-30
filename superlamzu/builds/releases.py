"""Publish checked SUPER files atomically, retaining every previous release."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from superlamzu.targets.firmware_catalog import WORKSPACE, VERSIONS, ROLES
from superlamzu.builds.hexfile import Image


SUPER_VERSION = 'v0.4.2'


def super_version(model):
    """Product version for both PONG ZERO roles and factory baselines."""
    get_spec('PONG_ZERO' if model is None else model)
    return SUPER_VERSION

# First-wave receivers indexed button state past the three allocated RF rings.
WITHDRAWN_RECEIVER_HEX = frozenset((
    'd8144196f32f98a1e6a12bb5471480b64e188ca06c304fe8f53e66f58b923554',
    'd9df47a8e2d8b9ded7a33cc0fbe28c54aa244e10f7c6332800386fc44a59d64b',
))


@dataclass(frozen=True)
class ReleaseSpec:
    key: str
    model: str
    variant: str
    version: str
    roles: tuple

    def complete(self, roles):
        """THORN may use the receiver's existing factory CPUAPP."""
        supplied = tuple(roles)
        return supplied == self.roles or (
            self.key == 'THORN_V2' and supplied == ('mouse', 'receiver_cpurad'))


@dataclass(frozen=True)
class BuildInputs:
    key: str
    workspace: Path
    revision: str | None
    inputs_sha256: str
    previous_release: bytes | None

    def record(self):
        return dict(revision=self.revision, inputs_sha256=self.inputs_sha256)


SPECS = {
    'PONG_ZERO': ReleaseSpec('PONG_ZERO', 'PONG_ZERO', 'NATIVE',
                             VERSIONS['PONG_ZERO'], ROLES['PONG_ZERO']),
}


def get_spec(key):
    try:
        return SPECS[key]
    except (KeyError, TypeError):
        raise ValueError(f'unknown SUPER target: {key}') from None


def _workspace(workspace):
    return Path(WORKSPACE if workspace is None else workspace).resolve()


def latest_dir(key, workspace=None):
    spec = get_spec(key)
    return _workspace(workspace) / 'firmware' / 'SUPER' / spec.model / spec.variant / 'latest'


def artifact_name(key, role):
    spec = get_spec(key)
    if role not in spec.roles:
        raise ValueError(f'unknown {key} firmware role: {role}')
    return f'LAMZU_{spec.model}_{role.upper()}_SUPER_{spec.variant}_{spec.version}.hex'


def _guard_managed(path, workspace):
    """Reject symlink redirection before creating or renaming managed files."""
    root = workspace / 'firmware' / 'SUPER'
    if path != root and root not in path.parents:
        raise ValueError('release destination is outside firmware/SUPER')
    current = workspace
    for part in path.relative_to(workspace).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f'release destination contains a symlink: {current}')
    if path.resolve() != path:
        raise ValueError('release destination resolves outside its canonical path')


def _source_git(*args):
    # Read this checkout, independent of inherited repository/config overrides.
    overrides = {'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_CONFIG_PARAMETERS'}
    env = {name: value for name, value in os.environ.items() if name not in overrides}
    env['GIT_CONFIG_COUNT'] = '0'
    return subprocess.run(('git', *args), cwd=_workspace(None), env=env,
                          capture_output=True, text=True)


def _build_identity():
    root = _workspace(None)
    digest = sha256()
    # Hash the actual build inputs, including dirty edits, rather than just HEAD.
    paths = [root / 'requirements.txt']
    suffixes = {'.py', '.json', '.c', '.h', '.s', '.hex', '.csv', '.bin', '.ini'}
    for directory in ('superlamzu', 'firmware/FACTORY/PONG_ZERO'):
        for parent, dirs, files in os.walk(root / directory):
            dirs[:] = [name for name in dirs if name not in ('__pycache__', 'analysis', 'archive', 'build', 'tests')]
            paths.extend(Path(parent) / name for name in files if Path(name).suffix.lower() in suffixes)
    for path in sorted(paths):
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode('utf-8') + b'\0')
            digest.update(sha256(path.read_bytes()).digest())
    revision = None
    if (root / '.git').exists():
        result = _source_git('rev-parse', '--verify', 'HEAD')
        if result.returncode:
            raise ValueError(f'cannot identify SUPER build revision: {result.stderr.strip()}')
        revision = result.stdout.strip()
    return revision, digest.hexdigest()


def _release_marker(latest):
    manifest = latest / 'release.json'
    if manifest.is_symlink():
        raise ValueError(f'release artifact must be a regular file: {manifest}')
    return manifest.read_bytes() if manifest.is_file() else None


def begin_build(key, workspace=None):
    """Capture the source and release generation before building either role."""
    workspace = _workspace(workspace)
    if workspace != _workspace(None) and (workspace / '.git').exists():
        raise ValueError('cannot publish SUPER from another checkout')
    latest = latest_dir(key, workspace)
    _guard_managed(latest, workspace)
    previous = _release_marker(latest)
    return BuildInputs(key, workspace, *_build_identity(), previous)


def _build_source(record):
    source = record.get('build_source')
    if source is not None:
        if (not isinstance(source, dict) or not isinstance(source.get('inputs_sha256'), str)
                or not re.fullmatch('[0-9a-f]{64}', source['inputs_sha256'])):
            raise ValueError('invalid managed build input digest')
        revision = source.get('revision')
        if revision is not None and (not isinstance(revision, str)
                or not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', revision)):
            raise ValueError('invalid managed build revision')
    return source


def _check_build(build, latest):
    if _release_marker(latest) != build.previous_release:
        raise ValueError(f'{build.key} latest changed during build; rebuild from current inputs')
    if _build_identity() != (build.revision, build.inputs_sha256):
        raise ValueError('SUPER build inputs changed during build; rebuild from current inputs')
    if build.previous_release is None:
        return
    try:
        previous = json.loads(build.previous_release)
    except ValueError:
        return  # A complete build can repair a damaged legacy manifest.
    source = _build_source(previous) if isinstance(previous, dict) else None
    prior_revision = source.get('revision') if source else None
    if prior_revision and prior_revision != build.revision:
        if build.revision is None or _source_git(
                'merge-base', '--is-ancestor', prior_revision, build.revision).returncode != 0:
            raise ValueError(f'{build.key} latest is from a newer or different Git history; '
                             'use a separate checkout for this build')


@contextmanager
def _publication_lock(workspace):
    lock = workspace / 'firmware' / 'SUPER' / '.publish.lock'
    _guard_managed(lock, workspace)
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open('a+b') as handle:
        try:
            if os.name == 'nt':
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError('cannot acquire SUPER publication lock; retry after the other build') from exc
        yield


def _pass(verification):
    if not isinstance(verification, dict) or verification.get('result') != 'PASS':
        raise ValueError('publication requires verification result PASS')
    return verification


def _read_json(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f'release artifact must be a regular file: {path}')
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict):
        raise ValueError(f'JSON artifact must contain an object: {path}')
    return value


def _write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True,
                               indent=2, allow_nan=False) + '\n', encoding='utf-8')


def _aliases(files):
    aliases, basenames = {}, {}
    for name, source in files.items():
        for alias in (str(source), str(source.resolve()), name):
            aliases[alias.replace('\\', '/')] = name
        previous = basenames.get(source.name, name)
        basenames[source.name] = name if previous == name else None
    aliases.update({name: value for name, value in basenames.items() if value is not None})
    return aliases


def _relative_paths(value, aliases, field=None):
    if isinstance(value, dict):
        return {key: _relative_paths(item, aliases, key) for key, item in value.items()}
    if isinstance(value, list):
        return [_relative_paths(item, aliases, field) for item in value]
    if isinstance(value, str) and field in ('output', 'hex', 'manifest', 'pair'):
        normalized = value.replace('\\', '/')
        return aliases.get(normalized, aliases.get(normalized.rsplit('/', 1)[-1], value))
    return value


def _inspect(stage, spec):
    from .selection import check_record
    artifacts = []
    for role in spec.roles:
        hexname = artifact_name(spec.key, role)
        manifestname = Path(hexname).with_suffix('.json').name
        hexpath, manifestpath = stage / hexname, stage / manifestname
        if not hexpath.exists() and not manifestpath.exists():
            continue
        if not hexpath.is_file() or hexpath.is_symlink() or not manifestpath.is_file():
            raise ValueError(f'complete HEX and JSON are required for {role}')
        contents = hexpath.read_bytes()
        Image(hexpath, contents=contents)
        manifest = _read_json(manifestpath)
        _pass(manifest.get('verification'))
        if manifest.get('role', role) != role or manifest.get('output') != hexname:
            raise ValueError(f'managed sidecar identity mismatch: {manifestname}')
        if manifest.get('profile', 'SUPER') != 'SUPER':
            raise ValueError('only SUPER artifacts may enter the release catalog')
        if manifest.get('firmware_variant', spec.variant) != spec.variant:
            raise ValueError('artifact does not match the SUPER release target')
        digest = sha256(contents).hexdigest()
        if role.startswith('receiver') and digest in WITHDRAWN_RECEIVER_HEX:
            raise ValueError(f'withdrawn SUPER receiver cannot be published: {role} {digest}')
        check_record(manifest.get('implementation'), spec.key, role)
        artifacts.append(dict(role=role, hex=hexname, manifest=manifestname,
                              hex_sha256=digest,
                              implementation=manifest['implementation'],
                              verification=manifest['verification'],
                              changed_bytes=manifest.get('changed_bytes')))
    return artifacts


def _managed_records(directory, spec, artifacts, *, replaced=()):
    release = _read_json(directory / 'release.json')
    pair = _read_json(directory / 'SUPER_pair.json')
    if (release.get('schema'), release.get('key'), release.get('model'), release.get('variant'),
            release.get('version'), release.get('pair')) != (
            1, spec.key, spec.model, spec.variant, spec.version, 'SUPER_pair.json'):
        raise ValueError('managed release identity does not match target')
    if not isinstance(release.get('published_at'), str) or not release['published_at']:
        raise ValueError('managed release publication time is missing')
    roles = release.get('roles')
    actual = {a['role']: a for a in artifacts}
    if (not isinstance(roles, list) or not roles
            or roles != [role for role in spec.roles if role in roles]
            or [role for role in roles if role not in replaced] != list(actual)):
        raise ValueError('managed release roles do not match files')
    scope = release.get('verification_scope')
    if (not isinstance(scope, list) or not scope or scope != [role for role in roles if role in scope]
            or scope != release.get('updated_roles') or scope != pair.get('verification_scope')):
        raise ValueError('invalid managed verification scope')
    complete = spec.complete(roles)
    for record in (release, pair):
        if record.get('super_version') != SUPER_VERSION:
            raise ValueError(f'managed SUPER version mismatch; rebuild the complete {spec.key} bundle')
        _pass(record.get('verification'))
        rows = record.get('artifacts', [])
        if record.get('complete') is not complete or not isinstance(rows, list) or len(rows) != len(roles):
            raise ValueError('incomplete managed hash manifest')
        for row, role in zip(rows, roles):
            name = artifact_name(spec.key, role)
            if (not isinstance(row, dict) or (row.get('role'), row.get('hex'), row.get('manifest')) != (
                    role, name, Path(name).with_suffix('.json').name)
                    or role in actual and row.get('hex_sha256') != actual[role]['hex_sha256']):
                raise ValueError(f'managed HEX identity/SHA-256 mismatch: {name}')
            _pass(row.get('verification'))
            if (row.get('updated') is not (role in scope) or role in actual
                    and any(row.get(field) != actual[role][field]
                            for field in ('verification', 'changed_bytes', 'implementation'))):
                raise ValueError(f'managed artifact verification mismatch: {name}')
    if (release['verification'] != pair['verification'] or release['artifacts'] != pair['artifacts']):
        raise ValueError('managed pair and release records disagree')
    if _build_source(release) != _build_source(pair):
        raise ValueError('managed pair and release build inputs disagree')
    return release


def _hex_hashes(artifacts):
    return {a['hex']: a['hex_sha256'] for a in artifacts}


def _ota_pair_matches(verification, spec, artifacts):
    pair = verification.get('fast_ota_pair')
    return (spec.complete(a['role'] for a in artifacts) and isinstance(pair, dict)
            and pair.get('result') == 'PASS' and pair.get('model') == spec.key
            and pair.get('hex_sha256') == _hex_hashes(artifacts))


def verify_release_hashes(key, workspace=None, *, require_ota_pair=False):
    """Check exact managed files and both pairing records, without writing them."""
    spec, root = get_spec(key), _workspace(workspace)
    directory = latest_dir(key, root)
    _guard_managed(directory, root)
    artifacts = _inspect(directory, spec)
    if not spec.complete(a['role'] for a in artifacts):
        raise ValueError('incomplete managed hash manifest')
    release = _managed_records(directory, spec, artifacts)
    if require_ota_pair and not _ota_pair_matches(release['verification'], spec, artifacts):
        raise ValueError(f'fast OTA requires a verified {spec.key} bundle; rebuild it with superlamzu build')
    return _hex_hashes(artifacts)


def _snapshot(directory):
    if not directory.exists():
        return None
    result = {}
    for path in directory.rglob('*'):
        name = path.relative_to(directory).as_posix()
        if name == 'release.json':
            continue
        if path.is_symlink():
            result[name] = ('symlink', str(path.readlink()))
        elif path.is_file():
            if name == 'SUPER_pair.json':
                pair = _read_json(path)
                for field in ('artifacts', 'verification', 'verification_scope', 'complete', 'build_source'):
                    pair.pop(field, None)
                result[name] = ('pair', json.dumps(pair, sort_keys=True))
            else:
                result[name] = ('file', path.read_bytes())
        elif path.is_dir():
            result[name] = ('directory',)
    return result


def _remove_stage(stage, parent):
    if stage.exists():
        if stage.parent != parent or not stage.name.startswith('.stage-') or stage.is_symlink():
            raise ValueError('refusing to remove an unowned staging directory')
        shutil.rmtree(stage)


def _promote(stage, latest):
    # Windows can retain a handle briefly after the previous latest is
    # archived. Retry only the rename, never archive or overwrite a peer.
    for delay in (0.02, 0.05, 0.1, 0.2, None):
        try:
            stage.rename(latest)
            return
        except PermissionError as exc:
            if (delay is None or getattr(exc, 'winerror', None) not in (5, 32, 33)
                    or latest.exists() or not stage.is_dir()):
                raise
            time.sleep(delay)


def publish_release(key, files, verification, workspace=None, merge=False, *, build=None):
    """Publish a complete pair, or merge explicitly verified THORN roles.

    ``files`` maps canonical destination basenames to existing checked files.
    Every supplied role requires its HEX and JSON. The pair manifest may be
    supplied or is generated; retained roles keep their own verification.
    Managed workspace builds must supply the snapshot from ``begin_build``.
    """
    spec, workspace = get_spec(key), _workspace(workspace)
    _pass(verification)
    if not isinstance(files, Mapping) or not files:
        raise ValueError('publication requires a nonempty file mapping')
    if merge and key != 'THORN_V2':
        raise ValueError('partial release merging is supported only for THORN_V2')
    names = {role: artifact_name(key, role) for role in spec.roles}
    allowed = {'SUPER_pair.json'} | set(names.values()) | {
        Path(name).with_suffix('.json').name for name in names.values()}
    sources = {}
    for name, source in files.items():
        if not isinstance(name, str) or name not in allowed or '/' in name or '\\' in name:
            raise ValueError(f'noncanonical release filename: {name}')
        source = Path(source)
        if not source.is_file():
            raise ValueError(f'release source is not a file: {source}')
        sources[name] = source
    updated = []
    for role, name in names.items():
        manifestname = Path(name).with_suffix('.json').name
        if (name in sources) != (manifestname in sources):
            raise ValueError(f'complete HEX and JSON are required for {role}')
        if name in sources:
            updated.append(role)
    if not updated or (not merge and not spec.complete(updated)):
        raise ValueError('complete publication requires every target role')
    latest = latest_dir(key, workspace)
    _guard_managed(latest, workspace)
    _guard_managed(latest.parent / 'archive', workspace)
    if build is None and (workspace == _workspace(None) or (workspace / '.git').exists()):
        raise ValueError('managed publication requires begin_build before generating firmware')
    if build is not None and (build.key, build.workspace) != (key, workspace):
        raise ValueError('build inputs do not match the publication target')
    if build is not None and any(source.resolve().is_relative_to(workspace / 'firmware' / 'SUPER')
                                 for source in sources.values()):
        raise ValueError('managed firmware cannot be reused as a publication input')
    with _publication_lock(workspace):
        return _publish(spec, workspace, latest, names, sources, updated, verification, merge, build)


def _publish(spec, workspace, latest, names, sources, updated, verification, merge, build):
    parent = latest.parent
    parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.stage-', dir=parent)).resolve()
    archived = None
    promoted = False
    try:
        replaced = set(updated)
        if merge and latest.exists():
            # A receiver build replaces its entire install set, including a prior
            # CPUAPP that the new receiver no longer ships.
            if 'receiver_cpurad' in replaced:
                replaced.add('receiver_cpuapp')
            skipped = [name for role in replaced for name in (
                names[role], Path(names[role]).with_suffix('.json').name)]
            shutil.copytree(latest, stage, dirs_exist_ok=True, symlinks=True,
                            ignore=shutil.ignore_patterns(*skipped))
        aliases = _aliases(sources)
        for name, source in sources.items():
            destination = stage / name
            if destination.is_symlink():
                raise ValueError(f'release artifact must be a regular file: {destination}')
            if name.endswith('.json'):
                value = _relative_paths(_read_json(source), aliases)
                if name == 'SUPER_pair.json':
                    _pass(value.get('verification'))
                else:
                    value['output'] = Path(name).with_suffix('.hex').name
                _write_json(destination, value)
            else:
                shutil.copy2(source, destination)
        artifacts = _inspect(stage, spec)
        present = [artifact['role'] for artifact in artifacts]
        complete = spec.complete(present)
        if 'fast_ota_pair' in verification and not _ota_pair_matches(verification, spec, artifacts):
            raise ValueError('fast OTA verification does not match the complete release HEX files')
        if merge and latest.exists():
            retained = [artifact for artifact in artifacts if artifact['role'] not in updated]
            if retained:
                previous = _managed_records(latest, spec, retained, replaced=replaced)
                if build and (_build_source(previous) or {}).get('inputs_sha256') != build.inputs_sha256:
                    raise ValueError('retained THORN firmware was built from different inputs; build --target all')
                if ('fast_ota_pair' not in verification
                        and _ota_pair_matches(previous['verification'], spec, artifacts)):
                    verification = dict(verification, fast_ota_pair=previous['verification']['fast_ota_pair'])
        for artifact in artifacts:
            artifact['updated'] = artifact['role'] in updated
        pairpath = stage / 'SUPER_pair.json'
        pair = _read_json(pairpath) if pairpath.exists() else {}
        pair.update(super_version=SUPER_VERSION, artifacts=artifacts, complete=complete,
                    verification=verification, verification_scope=updated)
        pair.pop('build_source', None)
        if build:
            pair['build_source'] = build.record()
        _write_json(pairpath, pair)
        if build:
            _check_build(build, latest)
        if latest.is_dir():
            try:
                release = _managed_records(latest, spec, artifacts)
            except ValueError:
                # An exact rebuild can reissue stale metadata while retaining it in the archive.
                pass
            else:
                if (_snapshot(stage) == _snapshot(latest)
                        and (not build or (_build_source(release) or {}).get('inputs_sha256') == build.inputs_sha256)
                        and verification.get('fast_ota_pair') == release['verification'].get('fast_ota_pair')):
                    write_catalog(workspace)
                    return dict(release, latest=str(latest), status='unchanged')
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        release = dict(schema=1, key=spec.key, model=spec.model, variant=spec.variant,
                       super_version=SUPER_VERSION, version=spec.version, published_at=timestamp,
                       roles=present, updated_roles=updated, complete=complete,
                       verification=verification, verification_scope=updated,
                       artifacts=artifacts, pair='SUPER_pair.json')
        if build:
            release['build_source'] = build.record()
        _write_json(stage / 'release.json', release)
        if latest.exists():
            archive = parent / 'archive'
            archive.mkdir(exist_ok=True)
            archived = archive / timestamp
            suffix = 1
            while archived.exists():
                archived = archive / f'{timestamp}-{suffix}'
                suffix += 1
            latest.rename(archived)
        _promote(stage, latest)
        promoted = True
        write_catalog(workspace)
        return dict(release, latest=str(latest), status='published')
    except BaseException:
        if promoted:
            latest.rename(stage)
        if archived is not None and archived.exists():
            archived.rename(latest)
        raise
    finally:
        _remove_stage(stage, parent)


def write_catalog(workspace=None):
    """Write a stable index of the managed SUPER models."""
    workspace = _workspace(workspace)
    root = workspace / 'firmware' / 'SUPER'
    _guard_managed(root, workspace)
    records = []
    for key, spec in SPECS.items():
        latest = latest_dir(key, workspace)
        _guard_managed(latest, workspace)
        record = dict(key=key, model=spec.model, variant=spec.variant, version=spec.version,
                      latest=latest.relative_to(workspace).as_posix(), present=latest.is_dir())
        if latest.is_dir():
            release = _read_json(latest / 'release.json')
            record.update(release=(latest/'release.json').relative_to(workspace).as_posix(),
                          complete=release['complete'],
                          roles=release['roles'], verification_scope=release['verification_scope'],
                          published_at=release['published_at'])
            if 'super_version' in release:
                record['super_version'] = release['super_version']
        records.append(record)
    catalog = dict(schema=1, path_base='workspace', releases=records)
    root.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.catalog-', suffix='.json', dir=root)
    os.close(handle)
    temporary = Path(temporary)
    try:
        _write_json(temporary, catalog)
        temporary.replace(root / 'catalog.json')
    finally:
        temporary.unlink(missing_ok=True)
    return catalog
