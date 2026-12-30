"""Build standard SUPER APP images for wired and wireless installation."""
import os
import subprocess
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from zlib import crc32

from superlamzu.builds import releases
from superlamzu.updates.ota_install import geometry, H_PREFIX, P_MINIMUM, pong_geometry
from superlamzu.targets.firmware_catalog import WORKSPACE, factory_path
from superlamzu.builds.hexfile import Image

MODELS = {'THORN_V2': 'thorn', 'MAYA_X_V2': 'maya-x', 'MAYA_S_V2': 'maya-s', 'PONG_ZERO': 'pong-zero'}


def writable_app(model):
    if model == 'PONG_ZERO':
        slots = pong_geometry()
        return slots.primary, slots.prefix
    primary, _, span = geometry(model)
    return primary, H_PREFIX if model == 'THORN_V2' else span


@lru_cache(maxsize=len(MODELS))
def minimum_app(model):
    if model == 'PONG_ZERO':
        return P_MINIMUM
    factory = Image(factory_path(model, 'mouse'))
    if factory.base != writable_app(model)[0]:
        raise ValueError('factory APP does not start at the selected primary')
    return (factory.end - factory.base + 15) & ~15


def _source_geometry(model, candidate, contents, stock_digest):
    if model == 'THORN_V2':
        from superlamzu.targets import target
        from superlamzu.builds.patch import build
    else:
        from MAYA_X_V2 import target
        target.select_target(model)
        from MAYA_X_V2.advanced import build_motion_stage as build
    stock_contents = target.STOCK.read_bytes()
    if sha256(stock_contents).hexdigest() != stock_digest:
        raise ValueError('factory mouse image changed during verification')
    stock = Image(target.STOCK, contents=stock_contents)
    source = build('SUPER')
    if (source.image.entry, source.image.mem) != (stock.entry, stock.mem):
        raise ValueError('source build used a different factory mouse image')
    actual = Image(candidate, contents=contents)
    if actual.entry != source.image.entry or actual.mem != source.output_mem():
        raise ValueError('managed mouse image differs from its source build')
    return (target.BASE, *target.APP_EXTENSION)


def _check_source(model, candidate, contents, stock_digest):
    # MAYA selects its target before importing code generators. Isolate each build.
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join((str(WORKSPACE), str(WORKSPACE / 'references')))
    result = subprocess.run([sys.executable, '-B', '-m', __name__, model, str(candidate), stock_digest],
                            cwd=WORKSPACE, env=env, input=contents, capture_output=True)
    if result.returncode:
        raise ValueError(f'{model}: source comparison failed: {result.stderr.decode(errors="replace").strip()}')
    return tuple(map(int, result.stdout.split()))


@dataclass(frozen=True)
class TransferImage:
    model: str
    base: int
    data: bytes = field(repr=False)
    hex_sha256: str

    def description(self):
        return dict(model=self.model, base=self.base, span=len(self.data),
                    hex_sha256=self.hex_sha256,
                    image_sha256=sha256(self.data).hexdigest(),
                    image_crc32=crc32(self.data))


def standard_app(base, stock_end, end, memory):
    """OEM HexHelper fills native holes with zero. Use FF for alignment gaps."""
    if (not base < stock_end <= end or not memory
            or min(memory) != base or max(memory) >= end):
        raise ValueError('image outside the writable APP range')
    data = bytearray(stock_end - base)
    data.extend(b'\xff' * (end - stock_end))
    for address, value in memory.items():
        data[address - base] = value
    return bytes(data)


def standard_slot(model, base, stock_end, memory):
    primary, limit = writable_app(model)
    # The H20 driver requires 16-byte writes. Both transports stop at the
    # same boundary; the physical slot also contains unrelated unused space.
    end = (max(memory, default=base-1) + 16) & ~15
    if base != primary or end > base + limit:
        raise ValueError('mouse image outside the writable APP range')
    return standard_app(base, stock_end, end, memory)


def prepare_release_image(model):
    if model == 'PONG_ZERO':
        from superlamzu.builds import pong_zero
        from superlamzu.targets.pong_zero import MOUSE
        # Only the complete pair runs the CPURAD/Mouse install replay.
        pair = pong_zero.verify_latest(WORKSPACE)
        name = releases.artifact_name(model, 'mouse')
        path = releases.latest_dir(model, WORKSPACE) / name
        expected_hash = pair['fast_ota_pair']['hex_sha256'][name]
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != expected_hash:
            raise ValueError('PONG_ZERO mouse image changed during verification')
        data = standard_slot(model, MOUSE.BASE, MOUSE.BASE + MOUSE.SPAN, Image(path, contents=raw).mem)
        return TransferImage(model, MOUSE.BASE, data, expected_hash)
    release_hashes = releases.verify_release_hashes(model, require_ota_pair=True)
    name = releases.artifact_name(model, 'mouse')
    candidate_path = releases.latest_dir(model) / name
    candidate_contents = candidate_path.read_bytes()
    digest = sha256(candidate_contents).hexdigest()
    if digest != release_hashes[name]:
        raise ValueError('managed mouse image changed during verification')
    stock_path = factory_path(model, 'mouse')
    stock_contents = stock_path.read_bytes()
    base, extension, end = _check_source(model, candidate_path, candidate_contents, sha256(stock_contents).hexdigest())
    candidate = Image(candidate_path, contents=candidate_contents)
    stock = Image(stock_path, contents=stock_contents)
    vectors = stock.get(base, 8)
    if (stock.base != base or candidate.base != base or candidate.end > end
            or end != geometry(model)[1]
            or candidate.get(base, 8) != vectors or candidate.entry != stock.entry):
        raise ValueError('mouse APP address range or vectors differ from the selected target')
    if (not stock.mem.keys() <= candidate.mem.keys()
            or any(addr < extension for addr in candidate.mem.keys() - stock.mem.keys())):
        raise ValueError('managed mouse image changes factory APP gap ownership')
    data = standard_slot(model, base, stock.end, candidate.mem)
    return TransferImage(model, base, data, digest)


if __name__ == '__main__':
    print(*_source_geometry(sys.argv[1], sys.argv[2], sys.stdin.buffer.read(), sys.argv[3]))
