"""Back up, downgrade or restore the one fixed SLZ2 record via op8."""
from hashlib import sha256
import json
from pathlib import Path

from superlamzu.config import pong_saved, protocol as P, saved_v10 as codec
from superlamzu.targets.pong_zero import MOUSE_APP_PID
from . import cfg, performance


FORMAT = 'SLZ2-record/1'
RECORD_PIDS = {**cfg.target.SENSOR_TUNE_PIDS, cfg.PONG_MODEL: MOUSE_APP_PID}


def _exchange(mouse, raw=None):
    args = () if raw is None else (2, *raw)
    reply = mouse._global_extension(P.SAVE_ADVANCED, args, write=raw is not None, reply_length=19)
    if len(reply) != 19 or reply[:2] != bytes((0, P.SAVE_ADVANCED)) or reply[2] > 1:
        raise cfg.ProtocolError('invalid advanced record response')
    return bool(reply[2]), bytes(reply[3:])


def _read(mouse):
    record = _exchange(mouse)
    if _exchange(mouse) != record:
        raise cfg.ProtocolError('advanced record changed between reads')
    return record


def _document(model, valid, raw):
    return dict(format=FORMAT, model=model, pid=RECORD_PIDS[model],
                bytes=P.ADV_RECORD_BYTES, valid=valid, raw_hex=raw.hex(),
                version=raw[4] if raw.startswith(P.ADV_MAGIC) else None,
                sha256=sha256(raw).hexdigest())


def _extract(doc, model):
    if (not isinstance(doc, dict) or doc.get('format') != FORMAT or doc.get('model') != model
            or doc.get('pid') != RECORD_PIDS[model]):
        raise cfg.CfgError('advanced record format or mouse model mismatch')
    text = doc.get('raw_hex')
    if (type(doc.get('valid')) is not bool or doc.get('bytes') != P.ADV_RECORD_BYTES
            or not isinstance(text, str) or len(text) != 2 * P.ADV_RECORD_BYTES):
        raise cfg.CfgError('expected a complete 16-byte advanced record')
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise cfg.CfgError('invalid advanced record hexadecimal data') from exc
    if len(raw) != P.ADV_RECORD_BYTES or doc.get('sha256') != sha256(raw).hexdigest():
        raise cfg.CfgError('advanced record size or SHA-256 mismatch')
    version = raw[4] if raw.startswith(P.ADV_MAGIC) else None
    if 'version' not in doc or doc['version'] != version:
        raise cfg.CfgError('advanced record version disagrees with its bytes')
    # Erased media and corrupt pre-existing bytes are restorable verbatim.
    # An intact SLZ2 header/checksum must never bypass compatibility checks
    # merely because the exporting firmware did not recognize its version.
    intact = version is not None and int.from_bytes(raw[14:], 'little') == sum(raw[:14]) + 0x5A5A
    if intact != doc['valid']:
        raise cfg.CfgError('advanced record validity or version is incompatible')
    return doc['valid'], raw


def _preflight(mouse, model, raw):
    try:
        values = pong_saved.decode_record(raw) if model == cfg.PONG_MODEL else codec.read_record(raw)
    except ValueError as exc:
        raise cfg.CfgError(f'invalid or unsupported advanced record: {exc}') from exc
    caps = mouse.capabilities(refresh=True)
    flags = caps['flags']
    fps = values['fps']
    if fps != P.CUSTOM_FPS_ID and fps >= caps['preset_count']:
        raise cfg.Unsupported('record FPS preset unavailable on this mouse')
    needed = P.F_ADV_SAVED
    if fps == P.CUSTOM_FPS_ID:
        needed |= P.F_FPS_CUSTOM
    if model == cfg.PONG_MODEL:
        if flags & needed != needed:
            raise cfg.Unsupported('mouse does not support the saved PONG FPS settings')
        mask = sum(1 << i for i, key in enumerate(P.RECIPE_FIELDS) if values.get(key))
        if mask and mouse.sensor_recipe()['capabilities'] & mask != mask:
            raise cfg.Unsupported('saved PONG sensor recipe is unsupported')
        return
    for name, bit in (('lock', P.F_LOCK), ('tracking', P.F_IDLE_TRACKING),
                      ('smoothing', P.F_SMOOTHING)):
        if values.get(name):
            needed |= bit
    if flags & needed != needed:
        raise cfg.Unsupported('mouse does not support all saved setting fields')
    if values['motion_path'] and not flags & P.F_MOTION_PATH:
        if model == 'thorn' or mouse.motion_path() != 'direct':
            raise cfg.Unsupported('saved direct path unavailable')
    if slot := values.get('slot_sampling'):
        rf_referenced = model == 'thorn'
        backend = 'rf-referenced' if rf_referenced else 'native/plock-first'
        status = mouse.slot_sampling()
        if (not status['persistent'] or status['backend'] != backend
                or (slot == 2) == rf_referenced):
            raise cfg.Unsupported('saved sampling mode unavailable on this mouse')
    if values.get('live_delta') and mouse.live_delta()['persistence'] != 'advanced-save':
        raise cfg.Unsupported('saved live-delta unavailable')
    if raw[4] == codec.SYNC_VERSION:
        mouse.sync()
    if raw[4] == codec.VERSION:
        bits = P.SUPER['capabilities']
        required = bits['saved_v10'] | bits['recipe']
        if values['auto_link']:
            required |= bits['auto']
        if performance.link(mouse, model)['capabilities'] & required != required:
            raise cfg.Unsupported('mouse cannot restore this v10 record; export a compatible version')
    if raw[4] in (codec.VERSION, codec.SYNC_VERSION):
        choices = P.RECIPE_FIELDS
        mask = sum(1 << i for i, key in enumerate(choices) if values[key] != int(key == 'downshift'))
        if mouse.sensor_recipe()['capabilities'] & mask != mask:
            raise cfg.Unsupported('saved sensor recipe is unsupported')


def _export(model, valid, raw, version):
    if not valid:
        raise cfg.CfgError('cannot export invalid settings; back up the original record instead')
    try:
        preview = codec.compatibility_export(raw, version=version)
    except ValueError as exc:
        raise cfg.CfgError(str(exc)) from exc
    return dict(_document(model, True, preview['compatible']), target_version=version,
                source=_document(model, True, raw), dropped=preview['dropped'])


def _restore(mouse, model, doc):
    valid, raw = _extract(doc, model)
    if 'source' in doc:
        if model == cfg.PONG_MODEL:
            raise cfg.Unsupported('PONG restore requires a raw backup')
        original = _extract(doc['source'], model)
        if doc != _export(model, *original, doc.get('target_version')):
            raise cfg.CfgError('compatibility export differs from its source record')
    if valid:
        _preflight(mouse, model, raw)
    elif model == cfg.PONG_MODEL:
        raise cfg.Unsupported('PONG restore requires a valid SLZ2 record')
    before = _read(mouse)
    changed = before != (valid, raw)
    if changed:
        if _exchange(mouse, raw) != (valid, raw):
            raise cfg.ProtocolError('advanced record restore ACK mismatch')
        if _read(mouse) != (valid, raw):
            raise cfg.ProtocolError('advanced record restore readback mismatch')
    return dict(_document(model, valid, raw), changed=changed, reload='cold-start')


def run(mouse, model, action, path, *, version=5):
    """Return a JSON-safe result. Restore is the only operation that writes NVM."""
    if model not in RECORD_PIDS or action not in ('backup', 'restore', 'export'):
        raise cfg.CfgError('invalid mouse model or advanced record action')
    if model == cfg.PONG_MODEL and action == 'export':
        raise cfg.Unsupported('PONG records support raw backup and restore only')
    path = Path(path)
    try:
        if action == 'restore':
            document = json.loads(path.read_text(encoding='utf-8'))
            result = _restore(mouse, model, document)
        else:
            valid, raw = _read(mouse)
            if model == cfg.PONG_MODEL and valid:
                try:
                    pong_saved.decode_record(raw)
                except ValueError as exc:
                    raise cfg.ProtocolError(str(exc)) from exc
            result = (_export(model, valid, raw, version) if action == 'export'
                      else _document(model, valid, raw))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('x', encoding='utf-8', newline='\n') as stream:
                json.dump(result, stream, ensure_ascii=False, indent=2)
                stream.write('\n')
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise cfg.CfgError(f'cannot {action} advanced record at {path}: {exc}') from exc
    return dict(result, action=action, path=str(path))
