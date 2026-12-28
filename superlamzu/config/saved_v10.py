"""SLZ2 record codec and loss-aware export to the public mouse format."""
import struct

from . import protocol as P


VERSION = 10
SYNC_VERSION = 11
LEGACY = (1, 2, 3, 4, P.ADV_RECORD_VERSION, P.ADV_RECORD_SLOT_VERSION, P.ADV_RECORD_LIVE_VERSION)
FIELDS = ('landing', 'high_dpi', 'deadzone', 'downshift', 'wired_phase', 'ce_lite', 'auto_link')
AUTO, DOWNSHIFT, WIRED, CE = 2, 4, 8, 16
DEFAULTS = DOWNSHIFT | WIRED | CE


def _uint(name, value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f'invalid saved {name}')
    return value


def _switch(name, value):
    if type(value) not in (int, bool) or value not in (0, 1):
        raise ValueError(f'invalid saved {name}')
    return int(value)


def _legacy_version(slot_sampling, live_delta):
    if live_delta:
        return P.ADV_RECORD_LIVE_VERSION
    return P.ADV_RECORD_SLOT_VERSION if slot_sampling else P.ADV_RECORD_VERSION


def _legacy_encode(fps=0, lock=0, lead=0, custom=(0, 0, 0), smoothing=0, tracking=0,
                  version=None, motion_path=0, slot_sampling=0, live_delta=0):
    from superlamzu.sensors.fps import PRESETS
    if version is None:
        version = (P.ADV_RECORD_LIVE_VERSION if live_delta else
                   P.ADV_RECORD_SLOT_VERSION if slot_sampling else P.ADV_RECORD_VERSION)
    if fps not in (*range(len(PRESETS)), P.CUSTOM_FPS_ID) or lock not in (0, 1):
        raise ValueError('invalid saved FPS/LOCK')
    if not 0 <= lead <= 499 or smoothing not in (0, 1) or tracking not in (0,1):
        raise ValueError('invalid saved lead/smoothing')
    if (version not in (1, 2, 3, 4, P.ADV_RECORD_VERSION, P.ADV_RECORD_SLOT_VERSION, P.ADV_RECORD_LIVE_VERSION)
            or version==1 and tracking or motion_path not in (0,1)
            or version<3 and motion_path):
        raise ValueError('invalid saved version/tracking/path')
    if live_delta not in (0,1) or bool(live_delta) != (version == P.ADV_RECORD_LIVE_VERSION):
        raise ValueError('invalid saved relative motion mode')
    if slot_sampling not in range(len(P.SLOT_MODES)) or (
            not live_delta and bool(slot_sampling) != (version == P.ADV_RECORD_SLOT_VERSION)):
        raise ValueError('invalid saved sampling mode')
    custom = bytes(custom)
    if len(custom) != 3 or (fps == 255 and (not all(custom) or custom[1] < custom[2])):
        raise ValueError('invalid saved custom recipe')
    flags = tracking | motion_path<<1 | slot_sampling<<3 | live_delta<<5
    data = P.ADV_MAGIC + bytes((version, smoothing, fps, lock)) + custom + bytes((flags,)) + struct.pack('<H', lead)
    return data + struct.pack('<H', (sum(data) + 0x5A5A) & 65535)


def read_record(data):
    data = bytes(data)
    if len(data) != 16 or data[:4] != P.ADV_MAGIC:
        raise ValueError('invalid settings length or magic')
    if data[4] in (VERSION, SYNC_VERSION):
        return decode_record(data)
    fields = dict(fps=data[6], lock=data[7], lead=int.from_bytes(data[12:14], 'little'),
                  custom=tuple(data[8:11]), smoothing=data[5], tracking=data[11]&1,
                  motion_path=(data[11]>>1)&1)
    if data[11] & 0x20:
        fields['live_delta'] = 1
    if slot := (data[11] >> 3) & 3:
        fields['slot_sampling'] = slot
    # Retired bit 2 is covered by the original checksum but has no setting.
    if int.from_bytes(data[14:], 'little') != sum(data[:14]) + 0x5A5A:
        raise ValueError('invalid settings checksum')
    payload = bytearray(data[:14])
    if data[4] in (4, P.ADV_RECORD_VERSION, P.ADV_RECORD_SLOT_VERSION):
        payload[11] &= ~4
    if _legacy_encode(**fields, version=data[4])[:14] != payload:
        raise ValueError('invalid settings fields')
    return fields


def encode_record(fps=0, lock=0, lead=0, custom=(0, 0, 0), smoothing=None, tracking=0,
                  version=None, motion_path=0, *, slot_sampling=0, live_delta=0,
                  landing=None, high_dpi=0, deadzone=0, downshift=1, wired_phase=True,
                  ce_lite=True, auto_link=False, sync=None):
    """Use the oldest lossless current format unless the caller pins a version."""
    if landing == 1 or deadzone == 2 or (smoothing and (sync is not None or version == SYNC_VERSION)):
        raise ValueError('reserved sensor choice')
    if landing is None:
        landing = 0 if smoothing is None else _switch('smoothing', smoothing)
    elif smoothing is not None and _switch('smoothing', smoothing) != int(landing == 1):
        raise ValueError('inconsistent landing and smoothing request')
    effect = (_uint('landing', landing, 4) | _uint('high DPI', high_dpi, 4) << 3 |
              _uint('deadzone', deadzone, 3) << 6)
    if sync is not None or version == SYNC_VERSION:
        if (version not in (None, SYNC_VERSION) or lock or lead or tracking or slot_sampling
                or not wired_phase or auto_link):
            raise ValueError('sync records cannot contain individual timing requests')
        if _uint('FPS', fps, 255) not in (0, P.CUSTOM_FPS_ID):
            raise ValueError('sync requires stock or custom FPS')
        control = (_switch('sync', False if sync is None else sync) |
                   _uint('downshift', downshift, 1) << 2 | _switch('CE tuning', ce_lite) << 4)
        raw = bytearray(_legacy_encode(fps=fps, custom=custom, motion_path=_switch('motion path', motion_path),
                                       live_delta=_switch('live delta', live_delta)))
        raw[4], raw[5], raw[7] = SYNC_VERSION, effect, control
        raw[14:] = (sum(raw[:14]) + 0x5A5A).to_bytes(2, 'little')
        return bytes(raw)
    control = (_switch('lock', lock) | _switch('auto link', auto_link) << 1 |
               _uint('downshift', downshift, 1) << 2 | _switch('wired phase', wired_phase) << 3 |
               _switch('CE tuning', ce_lite) << 4)
    # Missing choices in public records take their power-on defaults.
    extended = effect > 1 or (control ^ DEFAULTS) > 1
    if version is None:
        version = VERSION if extended else _legacy_version(slot_sampling, live_delta)
    if version != VERSION:
        if extended or version not in LEGACY:
            raise ValueError('saved fields cannot be represented by this version')
        return _legacy_encode(fps, lock, lead, custom, effect, tracking, version, motion_path,
                             slot_sampling, live_delta)
    if _uint('FPS', fps, 255) not in (0, P.CUSTOM_FPS_ID):
        raise ValueError('v10 requires stock or custom FPS')
    _uint('lead', lead, 499)
    _uint('sampling mode', slot_sampling, 3)
    _switch('tracking', tracking)
    _switch('motion path', motion_path)
    _switch('live delta', live_delta)
    custom = bytes(custom)
    if landing == 1:
        raise ValueError('legacy smoothing is not a v10 setting')
    # Reuse all existing FPS, timing and motion checks before replacing the
    # versioned fields. No persisted record is mutated during decoding.
    raw = bytearray(_legacy_encode(fps, lock, lead, custom, int(landing == 1), tracking,
                                  _legacy_version(slot_sampling, live_delta),
                                  motion_path, slot_sampling, live_delta))
    raw[4], raw[5], raw[7] = VERSION, effect, control
    raw[14:] = ((sum(raw[:14]) + 0x5A5A) & 65535).to_bytes(2, 'little')
    return bytes(raw)


def decode_record(data, *, slot_modes=0b1111, features=AUTO):
    """Validate the encoded request, optionally against target-specific support."""
    raw = bytes(data)
    if len(raw) != 16 or raw[:4] != P.ADV_MAGIC or raw[4] not in (VERSION, SYNC_VERSION):
        raise ValueError('not an extended 16-byte SLZ2 record')
    effect, control, flags = raw[5], raw[7], raw[11]
    if raw[4] == SYNC_VERSION:
        values = dict(fps=raw[6], sync=bool(control & 1), custom=tuple(raw[8:11]),
                      motion_path=flags >> 1 & 1,
                      landing=effect & 7, high_dpi=effect >> 3 & 7, deadzone=effect >> 6,
                      downshift=control >> 2 & 1, ce_lite=bool(control & CE))
        if flags & 32:
            values['live_delta'] = 1
        if encode_record(**values) != raw:
            raise ValueError('invalid sync settings checksum or reserved bits')
        return values
    slot = flags >> 3 & 3
    if not slot_modes & (1 << slot) or control & AUTO & ~features:
        raise ValueError('settings unsupported by this target')
    values = dict(fps=raw[6], lock=control & 1, lead=int.from_bytes(raw[12:14], 'little'),
                  custom=tuple(raw[8:11]), smoothing=int((effect & 7) == 1), tracking=flags & 1,
                  motion_path=flags >> 1 & 1, landing=effect & 7,
                  high_dpi=effect >> 3 & 7, deadzone=effect >> 6, downshift=control >> 2 & 1,
                  wired_phase=bool(control & WIRED), ce_lite=bool(control & CE),
                  auto_link=bool(control & AUTO))
    if slot:
        values['slot_sampling'] = slot
    if flags & 32:
        values['live_delta'] = 1
    if encode_record(**values, version=VERSION) != raw:
        raise ValueError('invalid settings checksum or reserved bits')
    return values


def compatibility_export(raw, *, version=P.ADV_RECORD_VERSION):
    """Return a downgrade preview and original bytes, never write either record."""
    raw = bytes(raw)
    if version not in (P.ADV_RECORD_VERSION, P.ADV_RECORD_SLOT_VERSION, P.ADV_RECORD_LIVE_VERSION):
        raise ValueError('compatibility version must be 5, 7 or 8')
    original = read_record(raw)
    values = original.copy()
    dropped = {}
    if 'sync' in values:
        values['lock'] = int(values.pop('sync'))
    for field in FIELDS:
        value = values.pop(field, None)
        if field in ('downshift', 'wired_phase', 'ce_lite') and value is not None:
            if value != 1:
                dropped[field] = value
        elif value and not (field == 'landing' and value == 1):
            dropped[field] = value
    for field, minimum in (('live_delta', P.ADV_RECORD_LIVE_VERSION),
                           ('slot_sampling', P.ADV_RECORD_SLOT_VERSION)):
        if version < minimum and values.get(field):
            dropped[field] = values.pop(field)
    # v7 requires a non-legacy slot selection; v8 requires live-delta.
    compatible = encode_record(**values)
    return dict(original=raw, compatible=compatible, dropped=dropped,
                original_fields=original, compatible_fields=read_record(compatible))
