"""PONG-specific SLZ2 v11 settings record."""

from . import protocol as P


VERSION = 11
MARKER = 0x01
DOWNSHIFT = 0x04
LEGACY_CONTROL = 0x15
LEGACY_FLAGS = 0x22
RECIPE_MASK = 0x0F


def _recipe(landing, high_dpi, deadzone, downshift):
    values = dict(zip(P.RECIPE_FIELDS, (landing, high_dpi, deadzone, downshift), strict=True))
    for key, value in values.items():
        choices = P.RECIPE_FIELDS[key]
        if type(value) is not int or not 0 <= value < len(choices) or choices[value] is None:
            raise ValueError(f'invalid PONG saved {key}')
    return values


def decode_record(data):
    """Read current settings, or just the FPS carried over from a legacy record."""
    raw = bytes(data)
    if len(raw) != P.ADV_RECORD_BYTES or raw[:5] != P.ADV_MAGIC + bytes((VERSION,)):
        raise ValueError('invalid PONG saved settings length, magic or version')
    if int.from_bytes(raw[14:], 'little') != sum(raw[:14]) + 0x5A5A:
        raise ValueError('invalid PONG saved settings checksum')
    effect, fps, control, unit, slow, fast, flags = raw[5:12]
    if (any(raw[12:14]) or fps not in (0, P.CUSTOM_FPS_ID)
            or fps == P.CUSTOM_FPS_ID and (not unit or not fast or slow < fast)):
        raise ValueError('invalid PONG saved FPS or reserved bytes')
    values = dict(fps=fps, custom=(unit, slow, fast))
    if flags == MARKER:
        if control & ~DOWNSHIFT:
            raise ValueError('invalid PONG saved control bits')
        values.update(_recipe(effect & 7, effect >> 3 & 7, effect >> 6, control >> 2))
    elif effect or control & ~LEGACY_CONTROL or flags & ~LEGACY_FLAGS:
        raise ValueError('invalid PONG legacy effect, control or flag bits')
    return values


def encode_record(*, fps=0, custom=(0, 0, 0), landing=0, high_dpi=0, deadzone=0, downshift=0):
    """Encode only the fields implemented by the current PONG Mouse."""
    _recipe(landing, high_dpi, deadzone, downshift)
    effect = landing | high_dpi << 3 | deadzone << 6
    raw = P.ADV_MAGIC + bytes((VERSION, effect, fps, downshift << 2, *custom, MARKER, 0, 0))
    raw += (sum(raw) + 0x5A5A).to_bytes(2, 'little')
    decode_record(raw)
    return raw
