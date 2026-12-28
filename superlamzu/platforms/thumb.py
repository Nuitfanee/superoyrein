"""Select direct or interworking branches from the target execution range."""
from struct import pack

from superlamzu.targets import target as T


def addr(reg, value):
    return [f'movw {reg},#{value & 65535}', f'movt {reg},#{value >> 16}']


def call(value, *, target=T):
    # Generated helpers run in the small native Flash recipe span. Native and
    # generated Flash callees fit BL; copied RAM code still needs BLX.
    if target.BASE <= value < target.BASE + target.SPAN:
        return [f'bl #{value & ~1:#x}']
    return addr('r12', value | 1) + ['blx r12']


def tail(value, *, target=T):
    if target.BASE <= value < target.BASE + target.SPAN:
        return [f'b.w #{value & ~1:#x}']
    return addr('r12', value | 1) + ['bx r12']


def absolute_jump(entry, site, size):
    """Replace whole Thumb instructions with a register-neutral long jump."""
    from superlamzu.builds.common import assemble

    pad = (-site) & 3
    used = 8 + pad
    if site & 1 or size < used or size & 1:
        raise ValueError(f'Thumb literal jump does not fit at {site:#x} ({size} bytes)')
    return (assemble(f'ldr.w pc,[pc,#{pad * 2}]', site) +
            b'\x00\xbf' * (pad // 2) + pack('<I', entry | 1) +
            b'\x00\xbf' * ((size - used) // 2))
