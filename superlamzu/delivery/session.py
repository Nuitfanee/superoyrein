"""Preserve user policy while rebuilding volatile radio queues."""
from ..platforms.thumb import addr


def session_policy_prepare(b, target):
    if not hasattr(b, 'wired_phase'):
        return []
    policy = b.sensor_tune['state'] - target.ADV_RAM
    wired = b.wired_phase['state'] - target.ADV_RAM
    defaults = b.sensor_tune['default'] | (int(b.wired_phase['default']) << 8)
    return (addr('r1', target.ADV_RAM)
        + ['ldrb r2,[r1]', 'cmp r2,#1', 'bne session_defaults',
           f'ldrb r4,[r1,#{policy}]', f'movs r2,#{b.sensor_tune["supported"]}',
           'ands r2,r4', 'cmp r2,r4', 'bne session_defaults',
           f'ldrb r2,[r1,#{wired}]', 'cmp r2,#1', 'bhi session_defaults',
           'lsls r2,r2,#8', 'orr r4,r4,r2', 'b session_captured',
           'session_defaults:', f'movw r4,#{defaults}', 'session_captured:'])


def session_policy_init(b, target):
    if not hasattr(b, 'wired_phase'):
        return []
    policy = b.sensor_tune['state'] - target.ADV_RAM
    wired = b.wired_phase['state'] - target.ADV_RAM
    # Preserve session choices across radio queue rebuilds; reset only runtime state.
    return [f'and r2,r4,#0xff', f'strb r2,[r1,#{policy}]',
            'movs r2,#0', f'strb r2,[r1,#{policy + 1}]',
            'movs r2,#1', f'strb r2,[r1,#{policy + 2}]',
            'movs r2,#0', f'strb r2,[r1,#{policy + 3}]',
            'ubfx r2,r4,#8,#1', f'strb r2,[r1,#{wired}]',
            f'strb r2,[r1,#{wired + 1}]']
