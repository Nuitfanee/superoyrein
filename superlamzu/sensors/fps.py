"""PAW3955 preset identities, worker transactions and readback."""
from superlamzu.targets import target as T
from ..config.state_layout import inc, without_diagnostic_counters
from ..platforms.thumb import addr, call, tail
from . import recovery

# Source mechanism's periods. Keep the target mode/variant's 06:6D/6E pair.
# Index zero is stock, so preset identifiers are unambiguous on the wire.
PRESETS = (
    ('stock', 0, 0, 0),
    ('20k', 20, 2, 2), ('19k', 21, 2, 2), ('18k', 22, 2, 2),
    ('17k', 24, 2, 2), ('16k', 25, 2, 2), ('15k', 27, 2, 2),
    ('14k', 29, 2, 2), ('13k', 31, 2, 2), ('12k', 33, 2, 2),
    ('11k', 36, 2, 2), ('10k', 20, 4, 4), ('9k', 22, 4, 4),
    ('8k', 20, 5, 5), ('7k', 38, 3, 3), ('6k', 33, 4, 4),
    ('5k', 20, 8, 8), ('4k', 20, 10, 10),
    ('13-20k', 20, 3, 2), ('10-20k', 20, 4, 2),
    ('8-20k', 20, 5, 2), ('6.7-20k', 20, 6, 2), ('5-20k', 20, 8, 2),
    ('8-16k', 25, 4, 2), ('8-13k', 20, 5, 3), ('8-12k', 33, 3, 2),
    ('9.2k', 29, 3, 3), ('6.9k', 29, 4, 4), ('5.5k', 29, 5, 5),
    ('4.6k', 29, 6, 6), ('9.2-13.8k', 29, 3, 2),
    ('6.9-13.8k', 29, 4, 2), ('5.5-13.8k', 29, 5, 2),
    ('4-8k', 20, 10, 5), ('13.3k', 20, 3, 3),
    # Append only: the original 0..34 IDs retain their exact register recipes.
    # Scope observations give ~15.83k for U=24; U=23 brackets the 16k target
    # at ~16.52k. These names are calibration candidates, not measured FPS.
    ('16k-cal', 24, 2, 2), ('16k-cal-fast', 23, 2, 2),
    # ID37 is the dev single-multiplier recipe; ID34 stays 20/3/3.
    ('13.3k-b', 60, 1, 1),
)
LEGACY_PRESET_COUNT = 35
SUPPORTED_PRESET_COUNTS = (LEGACY_PRESET_COUNT, 37, len(PRESETS))


def _fps_lines(table, custom, *, target=T, guarded=None):
    ADV_RAM, WR, RD = target.ADV_RAM, target.WR, target.RD
    from functools import partial
    call = partial(globals()["call"], target=target)
    tail = partial(globals()["tail"], target=target)
    if table is None:
        # Native dispatcher inputs, not the mode globals (updated later).
        # m2 uses the first row for every CPI; m4 has its own two families.
        # Office always verifies native timing; a game-only selection waits.
        return ['cmp r0,#1', 'beq stock', *addr('r2', ADV_RAM), 'ldrb r2,[r2,#3]',
            'cmp r2,#255', 'beq custom', 'stock:', 'push {r4,lr}',
            'adr r2,stock_values', 'cmp r0,#2', 'beq verify',
            'cmp r0,#4', 'it eq', 'addeq r2,#24', 'cmp r1,#1', 'it ne', 'addne r2,#12',
            'verify:', 'mov r0,r2', 'movs r1,#3', 'movs r2,#0', *call(guarded['transaction']),
            'cmp r0,#1', 'bne failed', *addr('r0', ADV_RAM),
            '.hword 0xf3ef,0x8c10', 'cpsid i',
            *recovery.stale(target, 'unmask', tmp='r1'),
            'movs r1,#0', 'str r1,[r0,#184]', 'strb r1,[r0,#8]',
            'ldrb r2,[r0,#3]', 'cbnz r2,unmask', 'strb r1,[r0,#9]',
            'unmask:', '.hword 0xf38c,0x8810', 'pop {r4,pc}',
            'failed:', *recovery.failed(target), 'pop {r4,pc}', 'custom:', *tail(custom),
            '.balign 4', 'stock_values:',
            *(f'.byte 6,83,{slow},0,6,98,{fast},0,7,66,{unit},0'
              for unit, slow, fast in ((40, 3, 1), (40, 1, 1), (20, 3, 2), (37, 1, 1)))]
    def readback(reg, offset):
        return ([f'movs r0,#{reg}', 'mov r1,sp'] + call(RD)
            + ['cmp r0,#0', 'beq.w fail', 'ldrb r0,[sp]',
               f'ldrb r1,[r6,#{offset}]', 'cmp r0,r1', 'bne.w fail'])
    # Called only after original RAM recipe dispatcher, inside the sensor worker.
    return (['push {r4,r5,r6,r7,lr}', 'sub sp,#4'] + addr('r4', ADV_RAM)
        + ['ldrb r5,[r4,#3]', 'cmp r5,#255', 'bne preset',
           'add sp,#4', 'pop {r4,r5,r6,r7,lr}'] + tail(custom)
        + ['preset:', 'cmp r5,#0', 'beq.w stock',
           'movs r0,#1', 'strb r0,[r4,#9]',
           f'cmp r5,#{len(PRESETS)}', 'bhs.w fail', 'mov r7,r5', 'subs r5,#1',
           'add r5,r5,r5,lsl #1'] + addr('r6', table)
        + ['add r6,r5', 'movs r0,#0x7f', 'movs r1,#6'] + call(WR)
        + ['cmp r0,#0', 'beq.w fail', 'movs r0,#0x53', 'ldrb r1,[r6,#1]'] + call(WR)
        + ['cmp r0,#0', 'beq.w fail'] + readback(0x53, 1)
        + ['movs r0,#0x62', 'ldrb r1,[r6,#2]'] + call(WR)
        + ['cmp r0,#0', 'beq.w fail'] + readback(0x62, 2)
        + ['movs r0,#0x7f', 'movs r1,#7'] + call(WR)
        + ['cmp r0,#0', 'beq fail', 'movs r0,#0x42', 'ldrb r1,[r6]'] + call(WR)
        + ['cmp r0,#0', 'beq fail'] + readback(0x42, 0)
        + ['movs r0,#0x7f', 'movs r1,#0'] + call(WR)
        + ['cmp r0,#0', 'beq fail', 'mov r5,r7', 'stock:',
           '.hword 0xf3ef,0x8c10', 'cpsid i',
           'strb r5,[r4,#8]', 'ldrb r0,[r4,#3]', 'cmp r0,r5', 'bne out',
           'movs r0,#0', 'strb r0,[r4,#9]']
        + inc('fps_apply') + ['out:', '.hword 0xf38c,0x8810',
           'add sp,#4', 'pop {r4,r5,r6,r7,pc}', 'fail:'] + inc('fps_fail')
        + ['movs r0,#0x7f', 'movs r1,#0'] + call(WR)
        + ['add sp,#4', 'pop {r4,r5,r6,r7,pc}'])

def _custom_fps_lines(*, target=T, guarded=None):
    ADV_RAM, WR, RD = target.ADV_RAM, target.WR, target.RD
    from functools import partial
    call = partial(globals()["call"], target=target)
    """A worker-only three-register transaction, with real SPI verification.

    No sensor access occurs in the HID handler. Snapshot all three bytes while
    interrupts are masked; a concurrent SET can never splice two recipes.
    r5/r6/r7 keep the snapshot across the native SPI calls.
    """
    lines = (['push {r4,r5,r6,r7,lr}', 'sub sp,#12'] + addr('r4', ADV_RAM)
        + ['.hword 0xf3ef,0x8c10', 'cpsid i',
           'ldrb r5,[r4,#13]', 'ldrb r6,[r4,#14]', 'ldrb r7,[r4,#15]',
           'movs r0,#1', 'strb r0,[r4,#9]',
           'movs r0,#0', 'strb r0,[r4,#187]',
           '.hword 0xf38c,0x8810',
           'cmp r5,#0', 'beq fail', 'cmp r7,#0', 'beq fail',
           'cmp r6,r7', 'blo fail',
           'movs r0,#0', 'str r0,[sp]',
           'strb r5,[sp,#4]', 'strb r6,[sp,#5]', 'strb r7,[sp,#6]',
           'movs r5,#10', 'adr r6,commands',
           'transaction:', 'ldrb r0,[r6],#1', 'ldrb r1,[r6],#1',
           'cmp r0,#128', 'bhs read', 'cmp r0,#127', 'beq write',
           'ldrb r1,[sp,r1]', 'write:'] + call(WR)
        + ['b checked', 'read:', 'subs r0,#128', 'add r1,sp,r1'] + call(RD)
        + ['checked:', 'cmp r0,#0', 'beq fail', 'subs r5,#1', 'bne transaction',
           'ldrb r5,[sp,#4]', 'ldrb r6,[sp,#5]', 'ldrb r7,[sp,#6]'])
    # The table re-selects both pages and verifies actual SPI readback.
    restore = (call(guarded['restore_bank0']) if guarded else
               ['movs r0,#127', 'movs r1,#0'] + call(WR))
    lines += ['ldrb r0,[sp]', 'cmp r0,r5', 'bne fail',
              'ldrb r0,[sp,#1]', 'cmp r0,r6', 'bne fail',
              'ldrb r0,[sp,#2]', 'cmp r0,r7', 'bne fail'] + restore
    publish = ['movs r0,#1', 'strb r0,[sp,#3]',
               'ldr r0,[sp]', 'str r0,[r4,#184]',
               'movs r0,#255', 'strb r0,[r4,#8]']
    lines += ['cmp r0,#0', 'beq unsafe' if guarded else 'beq fail',
              '.hword 0xf3ef,0x8c10', 'cpsid i',
              *(recovery.stale(target, 'changed') if guarded else publish),
              'ldrb r1,[r4,#3]', 'cmp r1,#255', 'bne changed',
              'ldrb r1,[r4,#13]', 'cmp r1,r5', 'bne changed',
              'ldrb r1,[r4,#14]', 'cmp r1,r6', 'bne changed',
              'ldrb r1,[r4,#15]', 'cmp r1,r7', 'bne changed',
              *(publish if guarded else []),
              'movs r0,#0', 'strb r0,[r4,#9]',
              'changed:', '.hword 0xf38c,0x8810'] + inc('fps_apply')
    lines += ['add sp,#12', 'pop {r4,r5,r6,r7,pc}', 'fail:'] + inc('fps_fail')
    lines += restore
    if guarded:
        lines += ['unsafe:', *recovery.failed(target)]
    lines += ['add sp,#12', 'pop {r4,r5,r6,r7,pc}', '.balign 4', 'commands:',
              '.byte 127,6,83,5,98,6,127,7,66,4,127,6,211,1,226,2,127,7,194,0']
    return lines


def install_fps(b, *, target=T, telemetry=True):
    table = None
    preset_count = 1
    guarded = getattr(b, 'sensor_recovery', None)
    custom_lines = _custom_fps_lines(target=target, guarded=guarded)
    if telemetry:
        preset_count = len(PRESETS)
        table = b.alloc('advanced_fps_table', bytes(v for _, u, s, f in PRESETS[1:] for v in (u, s, f)))
    else:
        custom_lines = without_diagnostic_counters(custom_lines)
    custom = b.code('advanced_custom_fps_apply', custom_lines)
    fps = b.code('advanced_fps_apply', _fps_lines(table, custom, target=target, guarded=guarded))
    return fps, custom, preset_count
