"""Apply a requested mouse policy only after a complete native PAW3955 recipe."""
from superlamzu.config import protocol as P
from superlamzu.platforms.thumb import addr, call, tail
from superlamzu.builds.common import assemble
from . import recovery


# The native threshold pairs have their low byte at the higher address.
def _downshift(native, x, y):
    rows = [(5, 0x44, native, native | 0x40)]
    for low, original in ((0x4F, x), (0x52, y)):
        rows.extend(((0, low, original & 255, 0x3F), (0, low-1, original >> 8, 0x9C)))
    return (*rows, (0, 0x47, 0, 1))


LOW = _downshift(5, 0x004F, 0x004F)
OFFICE = _downshift(4, 0x13D8, 0x13B5)
GAME = _downshift(4, 0x4EFC, 0x4E70)
CE_V1 = ((5, 0x5F, 0x90, 0x80), (5, 0x6D, 0xB8, 0xEA),
         (9, 0x40, 1, 3), (9, 0x44, 0x88, 8), (9, 0x47, 0, 0x20),
         (9, 0x4F, 0x0C, 8), (9, 0x51, 4, 0x0C), (9, 0x73, 0x0C, 0x0A))
CE_V2 = ((9, 0x44, 0x88, 8), (9, 0x47, 3, 0x20),
         (9, 0x4F, 0x0C, 8), (9, 0x51, 8, 0x0C))
STATE_OFFSET = 16  # 4 bytes of the retired SUPER ticks counter; FULL never installs this.
BANK_RESTORE_ATTEMPTS = recovery.BANK_RESTORE_ATTEMPTS


def install_transaction(b, t, restore, *, verify_bank=False):
    """r2=0 verifies native fields, r2=1 writes and verifies an overlay."""
    wr, rd = call(t.WR, target=t), call(t.RD, target=t)
    return b.code('sensor_tune_transaction', [
        'push {r4-r7,lr}', 'sub sp,#12', 'str r0,[sp,#4]', 'str r1,[sp,#8]',
        'mov r6,r2', 'cmp r6,#0', 'beq reads', 'movs r2,#0', 'b phase',
        'reads:', 'movs r2,#1', 'phase:', 'strb r2,[sp,#1]', 'ldr r4,[sp,#4]',
        'ldr r5,[sp,#8]', 'movs r7,#255', 'row:', 'ldrb r1,[r4]',
        'cmp r7,r1', 'beq selected', 'mov r7,r1', 'movs r0,#127', *wr,
        'cmp r0,#0', 'beq fail',
        *(['movs r0,#127', 'mov r1,sp', *rd, 'cmp r0,#0', 'beq fail',
           'ldrb r0,[sp]', 'cmp r0,r7', 'bne fail'] if verify_bank else []),
        'selected:', 'ldrb r0,[r4,#1]',
        'ldrb r2,[sp,#1]', 'cmp r2,#0', 'bne read', 'ldrb r1,[r4,#3]', *wr,
        'cmp r0,#0', 'beq fail', 'b next', 'read:',
        # Only 00:47 is a strobe. 09:47 remains a readable CE field.
        'cmp r7,#0', 'bne readable', 'cmp r0,#0x47', 'beq next', 'readable:', 'mov r1,sp', *rd,
        'cmp r0,#0', 'beq fail', 'add r1,r4,r6', 'ldrb r1,[r1,#2]',
        'ldrb r0,[sp]', 'cmp r0,r1', 'bne fail', 'next:', 'adds r4,#4',
        'subs r5,#1', 'bne row', 'ldrb r2,[sp,#1]', 'cmp r2,#0', 'beq reads',
        *call(restore, target=t), 'cmp r0,#0', 'beq unsafe', 'movs r0,#1', 'b out',
        'fail:', *call(restore, target=t), 'cmp r0,#0', 'beq unsafe', 'movs r0,#0',
        'b out', 'unsafe:', 'movs r0,#2',
        'out:', 'add sp,#12', 'pop {r4-r7,pc}'])


def install_worker(b, t, *, has_m1):
    from superlamzu.config.state_layout import OFF
    from superlamzu.sampling import wired_phase
    if (b.profile != 'SUPER' or getattr(t, 'PAW3950_ONLY', False)
            or (OFF['ticks'], OFF['not_ready']) != (STATE_OFFSET, STATE_OFFSET + 4)
            or t.ADV_BYTES < STATE_OFFSET + 4):
        raise ValueError('sensor-tune requires the retired SUPER ticks word on a PAW3955 target')
    restore = b.sensor_recovery['restore_bank0']
    txn = b.sensor_recovery['transaction']
    items = (('low', LOW), ('office', OFFICE), ('game', GAME), ('ce1', CE_V1), ('ce2', CE_V2))
    tables = {k: b.alloc('sensor_tune_' + k, bytes(x for row in rows for x in row))
              for k, rows in items}

    def process(bit, table, rows, after):
        return [*addr('r0', tables[table]), f'movs r1,#{len(rows)}',
                f'ubfx r2,r6,#{bit.bit_length()-1},#1', *call(txn, target=t),
                'cmp r0,#1', 'bne.w fail',
                f'and r0,r6,#{bit}', 'orrs r7,r0', f'b {after}']

    state = t.ADV_RAM + STATE_OFFSET
    # Cold reset (and a later sensor-only reinitialization) runs its own
    # startup script, not a mode table. Keep its write native; retire results
    # for the old recipe without using uninitialized RAM to tune the sensor.
    site = t.DOWNSHIFT_STARTUP_SITE
    if b.image.get(site - 4, 8) != bytes.fromhex('04214420') + assemble(f'bl #{t.WR:#x}', site):
        raise ValueError('sensor startup downshift preimage changed')
    cold = b.code('sensor_policy_startup', [
        'push {r0,r1,r4,lr}', *addr('r3', state), '.hword 0xf3ef,0x8410', 'cpsid i',
        # The worker's internal reset retires its own fault at dispatch exit.
        # An independent restart invalidates both op26 and FPS admission.
        'ldrb r2,[r3,#8]', 'cbnz r2,out', 'ldrb r2,[r3,#14]', 'cbz r2,policy',
        *recovery.changed(t), 'policy:', 'movs r0,#0', *call(b.sensor_recovery['retire'], target=t),
        'out:', '.hword 0xf384,0x8810', 'pop {r0,r1,r4,lr}', *tail(t.WR, target=t)])
    b.bl(site, cold, 'invalidate mouse policy on native sensor startup')
    # +0 request, +1 verified applicable mask, +2 status in bits 0..1 and
    # dirty features in bits 2..4, +3 last inspected recipe. Keep sentinel
    # modes untouched: mode 5 in particular may retain an earlier recipe.
    lines = [*addr('r2', state), 'ldrb r3,[r2]', 'cbnz r3,inspect',
             'ldrb r3,[r2,#2]', 'tst r3,#1', 'bne inspect', 'bx lr',
             'inspect:', 'cmp r1,#1', 'blo skip', 'cmp r1,#3', 'bhi skip',
             f'cmp r0,#{1 if has_m1 else 2}', 'blo skip', 'cmp r0,#7', 'bhi skip',
             'cmp r0,#5', 'bne begin', 'skip:', 'bx lr', 'begin:',
             'push {r4-r7,lr}', 'sub sp,#12', 'mov r4,r2', 'orr r5,r1,r0,lsl #4',
             '.hword 0xf3ef,0x8c10', 'cpsid i', 'ldrb r6,[r4]', 'ldrb r3,[r4,#2]',
             'lsrs r3,r3,#2', 'orrs r3,r6', 'strb r3,[sp]', 'lsls r3,r3,#2',
             'adds r3,#1', 'strb r3,[r4,#2]', 'movs r7,#0', 'strb r7,[r4,#1]',
             '.hword 0xf38c,0x8810', 'ldrb r2,[sp]', f'tst r2,#{P.TUNE_FIX_AB}', 'beq ce',
             'cmp r0,#2', 'beq low', 'cmp r1,#1', 'beq low', 'cmp r0,#1', 'beq office',
             *process(P.TUNE_FIX_AB, 'game', GAME, 'ce'),
             'office:', *process(P.TUNE_FIX_AB, 'office', OFFICE, 'ce'),
             'low:', *process(P.TUNE_FIX_AB, 'low', LOW, 'ce'),
             'ce:', 'cmp r5,#0x61', 'blo publish', 'ldrb r2,[sp]', f'tst r2,#{P.TUNE_CE_LITE}',
             'beq publish', 'and r2,r5,#15', 'cmp r2,#1', 'bne ce2',
             *process(P.TUNE_CE_LITE, 'ce1', CE_V1, 'publish'),
             'ce2:', 'cmp r2,#2', 'bne publish', *process(P.TUNE_CE_LITE, 'ce2', CE_V2, 'publish'),
             'publish:', 'movs r1,#2', 'b commit', 'fail:', *recovery.failed(t),
             'ldrb r1,[sp]', 'lsls r1,r1,#2',
             'adds r1,#3', 'movs r7,#0', 'commit:', '.hword 0xf3ef,0x8c10', 'cpsid i',
             *recovery.stale(t, 'changed'),
             'ldrb r0,[r4]', 'cmp r0,r6', 'bne changed', 'ldrb r0,[r4,#2]',
             'lsrs r0,r0,#2', 'ldrb r2,[sp]', 'cmp r0,r2', 'bne changed', 'strb r7,[r4,#1]',
             'strb r1,[r4,#2]', 'strb r5,[r4,#3]', 'changed:', '.hword 0xf38c,0x8810',
             'add sp,#12', 'pop {r4-r7,pc}']
    worker = b.code('sensor_tune_worker', lines)
    persistence = (dict(downshift='advanced-save', ce_lite='advanced-save')
                   if getattr(b, 'saved_v10', False) else 'session-only')
    b.sensor_tune = dict(operation=P.SENSOR_POLICY, version=P.SENSOR_POLICY_VERSION,
                         supported=P.POLICY_MASK, default=P.POLICY_DEFAULT, persistence=persistence,
                         state=state, state_bytes=4, worker=worker, transaction=txn,
                         restore_bank0=restore, recover_bank0=b.sensor_recovery['recover_bank0'])
    wired_phase.install(b, t)
    return worker


def router(b, t, get, set_):
    from superlamzu.config.product_version import reply_lines
    from . import recipe
    state = t.ADV_RAM + STATE_OFFSET
    op = P.SENSOR_POLICY
    reject = ['cmp r0,#0', 'bne bad']
    getter = b.code('sensor_tune_get', [
        f'cmp r5,#{P.PRODUCT_VERSION}', 'bne policy', 'cmp r6,#0', 'bne bad',
        'ldrb r0,[r4,#3]', 'cmp r0,#2', 'bne bad', *reply_lines(), 'movs r0,#1', 'bx lr',
        'policy:', f'cmp r5,#{op}', 'beq ours', *tail(get, target=t), 'ours:', 'cmp r6,#0', 'bne bad',
        'ldrb r0,[r4,#3]', 'cmp r0,#2', 'bne bad', *addr('r1', state),
        '.hword 0xf3ef,0x8c10', 'cpsid i', 'ldrb r0,[r1]', 'strb r0,[r4,#10]',
        'ldrb r0,[r1,#1]', 'strb r0,[r4,#11]', 'ldrb r0,[r1,#2]', 'and r0,r0,#3',
        'strb r0,[r4,#12]', 'ldrb r0,[r1,#3]', 'strb r0,[r4,#13]', '.hword 0xf38c,0x8810',
        f'movs r0,#{P.SENSOR_POLICY_VERSION}', 'strb r0,[r4,#8]', f'movs r0,#{P.POLICY_MASK}',
        'strb r0,[r4,#9]', 'movs r0,#8', 'strb r0,[r4,#3]', 'movs r0,#1', 'bx lr',
        'bad:', 'movs r0,#0', 'bx lr'])
    setter = b.code('sensor_tune_set', [
        f'cmp r5,#{op}', 'beq ours', *tail(set_, target=t), 'ours:', 'cmp r6,#0', 'bne bad',
        'ldrb r0,[r4,#3]', 'cmp r0,#4', 'bne bad', 'ldrb r2,[r4,#8]', 'cmp r2,#0',
        'beq bad', f'bic r0,r2,#{P.POLICY_MASK}', *reject, 'ldrb r3,[r4,#9]',
        'bic r0,r3,r2', *reject, 'push {r7,lr}', *addr('r7', state),
        '.hword 0xf3ef,0x8c10', 'cpsid i', 'ldrb r1,[r7]', 'bic r1,r1,r2',
        'orrs r1,r3', 'strb r1,[r7]', 'movs r0,#0', 'strb r0,[r7,#1]',
        *recipe.legacy_downshift(b),
        'ldrb r0,[r7,#2]', 'orr r0,r0,r2,lsl #2', 'bic r0,r0,#2', 'orr r0,r0,#1',
        'strb r0,[r7,#2]', *recovery.changed(t),
        '.hword 0xf38c,0x8810', *addr('r0', t.SENSOR_READY),
        'ldrb r0,[r0]', 'cbz r0,reply', *addr('r0', t.SENSOR_MODE), 'ldrb r0,[r0]',
        *call(t.SET_SENSOR_MODE, target=t), 'reply:', 'movs r0,#2', 'strb r0,[r4,#3]',
        'pop {r7,lr}', *tail(getter, target=t), 'bad:', 'movs r0,#0', 'bx lr'])
    from superlamzu.sampling import wired_phase
    return wired_phase.router(b, t, getter, setter)
