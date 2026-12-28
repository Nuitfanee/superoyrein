"""Versioned PAW3955 overlays in the native serialized sensor worker."""
from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.platforms.thumb import addr, call, tail
from . import recovery


OFFSET, CAPABILITIES = 28, 0x2F
EFFECT, CONTROL, STATUS, MODE = range(4)
STOCK, PENDING, VERIFIED, FAILED, BANK_FAULT = range(5)
# A pending restoration of the independent native ripple setting survives
# superseded generations. The bit is private and never part of the mode ID.
RESTORE_RIPPLE = 0x80

LANDING_FIELDS = ((0x0C, 0x4D), (0x18, 0x54), (0, 0x78), (0, 0x79))
LANDING_VALUES = ((0x90, 0x90, 1, 0x9C), (4, 4, 1, 0x9C), (2, 2, 10, 16))
HIGH_DPI_VALUES = (0, 0x80, 0x81, 0x82)
DEADZONE_VALUES = {0: 0x20, 1: 0, 3: 0x3F}


def _ripple(t):
    # Native message 7 normalizes its argument to a boolean and selects
    # 0D:4F=80/82. It does not belong to the native mode tables.
    return t.SENSOR_READY - 7


def ripple_gate(b, t, release):
    """Keep native Ripple intent current while a high-DPI override owns 0D:4F."""
    site = t.NATIVE_SETTING_WORKER_SPANS[0][0] + 6
    thorn = t.SENSOR_REINIT == 0x0E07EA30
    first = '029b394c' if thorn else '029b3a4c'
    original = (bytes.fromhex(first + '003b18bf01230d217f202370') +
                assemble(f'bl #{t.WR:#x}', site + 16) +
                bytes.fromhex('23784f20002b0cbf80218221' + ('bce7' if thorn else 'bae7')))
    literal = ((site + 6) & ~3) + 4 * original[2]
    if b.image.get(site, len(original)) != original or b.image.u32(literal) != _ripple(t):
        raise ValueError('unexpected native Ripple cache or worker')
    return [
        'ldr r3,[sp,#4]', 'cmp r3,#7', 'bne native',
        *addr('r3', t.ADV_RAM+OFFSET), 'ldrb r3,[r3]', 'tst r3,#0x38', 'beq native',
        'ldr r3,[sp,#8]', 'cmp r3,#0', 'it ne', 'movne r3,#1',
        *addr('r2', _ripple(t)), 'strb r3,[r2]', *tail(release, target=t), 'native:']


def legacy_landing(b, t):
    """Inside op7's critical section: r0 holds the updated smoothing byte."""
    if not hasattr(b, 'sensor_recipe'):
        return []
    return [*addr('r1', t.ADV_RAM+OFFSET), 'ldrb r2,[r1]', 'bic r2,r2,#7',
            'and r0,r0,#1', 'orrs r2,r0', 'strb r2,[r1]']


def legacy_downshift(b):
    """Inside op22's critical section: r7 points to op22; r2 is its mask."""
    if not hasattr(b, 'sensor_recipe'):
        return []
    return ['tst r2,#1', 'beq policy_done', 'ldrb r0,[r7]', 'and r0,r0,#1',
            'ldrb r1,[r7,#13]', 'bic r1,r1,#3', 'orrs r1,r0', 'strb r1,[r7,#13]',
            'policy_done:']


def _transaction(b, t):
    """r0 = rows, r1 = count. Verify the page and each selected field."""
    wr, rd = call(t.WR, target=t), call(t.RD, target=t)
    return b.code('sensor_recipe_transaction', [
        'push {r4-r7,lr}', 'sub sp,#12', 'str r0,[sp,#4]', 'str r1,[sp,#8]',
        'movs r6,#0', 'pass_start:', 'ldr r4,[sp,#4]', 'ldr r5,[sp,#8]', 'movs r7,#255',
        'loop:', 'ldrb r1,[r4]', 'cmp r7,r1', 'beq selected', 'mov r7,r1',
        'movs r0,#127', *wr, 'cmp r0,#0', 'beq fail', 'movs r0,#127', 'mov r1,sp',
        *rd, 'cmp r0,#0', 'beq fail', 'ldrb r0,[sp]', 'cmp r0,r7', 'bne fail',
        'selected:', 'ldrb r0,[r4,#1]', 'ldrb r1,[r4,#2]', 'cmp r6,#0', 'bne check',
        'ldrb r2,[r4,#3]', 'cmp r2,#0', 'beq next', *wr,
        'cmp r0,#0', 'beq fail', 'b next',
        # 00:47 is a commit strobe. Its return is checked on the write pass.
        'check:', 'cmp r0,#0x47', 'beq next', 'mov r1,sp', *rd,
        'cmp r0,#0', 'beq fail', 'ldrb r0,[sp]', 'ldrb r1,[r4,#2]', 'cmp r0,r1', 'bne fail',
        'next:', 'adds r4,#4', 'subs r5,#1', 'bne loop', 'adds r6,#1', 'cmp r6,#2',
        'blo pass_start', 'movs r4,#1', 'b restore', 'fail:', 'movs r4,#0',
        'restore:', *call(b.sensor_recovery['restore_bank0'], target=t),
        'ands r0,r4', 'add sp,#12', 'pop {r4-r7,pc}'])


def _table(b):
    # Each four-byte row is bank, register, expected byte, write flag. A
    # complete factory reload restores the mode-dependent stock values.
    rows = b''.join(bytes((p, r, v, 1)) for values in LANDING_VALUES for (p, r), v in zip(LANDING_FIELDS, values))
    rows += bytes(HIGH_DPI_VALUES)
    # Low CPI, office, and the four high-performance recipe families.
    stock = bytearray()
    for value, interval, multiplier in ((2, 1, 0x9C), (2, 10, 16), (16, 1, 0x9C),
                                        (144, 1, 0x9C), (19, 1, 0x9C), (39, 1, 0x9C)):
        for (p, reg), v in zip(LANDING_FIELDS, (value, value, interval, multiplier)):
            stock.extend((p, reg, v, 0))
    return (b.alloc('sensor_recipe_fields', rows, alignment=4),
            b.alloc('sensor_recipe_stock', stock, alignment=4))


def _worker(b, t, txn, table, stock):
    # Landing 4, high-DPI 1, dead zone 1, commit 1. op22 owns both fixes.
    state = t.ADV_RAM + OFFSET
    return b.code('sensor_recipe_worker', [
        *addr('r2', state), 'ldrb r3,[r2,#2]', 'cmp r3,#0', 'beq.w idle',
        'cmp r1,#1', 'blo.w idle', 'cmp r1,#3', 'bhi.w idle',
        f'cmp r0,#{2 if t.SENSOR_REINIT == 0x0E07EA30 else 1}', 'blo.w idle',
        'cmp r0,#5', 'beq.w idle', 'cmp r0,#7', 'bhi.w idle',
        'push {r3-r7,lr}', 'sub sp,#32', 'mov r4,r2', 'orr r5,r1,r0,lsl #4',
        'ldr r6,[r4]', *addr('r7', table), 'mov r3,sp',
        'and r0,r6,#7', 'cmp r0,#2', 'blo native_landing', 'cmp r0,#4', 'bhi.w failed',
        'subs r0,#2', 'add r0,r7,r0,lsl #4', 'b copy_landing',
        'native_landing:', *addr('r0', stock), 'cmp r5,#0x20', 'it lo', 'addlo r0,#16',
        'cmp r5,#0x32', 'blo copy_landing', 'and r1,r5,#15', 'cmp r1,#1', 'beq copy_landing',
        'lsrs r1,r5,#4', 'subs r1,#1', 'cmp r1,#5', 'it hs', 'subhs r1,#1',
        'add r0,r0,r1,lsl #4', 'copy_landing:', 'movs r1,#4',
        'landing:', 'ldr r2,[r0],#4', 'str r2,[r3],#4', 'subs r1,#1', 'bne landing',
        'ubfx r0,r6,#3,#3', 'cmp r0,#4', 'bhi.w failed',
        'cbz r0,stock_ripple', 'adds r0,#47', 'ldrb r1,[r7,r0]', 'b ripple',
        'stock_ripple:', 'cmp r6,#0', 'bge deadzone', *addr('r0', _ripple(t)),
        'ldrb r1,[r0]', 'cmp r1,#0', 'ite eq', 'moveq r1,#128', 'movne r1,#130',
        'ripple:', 'movw r2,#0x4f0d', 'orr r2,r2,r1,lsl #16', 'orr r2,r2,#0x1000000',
        'str r2,[r3],#4',
        'deadzone:', 'ubfx r0,r6,#6,#2', 'movw r2,#0x6b06', f'movs r1,#{DEADZONE_VALUES[0]}',
        'cbz r0,record_deadzone', 'cmp r0,#1', 'ite eq',
        f'moveq r1,#{DEADZONE_VALUES[1]}', f'movne r1,#{DEADZONE_VALUES[3]}',
        'orr r2,r2,#0x1000000',
        'record_deadzone:', 'orr r2,r2,r1,lsl #16', 'str r2,[r3],#4',
        'mov r0,sp', 'tst r6,#0x38', 'bne strobe',
        'cmp r6,#0', 'bge apply', 'strobe:', 'movw r2,#0x4700', 'movt r2,#0x101',
        'str r2,[r3],#4', 'apply:', 'subs r1,r3,r0', 'lsrs r1,#2', *call(txn, target=t),
        'cmp r0,#0', 'beq failed', 'publish:', '.hword 0xf3ef,0x8c10', 'cpsid i',
        *recovery.stale(t, 'stale'), 'ldr r0,[r4]', 'cmp r0,r6', 'bne stale',
        f'movs r1,#{VERIFIED}', 'strb r1,[r4,#2]', 'strb r5,[r4,#3]',
        'stale:', '.hword 0xf38c,0x8810', 'b out', 'failed:', *recovery.failed(t),
        'out:', 'add sp,#32', 'pop {r3-r7,pc}', 'idle:', 'bx lr'])


def install(b, t):
    if b.profile != 'SUPER' or t.ADV_BYTES < OFFSET+4 or t.ADV_RAM & 3:
        raise ValueError('PAW3955 recipe requires a guarded SUPER worker')
    recovery.install(b, t)
    txn = _transaction(b, t)
    fields, stock = _table(b)
    worker = _worker(b, t, txn, fields, stock)
    retire = b.code('sensor_recipe_retire', [
        *addr('r3', t.ADV_RAM+OFFSET), '.hword 0xf3ef,0x8c10', 'cpsid i',
        *recovery.stale(t, 'pending', tmp='r1'), 'ldrb r1,[r3,#2]', 'cmp r1,#0', 'beq idle',
        'cmp r0,#0', 'beq pending', 'adds r0,#2', 'b store',
        'idle:', 'cmp r0,#2', 'bne done', 'movs r0,#4', 'b store',
        'pending:', 'ldrb r0,[r3,#2]', 'cbz r0,done', 'movs r0,#1',
        'store:', 'strb r0,[r3,#2]', 'ldrb r0,[r3,#3]', 'and r0,r0,#128', 'strb r0,[r3,#3]',
        'done:', '.hword 0xf38c,0x8810', 'bx lr'])
    b.sensor_recipe = dict(operation=P.SENSOR_RECIPE, version=P.SENSOR_RECIPE_VERSION,
                           state=t.ADV_RAM+OFFSET, state_bytes=4, supported=CAPABILITIES,
                           worker=worker, transaction=txn, retire=retire, fields=fields, stock=stock,
                           ripple=_ripple(t))
    return b.sensor_recipe


def router(b, t, get, set_):
    op, version = P.SENSOR_RECIPE, P.SENSOR_RECIPE_VERSION
    state = b.sensor_recipe['state']
    getter = b.code('sensor_recipe_get', [
        f'cmp r5,#{op}', 'beq ours', *tail(get, target=t),
        'ours:', 'cmp r6,#0', 'bne bad', 'ldrb r0,[r4,#3]', 'cmp r0,#2', 'bne bad',
        'push {r7,lr}', f'movs r0,#{version}', 'strb r0,[r4,#8]',
        f'movs r0,#{CAPABILITIES}', 'strb r0,[r4,#9]', *addr('r3', t.ADV_RAM),
        '.hword 0xf3ef,0x8710', 'cpsid i', 'ldrb r0,[r3,#28]', 'strb r0,[r4,#10]',
        'ldrb r2,[r3,#16]', 'and r0,r2,#1', 'strb r0,[r4,#11]',
        'ubfx r0,r2,#2,#1', 'strb r0,[r4,#18]',
        'ldrb r0,[r3,#30]', 'strb r0,[r4,#12]', 'ldrb r1,[r3,#31]',
        'and r1,r1,#127', 'strb r1,[r4,#13]', 'ldr r0,[r3,#20]', 'strh r0,[r4,#14]',
        'lsrs r0,#16', 'strh r0,[r4,#16]', '.hword 0xf387,0x8810', 'movs r0,#13',
        'strb r0,[r4,#3]', 'movs r0,#1', 'pop {r7,pc}', 'bad:', 'movs r0,#0', 'bx lr'])
    setter = b.code('sensor_recipe_set', [
        f'cmp r5,#{op}', 'beq ours', f'cmp r5,#{P.SMOOTHING}', 'bne next',
        'ldrb r0,[r4,#8]', 'cmp r0,#0', 'bne.w bad', 'next:', *tail(set_, target=t),
        'ours:', 'cmp r6,#0', 'bne.w bad', 'ldrb r0,[r4,#3]', 'cmp r0,#5', 'bne.w bad',
        'ldrb r0,[r4,#8]', f'cmp r0,#{version}', 'bne.w bad', 'ldrb r0,[r4,#9]',
        'and r1,r0,#7', 'cmp r1,#4', 'bhi.w bad', 'cmp r1,#1', 'beq.w bad',
        'lsrs r1,r0,#6', 'cmp r1,#2', 'beq.w bad', 'ubfx r1,r0,#3,#3', 'cmp r1,#4',
        'bhi.w bad', 'ldrb r1,[r4,#10]', 'cmp r1,#1', 'bhi.w bad',
        'push {r7,lr}', *addr('r3', t.ADV_RAM), '.hword 0xf3ef,0x8710', 'cpsid i',
        'ldrb r2,[r3,#28]', 'tst r2,#0x38', 'ldrb r2,[r3,#31]',
        'it ne', 'orrne r2,r2,#128', 'and r2,r2,#128', 'strb r2,[r3,#31]',
        'strb r0,[r3,#28]', 'strb r1,[r3,#29]', 'movs r2,#1', 'strb r2,[r3,#30]',
        'ldrb r2,[r3,#16]', 'bfi r2,r1,#0,#1', 'strb r2,[r3,#16]',
        'movs r2,#0', 'strb r2,[r3,#17]', 'strb r2,[r3,#19]',
        'ldrb r2,[r3,#18]', 'bic r2,r2,#2', 'orr r2,r2,#5', 'strb r2,[r3,#18]',
        *addr('r1', t.SMOOTHING_STATE), 'ldrb r2,[r1]', 'and r2,r2,#128',
        'and r0,r0,#7', 'cmp r0,#1', 'bhi extended',
        'orrs r2,r0', 'orr r2,r2,#2', 'extended:', 'strb r2,[r1]',
        *recovery.changed(t), '.hword 0xf387,0x8810',
        *addr('r0', t.SENSOR_READY), 'ldrb r0,[r0]', 'cbz r0,reply',
        *addr('r0', t.SENSOR_MODE), 'ldrb r0,[r0]', *call(t.SET_SENSOR_MODE, target=t),
        'reply:', 'movs r0,#2', 'strb r0,[r4,#3]', 'pop {r7,lr}', *tail(getter, target=t),
        'bad:', 'movs r0,#0', 'bx lr'])
    b.sensor_recipe.update(get=getter, set=setter)
    return getter, setter
