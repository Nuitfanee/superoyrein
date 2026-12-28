"""Shared SUPER save/load generator for the two native 16-byte storage owners."""
from superlamzu.platforms.thumb import addr, call, tail
from . import protocol as P
from .saved_v10 import AUTO, DOWNSHIFT, CE, SYNC_VERSION as VERSION
from superlamzu.sampling.wired_phase import OFFSET as WIRED_OFFSET


def install(b, t, legacy, *, slot_state, live_state, slot_modes, motion=True):
    """Select only fields with an installed owner on this particular mouse."""
    features = 0
    if getattr(b, 'auto_link_enabled', False):
        features |= AUTO
    if not hasattr(b, 'sensor_recipe'):
        raise ValueError('v11 needs the PAW3955 recipe owner')
    validate = validator(b, t, legacy, slot_modes=slot_modes | 1, features=features,
                         live_delta=live_state is not None, motion=motion)
    save = b.code('settings_save', save_lines(
        t, validate, slot_state=slot_state, live_state=live_state, features=features))
    cold = load_lines(t, features=features)
    b.saved_v10_features = features
    return validate, save, cold


def validator(b, t, legacy, *, slot_modes, features, live_delta=True, motion=True):
    """Validate the version before consuming any request bits as runtime state."""
    if b.profile != 'SUPER' or t.ADV_BYTES < 158 or not slot_modes & 1:
        raise ValueError('v11 requires SUPER session state and native sampling support')
    return b.code('settings_validate', validate_lines(
        t, legacy, slot_modes=slot_modes, features=features, live_delta=live_delta,
        motion=motion))


def checksum_lines():
    """Compute the shared SLZ2 checksum in r2 from the aligned record in r0."""
    return ['movs r1,#0', 'movw r2,#0x5a5a', 'sum:', 'ldrb r3,[r0,r1]',
            'adds r2,r3', 'adds r1,#1', 'cmp r1,#14', 'bne sum']


def validate_lines(t, legacy, *, slot_modes, features, live_delta=True, motion=True,
                   stock_effect_only=False):
    if features & ~AUTO:
        raise ValueError('unknown save capability')
    forbidden = 255 ^ (1 | DOWNSHIFT | CE)
    flags = 0xDD | (0 if live_delta else 32) | (0 if motion else 2)
    effects = ['cmp r1,#0', 'bne bad'] if stock_effect_only else [
        'and r2,r1,#7', 'cmp r2,#4', 'bhi bad', 'cmp r2,#1', 'beq bad',
        'lsrs r2,r1,#6', 'cmp r2,#2', 'beq bad', 'ubfx r2,r1,#3,#3', 'cmp r2,#4', 'bhi bad']
    return [
        'ldrb r1,[r0,#4]', f'cmp r1,#{VERSION}', 'beq current',
        *(tail(legacy, target=t) if legacy is not None else ['b bad']),
        'current:', 'ldr r1,[r0]', *addr('r2', int.from_bytes(P.ADV_MAGIC, 'little')),
        'cmp r1,r2', 'bne bad', 'ldrb r1,[r0,#5]', *effects,
        'ldrb r3,[r0,#7]', f'tst r3,#{forbidden}', 'bne bad',
        'ldrb r1,[r0,#11]', f'tst r1,#{flags}', 'bne bad',
        'ldrh r1,[r0,#12]', 'cmp r1,#0', 'bne bad',
        'ldrb r1,[r0,#6]', 'cmp r1,#255', 'beq custom',
        'cmp r1,#0', 'bne bad', 'b checksum',
        'custom:', 'ldrb r1,[r0,#10]', 'cbz r1,bad', 'ldrb r2,[r0,#9]', 'cmp r2,r1', 'blo bad',
        'ldrb ip,[r0,#8]', 'cmp ip,#0', 'beq bad',
        'checksum:', *checksum_lines(),
        'ldrh r1,[r0,#14]', 'cmp r1,r2', 'bne bad', 'movs r0,#1', 'bx lr',
        'bad:', 'movs r0,#0', 'bx lr']


def save_lines(t, validate, *, slot_state, live_state, features):
    """Capture intent once; release PRIMASK before validation and storage I/O."""
    return [
        'push {r4-r6,lr}', 'sub sp,#16', *addr('r4', t.ADV_RAM),
        *addr('r0', int.from_bytes(P.ADV_MAGIC, 'little')), 'str r0,[sp]',
        '.hword 0xf3ef,0x8510', 'cpsid i', 'ldrb r2,[r4,#28]',
        'cmp r2,#1', 'beq.w corrupt', 'strb r2,[sp,#5]',
        *addr('r0', t.MOTION_STATE), 'ldrb r0,[r0]',
        'ubfx r1,r0,#4,#1', 'lsls r1,#1',
        *([] if live_state is None else [
            *addr('r0', live_state), 'ldrb r0,[r0]', 'cbz r0,no_delta',
            'cmp r0,#1', 'bne.w corrupt',
            'orr r1,r1,#32', 'no_delta:']),
        'strb r1,[sp,#11]', f'ldrb r0,[r4,#{WIRED_OFFSET}]', 'ldrb r2,[r4,#29]',
        'cmp r0,#1', 'bhi corrupt', 'cmp r2,#1', 'bhi corrupt',
        'ldrb r1,[r4,#16]', f'tst r1,#{255 ^ P.POLICY_MASK}', 'bne corrupt',
        'orr r0,r0,r1,lsl #2', f'movs r6,#{VERSION}',
        'strb r0,[sp,#7]', 'strb r6,[sp,#4]',
        'ldrb r0,[r4,#3]', 'strb r0,[sp,#6]', 'movs r0,#0', 'strh r0,[sp,#12]',
        'ldrb r0,[r4,#13]', 'strb r0,[sp,#8]', 'ldrb r0,[r4,#14]', 'strb r0,[sp,#9]',
        'ldrb r0,[r4,#15]', 'strb r0,[sp,#10]',
        '.hword 0xf385,0x8810',
        'mov r0,sp', *checksum_lines(),
        'strh r2,[sp,#14]', *call(validate, target=t), 'cbz r0,bad',
        *addr('r0', t.ADV_STORAGE_OFFSET), 'mov r1,sp', 'movs r2,#16', *call(t.STORAGE_WRITE, target=t),
        'cbnz r0,bad', *addr('r1', t.ADV_STORAGE), 'mov r2,sp', 'movs r3,#16',
        'verify:', 'ldrb r0,[r1],#1', 'ldrb r4,[r2],#1', 'cmp r0,r4', 'bne bad',
        'subs r3,#1', 'bne verify', 'movs r0,#1', 'b out', 'corrupt:', '.hword 0xf385,0x8810',
        'bad:', 'movs r0,#0',
        'out:', 'add sp,#16', 'pop {r4-r6,pc}']


def load_lines(t, *, features):
    """r4 points to validated storage. Preserve the existing flags ABI in r1."""
    return [
        *addr('r5', t.ADV_RAM), '.hword 0xf3ef,0x8c10', 'cpsid i',
        'ldrb r0,[r4,#6]', 'strb r0,[r5,#3]', 'ldrb r2,[r4,#7]',
        'movs r0,#0', 'strh r0,[r5,#4]',
        'ldrb r0,[r4,#8]', 'strb r0,[r5,#13]', 'ldrb r0,[r4,#9]', 'strb r0,[r5,#14]',
        'ldrb r0,[r4,#10]', 'strb r0,[r5,#15]', 'movs r0,#1', 'strb r0,[r5,#9]',
        # The public LOCK bit is the only timing input to the new scheduler.
        'ldrb r0,[r4,#5]', 'ldrb r1,[r4,#4]', f'cmp r1,#{VERSION}',
        'itt ne', f'orrne r2,r2,#{DOWNSHIFT | CE}', 'movne r0,#0', 'strb r0,[r5,#28]',
        'and r3,r2,#1', f'strb r3,[r5,#{WIRED_OFFSET}]', f'strb r3,[r5,#{WIRED_OFFSET+1}]',
        'strb r3,[r5,#2]',
        'lsrs r3,r2,#2', f'and r3,r3,#{P.POLICY_MASK}', 'strb r3,[r5,#16]',
        'and r3,r3,#1', 'strb r3,[r5,#29]',
        # A legacy record uses op7 and the original session policy. A v11
        # factory downshift (all zero fields) still requires verification.
        'ldrb r1,[r4,#4]', f'cmp r1,#{VERSION}', 'ite eq', 'moveq r3,#1', 'movne r3,#0',
        'strb r3,[r5,#30]',
        'movs r3,#0', 'strb r3,[r5,#31]',
        *([] if not features & AUTO else [
            'ldrb r1,[r5,#140]', 'bic r1,r1,#1', 'and r3,r2,#1',
            'orrs r1,r3', 'strb r1,[r5,#140]']),
        'and r0,r0,#7', 'cmp r0,#1', 'ite hi', 'movhi r0,#0', 'orrls r0,r0,#2',
        'and r2,r2,#1', 'orr r0,r0,r2,lsl #7',
        'ldrb r1,[r4,#11]', 'and r1,r1,#34',
        f'movs r3,#{3 if hasattr(t, "SLOT_SAMPLE") else 2}', 'muls r3,r2', 'orr r1,r1,r3,lsl #3',
        *addr('r5', t.SMOOTHING_STATE),
        'strb r0,[r5]', '.hword 0xf38c,0x8810']
