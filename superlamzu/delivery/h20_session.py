"""Initialize THORN queues without discarding accepted sensor samples."""
from superlamzu.targets import target as T
from ..platforms.state import state_pointer
from ..platforms.thumb import addr, call
from .session import session_policy_init, session_policy_prepare

ADV_RAM, STATE_PTR = T.ADV_RAM, T.SNAPSHOT_POINTER
CUSTOM_READBACK = 184


def _thorn_warm_queue(b):
    from superlamzu.inputs import button_resync
    from superlamzu.radio import live_delta
    from superlamzu.sampling import slot_sample, wired_phase
    from superlamzu.sensors import recovery
    # The sensor FIFO is independent of RF startup and can still have a
    # waiting reader or accepted samples. Reset only RF-derived state here.
    return b.code('motion_warm_queue', [
        *(['.hword 0xf3ef,0x8c10', 'cpsid i', *recovery.changed(T), '.hword 0xf38c,0x8810']
          if hasattr(b, 'sensor_recovery') else []),
        f'ldr r1,={ADV_RAM:#x}', 'movs r0,#0',
        'strh r0,[r1,#6]', 'str r0,[r1,#8]', 'strb r0,[r1,#12]',
        f'str r0,[r1,#{CUSTOM_READBACK}]',
        f'add r2,r1,#{live_delta.OFFSET}', 'strb r0,[r2,#1]', 'strh r0,[r2,#2]',
        'str r0,[r2,#4]', 'str r0,[r2,#8]',
        f'add r2,r1,#{slot_sample.OFFSET}', 'strb r0,[r2,#1]', 'strh r0,[r2,#2]',
        'str r0,[r2,#4]', 'str r0,[r2,#8]', 'str r0,[r2,#12]', 'str r0,[r2,#16]', 'str r0,[r2,#20]',
        f'add r2,r1,#{wired_phase.OFFSET}', 'ubfx r3,r4,#8,#1', 'str r3,[r2]',
        'strb r3,[r2,#1]', 'str r0,[r2,#4]', 'str r0,[r2,#8]', 'str r0,[r2,#12]',
        f'ldr r2,={b.sensor_tune["state"]:#x}', 'uxtb r3,r4', 'str r3,[r2]',
        'movs r3,#1', 'strb r3,[r2,#2]', f'strb.w r0,[r1,#{button_resync.STATE_OFFSET}]',
        'ldrb r2,[r1,#3]', 'cbz r2,smoothing', 'strb r3,[r1,#9]',
        'smoothing:', f'ldr r2,={T.SMOOTHING_STATE:#x}', 'ldrb r3,[r2]',
        'tst r3,#0x7f', 'and r3,r3,#0x81', 'it ne', 'orrne r3,r3,#2', 'strb r3,[r2]',
        *state_pointer('r2','r0','r1'), 'cbz r2,out', 'movs r0,#0',
        'add.w r1,r2,#308', 'movs r3,#9', 'zero:', 'str r0,[r1],#4', 'subs r3,#1', 'bne zero',
        'out:', 'bx lr', '.ltorg'])


def install_queue(b, storage, settings, *, telemetry):
    warm = _thorn_warm_queue(b) if not telemetry else None
    init = T.MOTION_PRIORITY_FIXTURE['qinit']
    # The initial sensor IRQ can precede even the first RF setup. The two
    # loops skip the native done FIFO, whose contents belong to the sensor.
    cold_clear = (['movs r2,#47', 'movs r3,#0', 'zero:', 'str r3,[r1],#4',
                   'subs r2,#1', 'bne zero'] if telemetry else [
        'ldrb r2,[r1]', 'cmp r2,#1', 'bne cold', *call(warm), 'b clock',
        'cold:', 'movs r2,#16', 'movs r3,#0', 'prefix:', 'str r3,[r1],#4',
        'subs r2,#1', 'bne prefix', 'adds r1,#48', 'movs r2,#19',
        'suffix:', 'str r3,[r1],#4', 'subs r2,#1', 'bne suffix'])
    return b.code('advanced_queue_init', ['push {r4,lr}', 'mov r4,r0']
        + call(init) + ['cmp r4,#0', 'bne.w out' if not telemetry else 'bne out'] + addr('r1',ADV_RAM)
        + session_policy_prepare(b,T)
        + cold_clear + addr('r1',ADV_RAM)
        + ['movs r3,#1', 'strb r3,[r1]'] + session_policy_init(b,T)
        + state_pointer('r4', 'r0', 'r1')
        + ['beq reset_tags', 'movs r3,#0',
           'addw r0,r4,#308', 'movs r1,#9',
           'reset_control:', 'str r3,[r0],#4', 'subs r1,#1', 'bne reset_control',
           'reset_tags:'] + addr('r1', STATE_PTR + 2)
        + ['ldrb r3,[r1]', 'and r3,r3,#15', 'strb r3,[r1]', 'movs r3,#0']
        + addr('r1', T.SMOOTHING_STATE)
        + ['strb r3,[r1]']
        + call(settings['load'])
        + ['clock:'] + addr('r0', T.NATIVE_CLOCK_READY)
        + ['ldrb r0,[r0]', 'cbz r0,out'] + call(storage)
        + call(b.native_clock['bootstrap'])
        + (call(b.native_plock['configure']) if not telemetry else [])
        + ['out:', 'pop {r4,pc}'])
