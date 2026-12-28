"""SLZ1 timing commands shared by the H20 and LM20 adapters."""
from superlamzu.targets import target as T
from ..platforms.thumb import addr, call, tail


def _get_lines(*, target=T, telemetry=True, preset_count):
    ADV_RAM = target.ADV_RAM
    from functools import partial
    call = partial(globals()["call"], target=target)
    # r4/r5/r6 are incoming packet/op/profile; r7 is our RAM base.
    lines = (['push {r7,lr}', '.hword 0xf3ef,0x8c10', 'cpsid i',
             'cmp r6,#0', 'bne invalid'] + addr('r7', ADV_RAM)
        + ['ldrb r0,[r4,#3]', 'cmp r5,#4', 'beq stats',
           'cmp r0,#2', 'bne invalid',
           'cmp r5,#5', 'beq custom',
           'cmp r5,#2', 'beq fps',
           'cmp r5,#3', 'bne invalid',
           'lock:', 'ldrb r0,[r7,#2]', 'strb r0,[r4,#8]',
           'ldrh r0,[r7,#4]', 'strh r0,[r4,#9]', 'cmp r0,#0',
           'it eq', 'moveq r0,#80', 'strh r0,[r4,#11]', 'movs r0,#7', 'b success',
           'fps:', 'ldrb r0,[r7,#3]', 'strb r0,[r4,#8]',
           'ldrb r0,[r7,#8]', 'strb r0,[r4,#9]',
           'ldrb r0,[r7,#9]', 'strb r0,[r4,#10]',
           f'movs r0,#{preset_count}', 'strb r0,[r4,#11]', 'movs r0,#6', 'b success',
           'custom:', 'ldrb r0,[r7,#3]', 'strb r0,[r4,#8]',
           'ldrb r0,[r7,#8]', 'strb r0,[r4,#9]',
           'ldrb r0,[r7,#9]', 'strb r0,[r4,#10]',
           'ldrb r0,[r7,#13]', 'strb r0,[r4,#11]',
           'ldrb r0,[r7,#14]', 'strb r0,[r4,#12]',
           'ldrb r0,[r7,#15]', 'strb r0,[r4,#13]',
           # op5 exposes only the applied custom timing readback.
           'ldr r0,[r7,#184]', 'ldrb r1,[r7,#8]', 'cmp r1,#255', 'it ne', 'movne r0,#0',
           'str r0,[r4,#14]',
           'movs r0,#12', 'b success',
           'stats:', 'cmp r0,#3', 'bne invalid', 'ldrb r0,[r4,#8]',
           'cmp r0,#5', 'bhi invalid', 'lsls r0,r0,#5', 'add r1,r7,r0',
           'movs r2,#32', 'cmp r0,#160', 'it eq', 'moveq r2,#28',
           'add r3,r4,#9', 'mov r0,r2',
           'copy:', 'ldrb lr,[r1],#1', 'strb lr,[r3],#1', 'subs r2,#1', 'bne copy',
           'adds r0,#3',
           'success:', 'strb r0,[r4,#3]', 'movs r0,#1',
           '.hword 0xf38c,0x8810', 'pop {r7,pc}',
           'invalid:', 'movs r0,#0', '.hword 0xf38c,0x8810', 'pop {r7,pc}'])
    if not telemetry:
        lines[lines.index('beq stats')] = 'beq invalid'
        del lines[lines.index('stats:'):lines.index('success:')]
    return lines


def _set_lines(getter, release, *, target=T, telemetry=True, apply=None, preset_count, guarded=None):
    from superlamzu.sensors import recovery
    ADV_RAM, MODE = target.ADV_RAM, target.SENSOR_MODE
    from functools import partial
    call = partial(globals()["call"], target=target)
    lines = (['push {r7,lr}', 'cmp r6,#0', 'bne invalid'] + addr('r7', ADV_RAM)
        + ['ldrb r0,[r4,#3]', 'cmp r5,#5', 'beq custom',
           'cmp r5,#2', 'beq fps', 'cmp r5,#3', 'beq lock',
           'cmp r5,#4', 'bne invalid', 'cmp r0,#3', 'bne invalid',
           'ldrb r0,[r4,#8]', 'cmp r0,#2', 'bhi invalid',
           'cmp r0,#2', 'beq reset', 'strb r0,[r7,#1]', 'b statreply',
           'reset:', '.hword 0xf3ef,0x8c10', 'cpsid i', 'add r1,r7,#16',
           'movs r2,#42', 'movs r0,#0', 'zero:', 'str r0,[r1],#4',
           'subs r2,#1', 'bne zero', '.hword 0xf38c,0x8810',
           'statreply:', 'ldrb r0,[r7,#1]', 'strb r0,[r4,#8]',
           'movs r0,#3', 'strb r0,[r4,#3]', 'b ok',
           'lock:', 'cmp r0,#5', 'bne invalid', 'ldrb r0,[r4,#8]',
           'cmp r0,#1', 'bhi invalid', 'ldrh r1,[r4,#9]',
           'movw r2,#499', 'cmp r1,r2', 'bhi invalid',
           '.hword 0xf3ef,0x8c10', 'cpsid i', 'strb r0,[r7,#2]',
           'strh r1,[r7,#4]', 'movs r0,#0', 'strh r0,[r7,#6]',
           '.hword 0xf38c,0x8810', 'ldrb r0,[r7,#2]', 'cmp r0,#0',
           'bne lockreply'] + (call(release) if release is not None else [])
        + ['lockreply:', 'movs r0,#2', 'strb r0,[r4,#3]',
           'b reply',
           'custom:', 'cmp r0,#5', 'bne invalid',
           'ldrb r0,[r4,#8]', 'cmp r0,#0', 'beq invalid',
           'ldrb r1,[r4,#9]', 'cmp r1,#0', 'beq invalid',
           'ldrb r2,[r4,#10]', 'cmp r2,#0', 'beq invalid',
           'cmp r1,r2', 'blo invalid',
           '.hword 0xf3ef,0x8c10', 'cpsid i',
           'strb r0,[r7,#13]', 'strb r1,[r7,#14]', 'strb r2,[r7,#15]',
           'movs r0,#255', 'b queue',
           'fps:', 'cmp r0,#3', 'bne invalid', 'ldrb r0,[r4,#8]',
           f'cmp r0,#{preset_count}', 'bhs invalid',
           '.hword 0xf3ef,0x8c10', 'cpsid i',
           'queue:', 'strb r0,[r7,#3]',
           'movs r0,#1', 'strb r0,[r7,#9]', *(recovery.changed(target) if guarded else []),
           '.hword 0xf38c,0x8810'] + addr('r0', MODE)
        + ['ldrb r0,[r0]'] + call(getattr(target,"SET_SENSOR_MODE",0x0E07E568))
        + ['movs r0,#2', 'strb r0,[r4,#3]', 'reply:'] + call(getter)
        + ['pop {r7,pc}', 'ok:', 'movs r0,#1', 'pop {r7,pc}',
           'invalid:', 'movs r0,#0', 'pop {r7,pc}'])
    if not telemetry:
        start = lines.index('cmp r5,#4')
        lines[start:lines.index('lock:')] = ['b invalid']
    if apply is not None:
        start = lines.index('strh r1,[r7,#4]') + 1
        end = lines.index('lockreply:')
        lines[start:end] = ['.hword 0xf38c,0x8810'] + call(apply)
    return lines
