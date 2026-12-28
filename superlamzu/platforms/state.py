"""Tagged queue-tail pointer and atomic publication of one shared native allocation."""
from superlamzu.targets import target as T
from .thumb import addr, call


def state_pointer(reg, tmp1, tmp2, *, target=T):
    pointer = target.SNAPSHOT_POINTER
    # The preceding byte belongs to the last reserved queue2 record. Read an
    # aligned word, then discard that byte and all pointer tags. This does
    # not depend on CCR.UNALIGN_TRP or read the adjacent version byte.
    if pointer & 3 != 1 or pointer-1 < target.RADIO_QUEUE2 or pointer+3 != target.ADV_RAM:
        raise ValueError('state pointer aligned read exceeds its owned layout')
    return (addr(reg, pointer-1)
        + [f'ldr {reg},[{reg}]', f'ubfx {reg},{reg},#8,#20',
           f'cmp {reg},#0', 'it ne', f'orrne {reg},{reg},#{getattr(target,"RAM_POINTER_BASE",0x23000000):#x}'])


def storage_lines(*, target=T, initialize=()):
    pointer, allocator = target.SNAPSHOT_POINTER, target.NATIVE_ALLOC
    lookup = state_pointer('r4', 'r0', 'r1', target=target)
    # Called only by configuration/boot threads, never by motion/radio IRQs.
    return (['push {r4,r5,r6,lr}'] + lookup
        + ['bne out', f'movw r0,#{target.SNAPSHOT_STORAGE_BYTES}'] + call(allocator, target=target)
        + ['movs r1,#0', 'mov r4,r0', 'cmp r0,#0', 'beq out']
        + ['mov r2,r4', f'movs r3,#{target.SNAPSHOT_STORAGE_BYTES//4}', 'zero:',
           'str r1,[r2],#4', 'subs r3,#1', 'bne zero']
        + [*initialize, 'mov r6,r4',
           '.hword 0xf3ef,0x8510', 'cpsid i']
        + lookup
        + ['beq publish', '.hword 0xf385,0x8810', 'mov r0,r6']
        + call(target.NATIVE_FREE, target=target)
        + ['b out', 'publish:', 'mov r4,r6'] + addr('r0', pointer)
        + ['strb r4,[r0]', 'lsrs r1,r4,#8', 'strb r1,[r0,#1]',
           'lsrs r1,r4,#16', 'and r1,r1,#15', 'ldrb r2,[r0,#2]', 'and r2,r2,#240',
           'orrs r1,r2', 'strb r1,[r0,#2]', '.hword 0xf385,0x8810',
           'out:', 'mov r0,r4', 'pop {r4,r5,r6,pc}'])
