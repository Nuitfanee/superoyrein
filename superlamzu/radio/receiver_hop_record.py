"""Two alternating, independently checked records for receiver-local custom5."""

SLOT_BYTES = 16


def install_journal(b, read, write, *, slot0, validate, crc16, memcpy, memcmp=None, far_calls=False):
    """Install load(dest5) / save(src5) using native (slot_index, buffer16) I/O.

    Bytes 0..7 are five offsets, a nonzero sequence, and their LE CCITT-FALSE
    CRC16. Bytes 8..15 complement both words; the second is rotated by 16 bits
    so the sequence complement is written last in the native forward copy.
    Only records accepted by the intrinsic frequency validator enter recency selection.
    """
    def code(name, lines):
        return b.code('receiver_custom5_nv_'+name, [*lines, '.ltorg'])

    def call(address):
        if far_calls:
            return [f'ldr ip,={address | 1:#x}', 'blx ip']
        return [f'bl #{address:#x}']

    if memcmp is None:
        memcmp = code('compare', [
            'movs r3,#0', 'next:', 'subs r2,#1', 'bcc done', 'ldrb r3,[r0,r2]',
            'ldrb.w ip,[r1,r2]', 'subs.w r3,r3,ip', 'beq next', 'done:', 'mov r0,r3', 'bx lr'])

    # r1=0 checks the record; r1=1 fills in the seal of a prepared stack record.
    seal = code('seal', [
        'push {r3-r5,lr}', 'mov r4,r0', 'mov r5,r1', 'ldrb r1,[r4,#5]',
        'cbz r1,bad', 'movs r1,#6', 'movs r2,#0', *call(crc16),
        'ldrh r1,[r4,#4]', 'orr.w r3,r0,r1,lsl #16', 'mvns r3,r3',
        'ldr r2,[r4]', 'mvns r2,r2', 'cbz r5,check', 'strh r0,[r4,#6]',
        'strd r2,r3,[r4,#8]', 'b good', 'check:', 'ldrh r1,[r4,#6]', 'cmp r0,r1', 'bne bad',
        'ldrd r0,r1,[r4,#8]', 'cmp r0,r2', 'bne bad', 'cmp r1,r3', 'bne bad',
        'mov r0,r4', 'movs r1,#0', *call(validate), 'cbnz r0,bad',
        'good:', 'movs r0,#1', 'pop {r3-r5,pc}', 'bad:', 'movs r0,#0', 'pop {r3-r5,pc}'])

    # r0 = newest readable, valid slot (or -1), r1 = either read failed.
    select = code('select', [
        'push {r4-r6,lr}', 'mov r4,r0', 'movs r5,#0', 'movs r6,#0', 'slot:',
        'add.w r1,r4,r6,lsl #4', 'mov r0,r6', *call(read), 'cbz r0,check',
        'orr r5,r5,#4', 'b next', 'check:', 'add.w r0,r4,r6,lsl #4', 'movs r1,#0',
        *call(seal), 'lsls r0,r6', 'orrs r5,r0', 'next:', 'adds r6,#1',
        'cmp r6,#2', 'bne slot', 'and r1,r5,#4', 'ands r5,r5,#3', 'subs r0,r5,#1',
        'cmp r5,#3', 'bne out', 'ldrb r0,[r4,#5]', 'ldrb r2,[r4,#21]',
        'subs r0,r0,r2', 'ubfx r0,r0,#7,#1', 'out:', 'pop {r4-r6,pc}'])

    # Byte copies accept unaligned host/queue buffers without touching a sixth byte.
    load = code('load', [
        'push {r4,lr}', 'sub sp,#32', 'mov r4,r0', 'mov r0,sp', *call(select),
        'mov r1,sp', 'cmp r0,#0', 'bmi empty', 'add.w r1,r1,r0,lsl #4', 'b copy',
        'empty:', 'movs r0,#0', 'str r0,[sp]', 'str r0,[sp,#4]', 'copy:',
        'mov r0,r4', 'movs r2,#5', *call(memcpy), 'add sp,#32', 'pop {r4,pc}'])

    save = code('save', [
        'push {r4-r7,lr}', 'sub sp,#36', 'mov r4,r0', 'mov r0,sp', *call(select),
        'cmp r1,#0', 'bne fail', 'movs r5,#0', 'movs r6,#1', 'cmp r0,#0',
        'bpl current', 'ldrb r2,[r4]', 'cmp r2,#0', 'beq good', 'b store',
        'current:', 'eor r5,r0,#1', 'mov r1,sp', 'add.w r1,r1,r0,lsl #4',
        'ldrb r6,[r1,#5]', 'cmp r6,#255', 'ite eq', 'moveq r6,#1', 'addne r6,#1',
        'mov r0,r4', 'movs r2,#5', *call(memcmp), 'cbz r0,good',
        'store:', 'mov r0,sp', 'mov r1,r4', 'movs r2,#5', *call(memcpy),
        'strb.w r6,[sp,#5]',
        'movs r1,#1', *call(seal), 'mov r1,sp', 'mov r0,r5', *call(write),
        # Both native readers copy directly from these same two mapped slots.
        'cbnz r0,fail', f'ldr r1,={slot0:#x}', 'add.w r1,r1,r5,lsl #4',
        'mov r0,sp', f'movs r2,#{SLOT_BYTES}', *call(memcmp),
        'cbnz r0,fail', 'good:', 'movs r0,#0', 'b done',
        'fail:', 'movs r0,#6', 'done:', 'add sp,#36', 'pop {r4-r7,pc}'])
    return load, save
