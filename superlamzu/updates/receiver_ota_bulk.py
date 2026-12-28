"""Receiver half of HyperDrako's 48-byte, stop-and-wait OTA transport."""
from superlamzu.updates import ota_protocol as wire
from superlamzu.builds.common import assemble


# The native allocator owns the entire DMA object for the maintenance session.
HEAD, TAIL, STEP, SENT_AT, PROGRESS_AT, RETRIES, CHANNEL = range(0, 28, 4)
LAST_ACK, RING = 28, 40
ACK_DMA = RING + wire.DEPTH * 64
CONTEXT_BYTES = ACK_DMA + 64
IDLE_US = 15_000_000
SLOT_US = 200
IDLE, SENDING, LISTENING, DISABLING = range(4)


def _call(address):
    return [f'ldr ip,={address|1:#x}', 'blx ip']


def _tail(address):
    return [f'ldr.w pc,={address|1:#x}']


def _reply_word(register, offset):
    lines = [f'strb {register},[r5,#{offset}]']
    for index in range(1, 4):
        lines.extend((f'lsr r1,{register},#{8*index}', f'strb r1,[r5,#{offset+index}]'))
    return lines


def _get_pointer(spec):
    stride = spec['pointer_stride']
    width = spec.get('pointer_bytes', 4 if stride == 1 else 3)
    if width == 4:
        return [f'ldr r0,={spec["pointer"]:#x}', 'ldr r0,[r0]']
    lines = [f'ldr r2,={spec["pointer"]:#x}', 'ldrb r0,[r2]']
    for i in range(1, width):
        lines += [f'ldrb r3,[r2,#{i*stride}]', f'orr r0,r0,r3,lsl #{8*i}']
    if width == 2:
        return [*lines, f'movt r0,#{spec["heap_start"] >> 16:#x}']
    return [*lines, f'orr r0,r0,#{spec["heap_start"] & 0xff000000:#x}']


def _publish_pointer(spec):
    stride = spec['pointer_stride']
    width = spec.get('pointer_bytes', 4 if stride == 1 else 3)
    if width == 4:
        return [f'ldr r2,={spec["pointer"]:#x}', 'str r4,[r2]']
    lines = [f'ldr r2,={spec["pointer"]:#x}', 'strb r4,[r2]']
    for i in range(1, width):
        lines += [f'lsrs r0,r4,#{8*i}', f'strb r0,[r2,#{i*stride}]']
    return lines


def _take(builder, spec):
    # Disarm only the RF peripherals. Keep the native address, RF mode,
    # preamble, CRC, power and the existing USB endpoint on each target.
    return builder.code('receiver_ota_take', [
        'push {r4-r6,lr}', 'mov r6,r0', f'ldr r4,={spec["radio"]:#x}',
        f'ldr r5,={spec["timer"]:#x}', 'movs r0,#1', 'str r0,[r5,#4]',
        'movs r1,#0', 'addw r2,r4,#0x100', 'addw r3,r4,#0x200',
        'unsubscribe:', 'str r1,[r2],#4', 'cmp r2,r3', 'bne unsubscribe',
        # Both native DPPI initializers wire RADIO.ADDRESS to TIMER.CLEAR.
        'str.w r1,[r4,#0x30c]', 'str.w r1,[r5,#0x8c]',
        'str.w r1,[r4,#0x400]', 'str r0,[r4,#0x10]',
        'movw r2,#2000', 'disabling:', 'ldr.w r3,[r4,#0x520]', 'cbz r3,disabled',
        'subs r2,#1', 'bne disabling', 'lost:', *_tail(spec['reset']),
        'disabled:', 'mvn r2,#0', 'str.w r2,[r4,#0x490]', 'str.w r2,[r4,#0x4b0]',
        *[f'str.w r1,[r4,#{off}]' for off in (0x200, 0x20c, 0x218, 0x21c, 0x220)],
        'ldr r2,=0x80001', 'str.w r2,[r4,#0x400]',
        # The DMA allocation covers the six-bit native packet length even on
        # foreign or truncated RX. The update itself needs at most 53 bytes.
        'ldr.w r2,[r4,#0xe28]', 'bic r2,r2,#255', 'orr r2,r2,#53',
        'str.w r2,[r4,#0xe28]', 'ldr.w r2,[r4,#0xe3c]', 'cmp r2,#7', 'bhi lost',
        'lsls r0,r2', 'ldr.w r3,[r4,#0xe40]', 'tst r3,r0', 'beq lost',
        'str.w r0,[r4,#0xe40]', 'mov r0,r6', *_call(spec['channel_set']),
        'mov.w r0,#256', 'str.w r0,[r4,#0x488]',
        # Both paired-link initializers select a 1 MHz TIMER. COMPARE3
        # reloads and interrupts independently of the previous radio rate.
        'mvn r0,#0', 'str.w r0,[r5,#0x308]', 'movs r0,#8',
        'str.w r0,[r5,#0x200]', f'movs r0,#{SLOT_US}', 'str.w r0,[r5,#0x54c]',
        'mov.w r0,#0x80000', 'str.w r0,[r5,#0x304]',
        'movs r0,#0', *[f'str.w r0,[r5,#{off}]' for off in range(0x140, 0x15c, 4)],
        'movs r0,#1', 'str r0,[r5,#0xc]', 'str r0,[r5]', 'dsb sy',
        'pop {r4-r6,pc}', '.ltorg'])


def _engine(builder, spec):
    # Called with interrupts masked by the command, radio, or timer entry.
    send = builder.code('receiver_ota_send', [
        # Preserve the first rejection (or commit ACK) even with a full ring.
        f'ldrb r1,[r0,#{LAST_ACK+2}]', 'cbnz r1,empty',
        f'ldr r1,[r0,#{HEAD}]', f'ldr r2,[r0,#{TAIL}]', 'cmp r1,r2', 'beq empty',
        f'and r2,r2,#{wire.DEPTH-1}', f'add r1,r0,#{RING}', 'add r1,r1,r2,lsl #6',
        f'ldr r3,={spec["radio"]:#x}', 'dmb sy', 'str.w r1,[r3,#0xed0]',
        f'ldr r2,={spec["grtc"]:#x}', 'ldr r2,[r2]', f'str r2,[r0,#{SENT_AT}]',
        f'movs r1,#{SENDING}', f'str r1,[r0,#{STEP}]', 'str r1,[r3]', 'bx lr',
        'empty:', 'movs r1,#0', f'str r1,[r0,#{STEP}]', 'bx lr', '.ltorg'])
    tick = builder.code('receiver_ota_tick', [
        f'ldr r1,={spec["grtc"]:#x}', 'ldr r1,[r1]', f'ldr r2,[r0,#{PROGRESS_AT}]',
        'subs r2,r1,r2', f'ldr r3,={IDLE_US}', 'cmp r2,r3', 'blo live',
        *_tail(spec['reset']), 'live:', f'ldr r2,[r0,#{STEP}]', 'cbz r2,kick',
        f'cmp r2,#{LISTENING}', 'bne out', f'ldr r2,[r0,#{SENT_AT}]',
        'subs r1,r1,r2', f'cmp.w r1,#{wire.TIMEOUT_US}', 'bls out',
        f'ldr r3,={spec["radio"]:#x}', 'ldr.w r1,[r3,#0x220]', 'cbnz r1,out',
        'ldr.w r1,[r3,#0x520]', 'cbz r1,out',
        f'movs r2,#{DISABLING}', f'str r2,[r0,#{STEP}]',
        'movs r1,#1', 'str r1,[r3,#0x10]',
        'out:', 'bx lr', 'kick:', *_tail(send), '.ltorg'])
    radio = builder.code('receiver_ota_radio', [
        'push {r4-r6,lr}', 'mov r4,r0', f'ldr r5,={spec["radio"]:#x}',
        'ldr.w r0,[r5,#0x220]', 'cmp r0,#0', 'beq.w out', 'movs r1,#0',
        'str.w r1,[r5,#0x220]', f'ldr r2,[r4,#{STEP}]', f'cmp r2,#{SENDING}',
        'beq.w listen', f'cmp r2,#{LISTENING}', 'beq check_ack',
        f'cmp r2,#{DISABLING}', 'bne.w out',
        # PHYEND distinguishes a completed ACK from a timeout disabling RX.
        'ldr.w r1,[r5,#0x21c]', 'cmp r1,#0', 'beq.w retry',
        'check_ack:', 'ldr.w r1,[r5,#0xe0c]',
        'cmp r1,#1', 'bne bad_ack', 'ldr.w r1,[r5,#0xe10]', 'ldr.w r2,[r5,#0xe3c]',
        'cmp r1,r2', 'bne bad_ack', f'addw r6,r4,#{ACK_DMA}',
        'ldrb r1,[r6]', 'cmp r1,#8', 'bne bad_ack',
        'ldrb r1,[r6,#1]', f'cmp r1,#{wire.BK_ACK}', 'bne bad_ack',
        f'ldr r0,[r4,#{TAIL}]', 'ldrb r1,[r6,#2]', 'uxtb r2,r0', 'cmp r1,r2', 'bne bad_ack',
        # Sequence wraps every 256 records. DATA also echoes its 24-bit offset.
        f'and r2,r0,#{wire.DEPTH-1}', f'add r1,r4,#{RING}', 'add r1,r1,r2,lsl #6',
        'ldrb r2,[r1,#1]', f'cmp r2,#{wire.BK_DATA}', 'bne matched',
        'ldrb r2,[r6,#8]', 'cbnz r2,bad_ack',
        *[op for i in range(3) for op in (f'ldrb r2,[r1,#{3+i}]', f'ldrb r3,[r6,#{5+i}]',
                                          'cmp r2,r3', 'bne bad_ack')],
        'matched:',
        f'add r1,r4,#{LAST_ACK}', 'adds r6,#1', 'movs r2,#8', 'copy_ack:',
        'ldrb r3,[r6],#1', 'strb r3,[r1],#1', 'subs r2,#1', 'bne copy_ack',
        'adds r0,#1', f'str r0,[r4,#{TAIL}]', f'ldr r1,={spec["grtc"]:#x}',
        'ldr r1,[r1]', f'str r1,[r4,#{PROGRESS_AT}]', 'b next',
        'listen:', f'addw r1,r4,#{ACK_DMA}', 'str.w r1,[r5,#0xed0]',
        f'movs r1,#{LISTENING}', f'str r1,[r4,#{STEP}]', 'b rx',
        'bad_ack:', f'ldr r1,[r4,#{STEP}]', f'cmp r1,#{DISABLING}', 'beq retry',
        'rx:', 'movs r1,#0', 'str.w r1,[r5,#0x21c]', 'movs r1,#1', 'str r1,[r5,#4]', 'b out',
        'retry:', f'ldr r0,[r4,#{RETRIES}]', 'adds r0,#1', f'str r0,[r4,#{RETRIES}]',
        'next:', 'mov r0,r4', *_call(send), 'out:', 'pop {r4-r6,pc}', '.ltorg'])
    return tick, radio


def _irq_wrappers(builder, spec, tick, radio, edit):
    entries = []
    h20 = 'irq_literals' in spec
    raw_vectors = spec.get('irq_vector_sites')
    for index, (name, handler) in enumerate((('radio', radio), ('slot', tick))):
        vector = spec[name+'_vector']
        # H20 already enters an aligned callable wrapper through a literal.
        align = [] if h20 else ['mov r0,sp', 'bic r1,r0,#7', 'mov sp,r1', 'push {r0,lr}']
        restore = [] if h20 else ['pop {r0,lr}', 'mov sp,r0']
        native = (_tail(spec['irq_bodies'][index]) if h20 else
                  ['mov r0,sp', 'bic r1,r0,#7', 'mov sp,r1', *_tail(vector+8)])
        if raw_vectors:
            native = _tail(vector)
        save_r3 = ['push {r3}'] if raw_vectors else []
        restore_r3 = ['pop {r3}'] if raw_vectors else []
        clear_events = [] if index == 0 else [
            f'ldr r2,={spec["timer"]:#x}', 'movs r3,#0',
            *[f'str.w r3,[r2,#{off}]' for off in range(0x140, 0x15c, 4)]]
        entry = builder.code('receiver_ota_'+name+'_irq', [
            *save_r3, f'ldr r3,={spec["flag"]:#x}', 'ldrb r3,[r3]', 'cbz r3,normal',
            *restore_r3, *align, 'push {r4,lr}', '.hword 0xf3ef,0x8410', 'cpsid i',
            *clear_events, *_get_pointer(spec), *_call(handler),
            '.hword 0xf384,0x8810', 'pop {r4,lr}', *restore, 'bx lr',
            'normal:', *restore_r3, *native, '.ltorg'])
        if raw_vectors or h20:
            edit((raw_vectors or spec['irq_literals'])[index], (entry|1).to_bytes(4, 'little'),
                 'dispatch paired OTA at native '+name+' IRQ')
        else:
            edit(vector, assemble(['ldr.w pc,[pc,#0]', f'.word {entry|1:#x}'], vector),
                 'dispatch paired OTA at native '+name+' vector wrapper')
        entries.append(entry)
    return entries


def _put(builder):
    slot = [f'and r2,r0,#{wire.DEPTH-1}', f'add r3,r4,#{RING}', 'add r3,r3,r2,lsl #6']
    return builder.code('receiver_ota_put', [
        # r0=context, r1=64-byte receiver-local HID report.
        'push.w {r4-r8,lr}', 'mov r4,r0', 'mov r5,r1',
        'ldrb r0,[r5,#3]', 'ldrb r2,[r5,#6]',
        f'cmp r2,#{wire.PUT_INDEXED}', 'bne legacy',
        'ldrb r6,[r5,#11]', f'cmp r6,#{wire.BK_INSTALL}', 'beq.w bad',
        f'cmp r6,#{wire.BK_PING}', 'beq.w bad',
        # Byte loads preserve the native HID report's alignment contract.
        'ldrb r2,[r5,#7]', 'ldrb r3,[r5,#8]', 'orr r2,r2,r3,lsl #8',
        'ldrb r3,[r5,#9]', 'orr r2,r2,r3,lsl #16',
        'ldrb r3,[r5,#10]', 'orr r8,r2,r3,lsl #24',
        'subs r0,#4', 'adds r5,#12', 'movs r2,#1', 'b shape',
        'legacy:', 'ldrb r6,[r5,#7]', 'adds r5,#8', 'movs r2,#0',
        'shape:',
        f'cmp r6,#{wire.BK_DATA}', 'it eq', 'moveq r7,#51', 'beq size',
        f'cmp r6,#{wire.BK_BEGIN}', 'it eq', 'moveq r7,#8', 'beq size',
        f'cmp r6,#{wire.BK_INSTALL}', 'it eq', 'moveq r7,#4', 'beq size',
        'movs r7,#0', f'cmp r6,#{wire.BK_VERIFY}', 'beq size',
        f'cmp r6,#{wire.BK_PING}', 'bne bad',
        'size:', 'adds r1,r7,#2', 'cmp r0,r1', 'bne bad',
        f'ldr r0,[r4,#{HEAD}]', 'cbz r2,enqueue',
        'cmp r0,r8', 'beq enqueue', 'cbz r0,conflict',
        'subs r0,#1', 'cmp r0,r8', 'bne conflict',
        # ACK advances only TAIL. The previous PUT's bytes survive its ACK.
        *slot, 'ldrb r2,[r3],#1', 'cmp r2,r1', 'bne conflict',
        'ldrb r2,[r3],#1', 'cmp r2,r6', 'bne conflict',
        'ldrb r2,[r3],#1', 'uxtb r0,r0', 'cmp r2,r0', 'bne conflict',
        'cbz r7,accepted', 'compare:', 'ldrb r2,[r5],#1', 'ldrb r1,[r3],#1',
        'cmp r2,r1', 'bne conflict', 'subs r7,#1', 'bne compare', 'b accepted',
        'enqueue:', f'ldr r2,[r4,#{TAIL}]', 'subs r2,r0,r2',
        f'cmp r2,#{wire.DEPTH}', 'bhs full', *slot,
        'strb r1,[r3],#1', 'strb r6,[r3],#1', 'strb r0,[r3],#1',
        'cbz r7,ready', 'copy:', 'ldrb r2,[r5],#1',
        'strb r2,[r3],#1', 'subs r7,#1', 'bne copy', 'ready:', 'dmb sy',
        'adds r0,#1', f'str r0,[r4,#{HEAD}]',
        'accepted:', 'movs r0,#0', 'pop.w {r4-r8,pc}',
        'bad:', 'movs r0,#3', 'pop.w {r4-r8,pc}',
        'full:', 'movs r0,#1', 'pop.w {r4-r8,pc}',
        'conflict:', 'movs r0,#4', 'pop.w {r4-r8,pc}'])


def _command(builder, spec, take, put, tick):
    # Return the enabled TX pipe's bit and paired address. Both observations
    # are made with PRIMASK set; the heap operation between them can yield.
    ready = builder.code('receiver_ota_ready', [
        'push {r4,lr}', *_call(spec['link']), 'cmp r0,#8', 'bne bad',
        f'ldr r2,={spec["radio"]:#x}', 'ldr.w r3,[r2,#0xe3c]', 'cmp r3,#7', 'bhi bad',
        'movs r0,#1', 'lsls r0,r3', 'ldr.w r2,[r2,#0xe40]', 'ands r0,r2',
        f'ldr r1,={spec["paired_address"]:#x}', 'ldr r1,[r1]', 'pop {r4,pc}',
        'bad:', 'movs r0,#0', 'pop {r4,pc}', '.ltorg'])
    return builder.code('receiver_ota_command', [
        'push.w {r4-r10,lr}', 'mov r5,r0', 'ldrb r7,[r5,#6]',
        '.hword 0xf3ef,0x8810', 'cpsid i', 'movs r4,#0', 'movs r6,#0',
        f'ldr r9,={spec["flag"]:#x}', 'ldrb r0,[r9]', 'cbz r0,select',
        *_get_pointer(spec), 'mov r4,r0', 'select:', 'ldrb r1,[r5,#3]',
        'ldrb r0,[r5,#2]', 'cmp r0,#0', 'bne.w invalid',
        f'cmp r7,#{wire.START}', 'beq.w start', f'cmp r7,#{wire.PUT}', 'beq.w put',
        f'cmp r7,#{wire.PUT_INDEXED}', 'beq.w put',
        'cmp r1,#1', 'bne.w invalid', f'cmp r7,#{wire.STATUS}', 'beq.w reply',
        f'cmp r7,#{wire.CAPABILITIES}', 'beq.w reply',
        f'cmp r7,#{wire.EXIT}', 'bne.w unknown', 'cmp r4,#0', 'beq.w reply',
        *_tail(spec['reset']),
        'start:', 'cmp r1,#2', 'bne.w invalid', 'ldrb r10,[r5,#7]',
        'cmp r10,#80', 'bhi.w invalid', 'cmp r4,#0', 'beq.w new',
        f'ldr r0,[r4,#{CHANNEL}]', 'cmp r0,r10', 'bne.w invalid', 'b.w reply',
        # The sole USB protocol thread calls the stock allocator with its
        # original interrupt mask. The active flag publishes the complete object.
        'new:', *_call(ready), 'cmp r0,#0', 'beq.w inactive', 'push {r0,r1}',
        '.hword 0xf388,0x8810', f'movw r0,#{CONTEXT_BYTES}', *_call(spec['allocate']),
        'cpsid i', 'mov r4,r0', *_call(ready), 'pop {r2,r3}', 'cmp r4,#0', 'beq.w invalid',
        'cmp r0,r2', 'bne lost', 'cmp r1,r3', 'bne lost',
        'mov r0,r4', 'movs r1,#0', f'movs r2,#{RING//4}', 'zero:',
        'str r1,[r0],#4', 'subs r2,#1', 'bne zero',
        f'str r10,[r4,#{CHANNEL}]', f'ldr r1,={spec["grtc"]:#x}',
        'ldr r2,[r1]', f'str r2,[r4,#{PROGRESS_AT}]', 'mov r0,r10', *_call(take),
        *_publish_pointer(spec), 'dmb sy', 'movs r0,#1', 'strb r0,[r9]', 'b.w reply',
        'lost:', 'mov r0,r4', 'movs r4,#0', '.hword 0xf388,0x8810', *_call(spec['release']),
        'cpsid i', 'b.w inactive',
        'put:', 'cmp r4,#0', 'beq.w inactive', 'mov r0,r4', 'mov r1,r5',
        *_call(put), 'mov r6,r0', 'b.w reply',
        'invalid:', 'movs r6,#3', 'b.w reply', 'inactive:', 'movs r6,#2', 'b.w reply',
        'unknown:', 'movs r6,#238', 'reply:', 'cmp r4,#0', 'beq.w clear_reply',
        f'cmp r7,#{wire.CAPABILITIES}', 'beq clear_reply',
        'mov r0,r4', *_call(tick), 'clear_reply:',
        'movs r0,#0', 'add r1,r5,#6', 'movs r2,#21', 'clear:',
        'strb r0,[r1],#1', 'subs r2,#1', 'bne clear', 'movs r1,#21', 'strb r1,[r5,#3]',
        'movs r1,#0x4b', 'strb r1,[r5,#6]', 'strb r6,[r5,#7]', 'strb r7,[r5,#26]',
        f'movs r1,#{wire.DEPTH}', 'strb r1,[r5,#8]', 'cmp r4,#0', 'bne queue',
        # Only the idle capability reply has no live ACK occupying info.
        f'cmp r7,#{wire.CAPABILITIES}', 'bne.w out', 'cmp r6,#0', 'bne.w out',
        f'movs r0,#{wire.RX_CAPS}', 'strb r0,[r5,#15]', 'b.w out',
        'queue:', f'ldr r0,[r4,#{HEAD}]', f'ldr r2,[r4,#{TAIL}]', 'subs r0,r0,r2',
        'subs r1,r1,r0', 'strb r1,[r5,#8]',
        # Native HID buffers can be byte aligned. Serialize each word explicitly.
        *_reply_word('r2', 9), f'ldr r3,[r4,#{RETRIES}]', *_reply_word('r3', 21),
        f'ldrb r0,[r4,#{STEP}]', 'strb r0,[r5,#19]',
        f'ldrb r0,[r4,#{LAST_ACK+1}]', 'strb r0,[r5,#20]',
        f'add r1,r4,#{LAST_ACK+2}', 'add r2,r5,#13', 'movs r3,#6', 'ack:',
        'ldrb r0,[r1],#1', 'strb r0,[r2],#1', 'subs r3,#1', 'bne ack',
        'movs r0,#1', 'strb r0,[r5,#25]', 'out:', '.hword 0xf388,0x8810',
        'pop.w {r4-r10,pc}', '.ltorg'])


def install(builder, spec, mapping, *, edit_irq=None):
    for site, raw in spec['guards'].items():
        if builder.image.get(mapping(site), len(raw)) != raw:
            raise ValueError(f'receiver OTA native contract changed at {site:#x}')
    if wire.CHUNK != 48 or wire.DEPTH != 32 or CONTEXT_BYTES % 4:
        raise ValueError('receiver OTA queue layout changed')
    if 'pointer_bytes' in spec:
        bits = 8 * spec['pointer_bytes']
        if spec['pointer_bytes'] not in (2, 3) or spec['heap_start'] >> bits != (spec['heap_end']-1) >> bits:
            raise ValueError('receiver OTA heap no longer fits the compact pointer')
    take = _take(builder, spec)
    tick, radio = _engine(builder, spec)
    irq = _irq_wrappers(builder, spec, tick, radio, edit_irq or builder.edit)
    command = _command(builder, spec, take, _put(builder), tick)
    if 'group6_native' in spec:
        router = builder.code('receiver_ota_group6', [
            'ldrb r3,[r4,#5]', f'cmp r3,#{wire.RX_COMMAND}', 'bne native',
            'mov r0,r4', *_tail(command), 'native:', *_tail(spec['group6_native']), '.ltorg'])
        builder.bl(spec['dispatch'], router, 'receiver-local fast OTA command')
    builder.ota_bulk_receiver = dict(
        command=command, radio_handler=radio, tick=tick, radio_irq=irq[0], slot_irq=irq[1],
        radio_vector=spec['radio_vector'], slot_vector=spec['slot_vector'],
        report=spec['report'], dispatch=spec['dispatch'], local_done=spec['local_done'],
        reset=spec['reset'], native_link=spec['link'], allocate=spec['allocate'],
        heap_start=spec['heap_start'], heap_end=spec['heap_end'],
        flag=spec['flag'], pointer=spec['pointer'], pointer_stride=spec['pointer_stride'],
        grtc=spec['grtc'], radio_base=spec['radio'], timer_base=spec['timer'],
        context_bytes=CONTEXT_BYTES, depth=wire.DEPTH, chunk=wire.CHUNK, capabilities=wire.RX_CAPS,
        timeout_us=wire.TIMEOUT_US, slot_us=SLOT_US)
    if 'pointer_bytes' in spec:
        builder.ota_bulk_receiver['pointer_bytes'] = spec['pointer_bytes']
    if 'irq_vector_sites' in spec:
        builder.ota_bulk_receiver['irq_vector_sites'] = list(spec['irq_vector_sites'])
    return command
