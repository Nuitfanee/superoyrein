"""Merge an equivalent pair into an unsubmitted native USB ring tail."""


def install(builder, *, target):
    if target == 'thorn':
        from superlamzu.builds import receiver as R
        from superlamzu.builds.receiver import USB_MOTION_RING as ring, USB_MOTION_RING_GUARDS as guards
        return install_h20(builder, target=target, ring=ring, guards=guards, flash_source=R.flash_source)
    if target == 'lm20':
        from MAYA_X_V2 import receiver as R
        from MAYA_X_V2.receiver_facts import USB_MOTION_RING as ring, USB_MOTION_RING_GUARDS as guards
        return _install(builder, target, ring, guards, R.flash_source, h20=False)
    raise ValueError(f'unsupported USB motion ring: {target}')


def install_h20(builder, *, target, ring, guards, flash_source):
    """Reuse the H20 motion envelope with a target's own guarded ring."""
    return _install(builder, target, ring, guards, flash_source, h20=True)


def install_compact(builder, *, target, ring, guards, flash_source, epoch):
    """Merge a compact report only while its receive generation is current."""
    return _install(builder, target, ring, guards, flash_source, h20=False, epoch=epoch)


def _install(builder, target, ring, guards, flash_source, *, h20, epoch=None):
    if h20:
        # Full/empty/write/read in header; record = len, pad, 16B native envelope.
        cursors = ['tst.w r2,#0xff00', 'bne idle',
                   'ldrh r3,[r1,#4]', 'movw ip,#0x1919', 'cmp r3,ip', 'bne idle',
                   'ubfx r3,r2,#16,#8', 'lsrs.w ip,r2,#24']
        check_shape = []
        check_kind = ['ldrh r0,[r5,#14]', 'cmp r0,#3', 'bne unlock',
                      'ldrh r0,[r7,#14]', 'cmp r0,#3', 'bne unlock']
        length, size, payload = 12, 16, 16
    else:
        # write/read/capacity/record size; a 16B native envelope also uses this ring.
        cursors = ['uxtb r3,r2', 'ubfx ip,r2,#8,#8', 'cmp r3,ip', 'beq idle']
        check_shape = ['movw ip,#0x1919', 'cmp.w ip,r2,lsr #16', 'bne idle']
        check_kind = []
        length, size, payload = 4, 8, 6
    for address, raw in guards.items():
        if builder.image.get(flash_source(address), len(raw)) != raw:
            raise ValueError(f'{target} USB motion ring preimage changed at {address:#x}')
    current = [] if epoch is None else [
        f'ldr r2,={epoch:#x}', 'ldr r2,[r2]', 'cmp r2,r10', 'bne unlock',
    ]
    entry = builder.code('receiver_try_merge', [
        f'ldr r1,={ring:#x}', 'ldr r2,[r1]', *cursors,
        'subs r3,#1', 'it mi', 'movmi r3,#24',
        'cmp r3,ip', 'beq idle',  # Never modify the oldest, even if IN was refused.
        *check_shape, 'ldrb.w ip,[r0,#1]', 'cmp ip,#0', 'bne idle',
        'ldrh.w ip,[r0,#6]', 'cmp ip,#0', 'bne idle',
        'push.w {r4-r9}', 'mov r4,r2', 'ldrb.w r8,[r0]', 'ldr r0,[r0,#2]',
        'cmp r0,#0', 'beq.w refused', 'movs r2,#25', 'mla r5,r3,r2,r1',
        'subs r3,#1', 'it mi', 'movmi r3,#24', 'mla r7,r3,r2,r1',
        f'ldr r6,[r5,#{payload+2}]', 'cbz r6,refused',
        # Signed 16x16 products fit in 32 bits. Compare directly (no dot-product overflow).
        'smulbt r2,r6,r0', 'smultb r3,r6,r0', 'cmp r2,r3', 'bne refused',
        'eor.w r2,r6,r0', 'tst.w r2,#0x80008000', 'bne refused',
        'sadd16 r3,r6,r0', 'eor.w r2,r3,r6', 'tst.w r2,#0x80008000', 'bne refused',
        # Revalidate ring identity and both edge/type barriers only at commit. No call under PRIMASK.
        '.hword 0xf3ef,0x8910', 'cpsid i', *current, 'ldr r2,[r1]', 'cmp r2,r4', 'bne unlock',
        f'ldrb r0,[r5,#{length}]', f'cmp r0,#{size}', 'bne unlock',
        f'ldrb r0,[r7,#{length}]', f'cmp r0,#{size}', 'bne unlock', *check_kind,
        f'ldrb r0,[r7,#{payload}]', 'cmp r0,r8', 'bne unlock',
        f'ldrh r0,[r5,#{payload}]', 'cmp r0,r8', 'bne unlock',
        f'ldrh r0,[r5,#{payload+6}]', 'cbnz r0,unlock',
        f'ldr r2,[r5,#{payload+2}]', 'cmp r2,r6', 'bne unlock',
        f'str r3,[r5,#{payload+2}]', 'movs r0,#1', 'b restore',
        'unlock:', 'movs r0,#0', 'restore:', '.hword 0xf389,0x8810', 'b done',
        'refused:', 'movs r0,#0', 'done:', 'pop.w {r4-r9}', 'bx lr',
        'idle:', 'movs r0,#0', 'bx lr', '.ltorg'])
    builder.motion_coalesce = dict(entry=entry, queued_minimum=2,
        oldest_immutable=True, required='same buttons and collinear nonzero same-direction XY',
        barriers=['wheel', 'button edge', 'other payload', 'signed overflow'] +
                 ([] if h20 else ['dual sample']))
    return entry
