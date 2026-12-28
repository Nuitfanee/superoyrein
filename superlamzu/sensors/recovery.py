"""PAW3955 worker ownership, intent changes and bounded bank-zero recovery."""
from superlamzu.config.state_layout import OFF
from superlamzu.platforms.thumb import addr, call, tail


# The two retired SUPER counter words sit between op22 and the op26 request.
# Invalidation latches even across a complete wrap of the request generation.
OFFSET = 20
ACTIVE, UNSAFE, INHIBIT, FAILED = 4, 5, 6, 7
BANK_RESTORE_ATTEMPTS = 3


def changed(t):
    """Insert inside the writer's PRIMASK region. Clobbers r0, r1 and flags."""
    return [*addr('r0', t.ADV_RAM + OFFSET), 'ldr r1,[r0]', 'adds r1,#1', 'str r1,[r0]',
            f'ldrb r1,[r0,#{ACTIVE}]', 'cmp r1,#0', 'itt ne', 'movne r1,#2',
            f'strbne r1,[r0,#{ACTIVE}]', 'ldrb r1,[r0,#10]', 'cmp r1,#0',
            'itt ne', 'movne r1,#1', 'strbne r1,[r0,#10]',
            'ldrb r1,[r0,#11]', 'and r1,r1,#128', 'strb r1,[r0,#11]']


def stale(t, label, tmp='r0'):
    """Reject publication in the same critical section as the result stores."""
    return [*addr(tmp, t.ADV_RAM + OFFSET + ACTIVE), f'ldrb {tmp},[{tmp}]',
            f'cmp {tmp},#2', f'beq.w {label}']


def failed(t):
    """Stop later overlays after a worker-stage failure; caller owns SPI."""
    return [*addr('r0', t.ADV_RAM + OFFSET + FAILED), 'movs r1,#1', 'strb r1,[r0]']


def _retire(b, t):
    # A reset or full native reload consumes every earlier readback. Each
    # stage republishes only its own result; a skipped stage stays pending.
    return b.code('sensor_retire_readback', [
        '.hword 0xf3ef,0x8c10', 'cpsid i', *addr('r1', t.ADV_RAM),
        f'ldrb r2,[r1,#{OFFSET + ACTIVE}]', 'cmp r2,#2', 'it eq', 'moveq r0,#0',
        'movs r2,#0', 'strb r2,[r1,#8]', 'str r2,[r1,#184]',
        'strb r2,[r1,#17]', 'cmp r0,#2', 'it eq', 'moveq r2,r3', 'strb r2,[r1,#19]',
        'movs r2,#1', 'strb r2,[r1,#9]',
        'ldrb r2,[r1,#30]', 'cbz r2,policy', 'movs r2,#1', 'strb r2,[r1,#30]',
        'ldrb r2,[r1,#31]', 'and r2,r2,#128', 'strb r2,[r1,#31]', 'policy:',
        'ldrb r2,[r1,#18]', 'bic r2,r2,#3', 'orr r2,r2,#1',
        'cmp r0,#2', 'it eq', 'orreq r2,r2,#2', 'strb r2,[r1,#18]',
        *addr('r1', t.SMOOTHING_STATE), 'ldrb r2,[r1]', 'tst r2,#127', 'beq out',
        'and r2,r2,#129', 'orr r2,r2,#2', 'cmp r0,#2', 'it eq', 'orreq r2,r2,#64',
        'strb r2,[r1]', 'out:', '.hword 0xf38c,0x8810', 'bx lr'])


def _native(b, t):
    # The native outer init posts several messages back to this same queue.
    # Only its reset primitive is suitable while the consumer owns the lock.
    if t.SENSOR_REINIT == 0x0E07EA30:
        reset, message, release = 0x0E07E798, 0x0E07EAFE, 0x0E07EC16
        cpi, mode = 0x0E07EBE2, 0x0E07EC36
        guards = ((mode - 2, '98475f4b4820'), (release, '0021604808f0a7f9'),
                  (t.SENSOR_TICK, '38b5244d2b78002b34d0234b'))
    elif t.SENSOR_REINIT == 0x173CC:
        reset, message, release = 0x17168, 0x174A2, 0x17596
        cpi, mode = 0x17562, 0x175B2
        guards = ((mode - 2, '9847704b4820'), (release, 'fff76bfd78e7'),
                  (t.SENSOR_TICK, '2de9f04f744f89b03b78002b00f09080'))
    else:
        raise ValueError('unrecognized PAW3955 sensor worker')
    guards += ((reset, '002313b5414c8df807302068'), (reset + 0x60, '2e24'),
               (message, '019b013b'), (cpi - 2, '984729464820'),
               (t.SENSOR_REINIT, t.SENSOR_REINIT_PREIMAGE.hex()))
    for site, raw in guards:
        if b.image.get(t.flash_source(site), len(raw) // 2) != bytes.fromhex(raw):
            raise ValueError(f'PAW3955 recovery preimage changed at {site:#x}')
    return dict(reset=reset, message=message, release=release, returns=(cpi, mode))


def install(b, t):
    from . import recipe, sensor_tune
    if (b.profile != 'SUPER' or getattr(t, 'PAW3950_ONLY', False)
            or (OFF['not_ready'], OFF['health_skip'], OFF['health_trip']) != (OFFSET, OFFSET+4, OFFSET+8)
            or t.ADV_BYTES < OFFSET + 8 or t.ADV_RAM & 3):
        raise ValueError('sensor recovery requires two retired SUPER counter words')
    native = _native(b, t)
    state = t.ADV_RAM + OFFSET
    verify = b.code('sensor_verify_bank0', [
        'push {r4,lr}', 'sub sp,#8', 'movs r0,#127', 'mov r1,sp', *call(t.RD, target=t),
        'cbz r0,out', 'ldrb r0,[sp]', 'cmp r0,#0', 'ite eq', 'moveq r0,#1', 'movne r0,#0',
        'out:', 'add sp,#8', 'pop {r4,pc}'])
    restore = b.code('sensor_tune_restore_bank0', [
        'push {r4,lr}', f'movs r4,#{BANK_RESTORE_ATTEMPTS}', 'retry:',
        'movs r0,#127', 'movs r1,#0', *call(t.WR, target=t), 'cbz r0,next',
        *call(verify, target=t), 'cbnz r0,out', 'next:', 'subs r4,#1', 'bne retry',
        *addr('r1', state + UNSAFE), 'movs r2,#1', 'strb r2,[r1]', 'out:', 'pop {r4,pc}'])
    inhibit = b.code('sensor_inhibit', [
        *addr('r1', state + INHIBIT), 'movs r0,#1', 'strb r0,[r1]',
        *addr('r1', t.SENSOR_READY), 'movs r0,#0', 'strb r0,[r1]', 'bx lr'])
    recover = b.code('sensor_tune_recover_bank0', [
        'push {r4,lr}', *call(native['reset'], target=t), 'cmp r0,#1', 'bne failed',
        *call(verify, target=t), 'cbz r0,failed', 'pop {r4,pc}',
        'failed:', 'pop {r4,lr}', *tail(inhibit, target=t)])
    # After a fatal failure both queued work and the sampling IRQ must remain
    # stopped until a later native restart actually establishes bank zero.
    restart = b.code('sensor_restart', [
        *addr('r1', state + INHIBIT), 'ldrb r0,[r1]', 'cbnz r0,check',
        *tail(native['reset'], target=t),
        'check:', 'push {r4,lr}', 'mov r4,r1', *call(recover, target=t),
        'cbz r0,out', 'movs r1,#0', 'strb r1,[r4]', 'out:', 'pop {r4,pc}'])
    b.bl(t.SENSOR_REINIT + 2, restart, 'verify native restart after a sensor bank fault')
    gate = b.code('sensor_message_gate', [
        *addr('r3', state + INHIBIT), 'ldrb r3,[r3]', 'cbnz r3,blocked',
        *recipe.ripple_gate(b, t, native['release']),
        'ldr r3,[sp,#4]', 'subs r3,#1', *tail(native['message'] + 4, target=t),
        'blocked:', *tail(native['release'], target=t)])
    b.branch(native['message'], gate, 'release queued sensor work while bank is unknown')
    b.sensor_recovery = dict(**native, state=state, state_bytes=8, restore_bank0=restore,
                             verify_bank0=verify, recover_bank0=recover, inhibit=inhibit,
                             restart=restart, gate=gate, retire=_retire(b, t),
                             transaction=sensor_tune.install_transaction(b, t, restore))
    return b.sensor_recovery


def dispatch(b, t, stages, *, fps=None):
    """Run overlays serially, under the ownership already taken by the worker."""
    s = b.sensor_recovery
    recipe = b.sensor_recipe
    first = 2 if t.SENSOR_REINIT == 0x0E07EA30 else 1
    lines = [
        'push {r3-r7,lr}', 'mov r4,r0', 'mov r5,r1', *addr('r7', s['state']),
        f'ldrb r2,[r7,#{INHIBIT}]', 'movs r6,#0', 'cmp r2,#0', 'bne.w blocked',
        'movs r2,#0', f'strb r2,[r7,#{FAILED}]', 'movs r2,#1', f'strh r2,[r7,#{ACTIVE}]',
        # Retire before the first native write, not at a later overlay failure.
        # Empty modes and short wakes retain the previous hardware recipe.
        f'cmp r4,#{first}', 'blo empty',
        'cmp r4,#5', 'beq empty', 'cmp r4,#7', 'bhi empty',
        'movs r0,#0', *call(s['retire'], target=t), 'mov r0,r4', 'mov r1,r5',
        *call(t.RECIPE_DISPATCH, target=t), 'mov r6,r0',
        *call(s['verify_bank0'], target=t), 'cbnz r0,staged',
        *call(s['restore_bank0'], target=t), 'cmp r0,#0', 'beq.w recover', 'b staged',
        'empty:', *call(t.RECIPE_DISPATCH, target=t), 'mov r6,r0', 'staged:',
        f'ldrb r0,[r7,#{ACTIVE}]', 'cmp r0,#2', 'beq.w superseded']
    for worker in (*stages, recipe['worker']):
        if worker == fps:
            lines += [f'cmp r4,#{first}', 'blo no_fps', 'cmp r4,#5', 'beq no_fps',
                      'cmp r4,#7', 'bhi no_fps']
        lines += ['mov r0,r4', 'mov r1,r5', *call(worker, target=t),
                  f'ldrb r0,[r7,#{UNSAFE}]', 'cmp r0,#0', 'bne.w recover',
                  f'ldrb r0,[r7,#{ACTIVE}]', 'cmp r0,#2', 'beq.w superseded',
                  f'ldrb r0,[r7,#{FAILED}]', 'cmp r0,#0', 'bne.w failed']
        if worker == fps:
            lines += ['no_fps:']
    # Reset consumes the active hardware recipe. Restore the native one once,
    # never recurse into overlays, and recheck before the worker resumes CPI.
    lines += [
        'b done', 'recover:', *call(s['recover_bank0'], target=t), 'cbz r0,bank_fault',
        'mov r0,r4', 'mov r1,r5', *call(t.RECIPE_DISPATCH, target=t),
        *call(s['verify_bank0'], target=t), 'cbnz r0,bank_fault',
        *call(s['inhibit'], target=t), 'bank_fault:', 'movs r0,#2', 'b invalidate',
        'superseded:', 'movs r0,#0', 'invalidate:', 'orr r3,r5,r4,lsl #4',
        *call(s['retire'], target=t),
        'b retire', 'failed:', 'movs r0,#1', 'retire:']
    lines += ['mov r1,r4', 'mov r2,r5', *call(recipe['retire'], target=t)]
    lines += [
        'done:', 'movs r0,#0', f'strb r0,[r7,#{ACTIVE}]',
        f'ldrb r0,[r7,#{INHIBIT}]', 'cbnz r0,blocked', 'mov r0,r6', 'pop {r3-r7,pc}',
        'blocked:', 'mov r0,r6', 'pop {r3-r7,lr}']
    # Only the two original BLX continuations belong to the native lock frame.
    # Direct callers (including offline checks) have their own return address.
    for continuation in s['returns']:
        lines += [*addr('r1', continuation | 1), 'cmp lr,r1', 'beq release']
    lines += ['bx lr', 'release:', *tail(s['release'], target=t)]
    return b.code('advanced_recipe_dispatch', lines)
