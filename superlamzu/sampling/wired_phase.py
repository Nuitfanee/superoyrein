"""Mouse EP81-qualified SOF phase control; only the native report IRQ writes CC0."""
from superlamzu.config import protocol as P
from superlamzu.platforms.thumb import call, tail
from .scheduler import LEAD, MAX_STEP, STREAK, wired_lines


OFFSET, SIZE = 48, 16
WANT, REASON, OWN, BASE, LAST, SIGNATURE, RECENT, LEASE, STEP, NOM = 0, 1, 2, 4, 6, 8, 9, 10, 11, 12


def install(b, t):
    f, link = t.WIRED_MOUSE_USB, t.SENSOR_LINK
    native = f['native_8k']
    if native not in (115, 120):
        raise ValueError('unknown native 8K compare')
    st = t.ADV_RAM + OFFSET
    if b.profile != 'SUPER' or t.ADV_BYTES < OFFSET + SIZE:
        raise ValueError('wired mouse phase requires the retired SUPER RAM counters')
    for site, raw in {**f['guards'], f['sof_store']:'a2f86833',
                      f['remaining']:f['remaining_bytes']}.items():
        if b.image.get(t.flash_source(site),len(raw)//2) != bytes.fromhex(raw):
            raise ValueError(f'mouse EP81/SOF source changed at {site:#x}')
    def code(name, lines):
        return b.code('wired_phase_'+name, lines + ['.ltorg'])
    def bl(e):
        return call(e,target=t)
    cap = b.symbols['native_plock_capture']
    timer = t.REPORT_TIMER
    # No field is borrowed from the receiver, USB configuration flash or
    # worker. Stock reads these endpoint/transport predicates before sending.
    gate = code('gate', [
        f'ldr r1,={link["transport"]:#x}', 'ldrb r0,[r1]', 'cbnz r0,link',
        f'ldr r1,={link["wired"]:#x}', 'ldrb r0,[r1]', 'cbz r0,link',
        f'ldr r1,={f["usb_mode"]:#x}', 'ldrb r0,[r1]', 'cmp r0,#2', 'bne link',
        *([f'ldr r1,={f["configured"]:#x}', 'ldrb r0,[r1]', 'cbz r0,link']
          if 'configured' in f else []),
        f'ldr r1,={f["hw"]+0x808:#x}', 'ldr r1,[r1]', 'lsls r0,r1,#31', 'bne link',
        'ubfx r3,r1,#1,#2', 'cmp r3,#2', 'beq rate',
        f'ldr r1,={getattr(t,"NATIVE_CLOCK_READY",t.MOTION_IRQ_PRIORITY["read_connected"]):#x}',
        'ldrb r0,[r1]', 'cbz r0,clock',
        *([f'ldr r1,={t.REPORT_TIMER_POINTER:#x}', 'ldr r0,[r1]', f'ldr r1,={timer:#x}',
           'cmp r0,r1', 'bne clock'] if hasattr(t,'REPORT_TIMER_POINTER') else []),
        f'ldr r1,={timer+0x200:#x}', 'ldr r0,[r1]', 'cmp r0,#1', 'bne clock',
        f'ldr r1,={t.REPORT_DIVIDER:#x}', 'ldrb r0,[r1]', 'cmp r0,#1', 'bne rate',
        f'ldr r1,={t.TICKS_PER_MS:#x}', 'ldrb r0,[r1]', 'cmp r0,#1', 'beq valid',
        'cbnz r3,rate', 'cmp r0,#2', 'beq valid', 'cmp r0,#4', 'beq valid',
        'cmp r0,#8', 'bne rate',
        'valid:', 'orr r1,r3,r0,lsl #2', 'movw r2,#1000', '.hword 0xfbb2,0xf0f0',  # UDIV r0,r2,r0
        # The owner and restore path always use what stock actually programmed.
        'cmp r0,#125', 'it eq', f'moveq r0,#{native}',
        'cmp r3,#0', 'it eq', 'moveq r2,#125', 'bx lr',
        'link:', 'movs r0,#3', 'bx lr', 'rate:', 'movs r0,#4', 'bx lr',
        'clock:', 'movs r0,#5', 'bx lr'])
    done = code('xfrc', [
        'ldrh r3,[r2,#16]', 'cbz r3,empty', *tail(f['partial'],target=t),
        'empty:', 'cmp r5,#1', 'bne out', f'ldr r1,={st:#x}',
        'ldrb r3,[r1]', 'cbz r3,out', 'movs r3,#16', f'strb r3,[r1,#{RECENT}]',
        'movs r3,#0', 'out:', *tail(f['remaining']+4,target=t)])
    b.branch(f['remaining'],done,'observe completed mouse EP81 transfer, not partial retry')
    sof = code('sof', [
        'strh.w r3,[r2,#0x368]', f'ldr ip,={st:#x}', 'ldrb.w ip,[ip]',
        'cmp ip,#0', 'beq.w native', 'push {r0-r10,lr}', f'ldr r4,={st:#x}',
        'mov r7,r3', '.hword 0xf3ef,0x8910', 'cpsid i', *bl(gate),
        'cmp r0,#5', 'bls.w invalid', 'mov r5,r0',
        'mov r8,r2', f'ldrb r0,[r4,#{SIGNATURE}]', f'strb r1,[r4,#{SIGNATURE}]',
        'cmp r0,r1', 'beq same', 'cmp r0,#0', 'it ne', 'movne r2,#0',
        'it ne', f'strbne r2,[r4,#{RECENT}]', f'strh r7,[r4,#{LAST}]', 'b.w first',
        'same:', f'ldrh r0,[r4,#{LAST}]', f'strh r7,[r4,#{LAST}]',
        # DSTS counts 11-bit frames at FS and 14-bit microframes at HS.
        # Keep the native SOF cache above unchanged; normalize only this comparison.
        'adds r0,#1', 'eors r0,r7', 'cmp r8,#125', 'ite eq',
        'lsleq r0,r0,#18', 'lslne r0,r0,#21', 'cmp r0,#0', 'bne.w gap',
        f'ldrb r0,[r4,#{RECENT}]', 'cmp r0,#0', 'beq.w wait', 'subs r0,#1', f'strb r0,[r4,#{RECENT}]',
        f'ldr r6,={timer:#x}',
        'ldr.w r0,[r6,#0x540]', 'cmp r0,r5', 'beq hwok', f'ldrh r1,[r4,#{OWN}]',
        'cmp r0,r1', 'bne clock', f'ldrh r1,[r4,#{BASE}]', 'cmp r1,r5', 'bne clock',
        'hwok:', 'mov r0,r6', 'movs r1,#3', 'movs r2,#0', *bl(cap),
        'add r1,r5,#2', f'cmp r5,#{native}', 'it eq', 'moveq r1,#127',
        'cmp r0,r1', 'bhi clock',
        *wired_lines(native),
        f'strb r1,[r4,#{STEP}]', f'strh r5,[r4,#{NOM}]', 'movs r0,#2',
        f'strb r0,[r4,#{LEASE}]', 'b publish',
        'gap:', 'movs r0,#0', f'strb r0,[r4,#{RECENT}]', 'first:', 'wait:',
        'movs r0,#1', 'b idle', 'clock:', 'movs r0,#5', 'b idle',
        'invalid:', 'movs r1,#0', f'strh r1,[r4,#{SIGNATURE}]',
        'idle:', 'movs r1,#0', f'strh r1,[r4,#{LEASE}]', f'strb r1,[r4,#{STREAK}]', 'publish:',
        f'strb r0,[r4,#{REASON}]', '.hword 0xf389,0x8810', 'pop {r0-r10,lr}',
        'native:', *tail(f['sof_store']+4,target=t)])
    b.branch(f['sof_store'],sof,'measure native SOF without clearing or restarting the report timer')
    # r1=state. Consume one correction at most, *after* the native compare
    # interrupt (and shortcut clear). Do not replace another timer owner.
    report = code('report', report_body(t, gate, cap))
    b.wired_phase = dict(state=st, bytes=SIZE, operation=P.WIRED_PHASE, report=report, gate=gate,
                         xfrc=done, sof=sof, lead_us=LEAD, max_step_us=MAX_STEP, default=False,
                         native_8k_us=native, hs_8k_us=125)


def report_body(t, gate, cap, *, rf_native=None):
    timer = t.REPORT_TIMER
    def bl(entry):
        return call(entry, target=t)
    # After the RF observer has qualified a new lease, an unchanged compare
    # needs no capture or store. Still retire one step and check ownership.
    unchanged = [] if rf_native is None else [
        f'cmp r5,#{rf_native}', 'bne abandon', 'add r2,r5,r6',
        'cmp r2,r0', 'beq.w out']
    # Two TIMER20 compares can straddle one late CC6. Never repeat the
    # previous trim or run faster than RF while waiting for that boundary.
    bridge = ['cbnz r0,check'] if rf_native is None else [
        'cmp r0,#1', 'bhi check', 'blo expired', f'movs r0,#{125-rf_native}',
        f'strb r0,[r4,#{STEP}]', 'movs r0,#0', f'strb r0,[r4,#{STREAK}]', 'b check', 'expired:']
    return [
        'push {r4-r7,lr}', 'sub sp,#4', 'mov r4,r1', '.hword 0xf3ef,0x8710', 'cpsid i',
        f'ldrb r0,[r4,#{LEASE}]', 'cbz r0,check', 'subs r0,#1', f'strb r0,[r4,#{LEASE}]',
        *bridge, 'movs r0,#0', f'str r0,[r4,#{SIGNATURE}]',
        f'strb r0,[r4,#{STREAK}]', 'ldrb r0,[r4]', f'strb r0,[r4,#{REASON}]',
        'check:', f'ldrsb r6,[r4,#{STEP}]', f'ldrh r5,[r4,#{OWN}]',
        'orrs r0,r5,r6', 'beq.w out', 'movs r0,#0', f'strb r0,[r4,#{STEP}]',
        f'ldr r3,={timer:#x}', 'ldr.w r0,[r3,#0x200]', 'cmp r0,#1', 'bne abandon',
        'ldr.w r0,[r3,#0x540]', 'cbz r5,initial', 'cmp r0,r5', 'bne.w abandon',
        f'ldrh r5,[r4,#{BASE}]', *unchanged, 'b checked', 'initial:', f'ldrh r5,[r4,#{NOM}]',
        'cmp r5,r0', 'bne abandon', 'checked:', 'cbz r6,safe', *bl(gate),
        'cmp r0,r5', 'it ne', 'movne r6,#0',
        # A delayed IRQ must not move CC0 behind the live counter. Retry
        # an outstanding restore at the next IRQ if capture is late/failed.
        'safe:', f'ldr r0,={timer:#x}', 'movs r1,#3', 'movs r2,#0', *bl(cap),
        'adds r0,#12', 'cmp r0,r5', 'bhs out', 'adds r6,r5,r6',
        f'ldr r3,={timer:#x}', 'ldr.w r0,[r3,#0x140]', 'cbnz r0,out',
        'str.w r6,[r3,#0x540]', 'mov r0,r3', 'movs r1,#3', 'movs r2,#0', *bl(cap),
        # A reasserted compare has its own pending IRQ. A slipped counter
        # without an event needs a future compare, never a software CLEAR.
        'movw r1,#65535', 'cmp r0,r1', 'beq record', 'cmp r0,r6', 'blo record',
        f'ldr r3,={timer:#x}', 'ldr.w r1,[r3,#0x140]', 'cbnz r1,record',
        'add r6,r0,#12', 'str.w r6,[r3,#0x540]',
        'record:', 'mov r0,r6', 'cmp r6,r5', 'it eq', 'moveq r0,#0',
        f'strh r5,[r4,#{BASE}]', f'strh r0,[r4,#{OWN}]', 'b out',
        'abandon:', 'movs r0,#0', f'strh r0,[r4,#{OWN}]', 'out:',
        '.hword 0xf387,0x8810', 'add sp,#4', 'pop {r4-r7,pc}']


def report_lines(b, t):
    if not hasattr(b,'wired_phase'):
        return []
    # A waiting USB policy must not enter a critical section on each wireless report.
    rf = getattr(b, 'rf_read', None)
    return [*([f'ldr r1,={rf["state"]:#x}', f'ldrh r2,[r1,#{LEASE}]',
              'cbnz r2,rf_apply', f'ldrh r2,[r1,#{OWN}]', 'cbz r2,rf_done',
              # The synchronous native dispatch returns after publication.
              # Mark only that interval, without taking the motion OWNER.
              'rf_apply:', 'push {r0,r1,r4,lr}', 'mov r4,r1', *call(rf['report'],target=t),
              'ldr r0,[sp]', 'movs r2,#1', f'strb r2,[r4,#{RECENT}]',
              'bl wp_done', 'movs r2,#0', f'strb r2,[r4,#{RECENT}]',
              'add sp,#8', 'pop {r4,pc}', 'rf_done:'] if rf else []),
            f'ldr r1,={b.wired_phase["state"]:#x}', f'ldrh r2,[r1,#{LEASE}]',
            'cbnz r2,wp_apply', f'ldrh r2,[r1,#{OWN}]', 'cbz r2,wp_done',
            'wp_apply:', 'push {r0,lr}', *call(b.wired_phase['report'],target=t),
            'pop {r0,lr}', 'wp_done:']


def router(b, t, get, set_):
    st = b.wired_phase['state']
    route = [f'cmp r5,#{P.WIRED_PHASE}', 'beq ours']
    check = ['ours:', 'cmp r6,#0', 'bne bad', 'ldrb r0,[r4,#3]']
    end = ['bad:', 'movs r0,#0', 'bx lr', '.ltorg']
    get = b.code('wired_phase_get', [*route, *tail(get,target=t), *check, 'cmp r0,#2', 'bne bad',
        f'ldr r1,={st:#x}', '.hword 0xf3ef,0x8c10', 'cpsid i', 'ldrh r0,[r1]', 'strb r0,[r4,#9]',
        'lsrs r0,r0,#8', 'strb r0,[r4,#10]', f'ldrh r0,[r1,#{OWN}]', 'cmp r0,#0',
        'it ne', 'movne r0,#1', 'strb r0,[r4,#11]', '.hword 0xf38c,0x8810',
        'ldrb r0,[r4,#10]', 'cmp r0,#2', 'bne ready', 'push {r1,lr}',
        *call(b.wired_phase['gate'],target=t), 'pop {r1,lr}', 'cmp r0,#5', 'it ls',
        'strbls r0,[r4,#10]', 'ready:',
        f'movs r0,#{P.WIRED_PHASE_VERSION}', 'strb r0,[r4,#8]', 'movs r0,#6', 'strb r0,[r4,#3]',
        'movs r0,#1', 'bx lr', *end])
    set_ = b.code('wired_phase_set', [*route, *tail(set_,target=t), *check, 'cmp r0,#3', 'bne bad',
        'ldrb r0,[r4,#8]', 'cmp r0,#1', 'bhi bad', f'ldr r1,={st:#x}', '.hword 0xf3ef,0x8c10',
        'cpsid i', 'strb r0,[r1]', f'strb r0,[r1,#{REASON}]', 'movs r0,#0',
        f'str r0,[r1,#{SIGNATURE}]', '.hword 0xf38c,0x8810', 'movs r0,#2', 'strb r0,[r4,#3]',
        *tail(get,target=t), *end])
    return get, set_
