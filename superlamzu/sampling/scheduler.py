"""Deadline selection for the native 1 MHz report timers."""
from dataclasses import dataclass

from superlamzu.platforms.thumb import call


@dataclass(frozen=True)
class ReadPlan:
    opportunity: int
    latch_us: int
    deadline_us: int
    period_us: int


LEAD, MAX_STEP, GUARD = 80, 2, 12
RF_8K_LEAD = 92  # one 90 us publication plus the two-tick lock tolerance
PUBLISH_US = 47
STREAK = 15  # final byte in the wired reservation, after PONG's retirement flag
RF_HOLD = 0x80  # reference advanced by prediction; never counts as phase lock


def rf_dispatch(target, timer, radio, grtc, ready, native, observe, *, session=False, capture_fault=2):
    """Latch CC6 time, then give the native frame builder the first call.

    r8 holds the read timer, r9:r10 GRTC and the entry fault, r11 CC3.
    r10 bits 0/1 are CC3 pending and GRTC busy; a caller can separate
    capture failure from GRTC busy by using bit 2 for capture_fault.
    All are callee-saved across the native IRQ. No shared pending record.
    """
    return [
        f'ldr r1,={radio:#x}', 'ldr.w r0,[r1,#0x158]', 'cmp r0,#0', 'beq.w native',
        'push.w {r4,r5,r8-r11,ip,lr}', *(['mov r4,r2'] if session else []),
        'ldr.w r3,[r1,#0x14c]', f'ldr r0,={grtc:#x}', 'ldrd r9,r10,[r0]',
        'lsr.w r10,r10,#30', 'orr.w r10,r3,r10,lsl #1', f'ldr r8,={timer:#x}',
        f'ldr r0,={ready:#x}', 'ldrb r0,[r0]', 'cmp r0,#1', 'bne disabled',
        'movw r11,#65535', 'cmp r10,#0', 'bne dispatch',
        'str.w r11,[r8,#0x54c]', 'movs r0,#1', 'str.w r0,[r8,#0x4c]',
        'b dispatch', 'disabled:', f'mov.w r10,#{capture_fault}',
        'dispatch:', 'movs r0,#0', *call(native, target=target), 'mov r5,r0',
        'cmp r10,#0', 'bne post', 'movs r1,#8', 'movw r2,#65535',
        'poll_cc3:', 'ldrh.w r11,[r8,#0x54c]', 'cmp r11,r2', 'bne post',
        'subs r1,#1', 'bne poll_cc3', f'mov.w r10,#{capture_fault}',
        'post:', *(['mov r0,r4'] if session else []), *call(observe, target=target),
        'mov r0,r5', 'pop.w {r4,r5,r8-r11,ip,pc}',
    ]


def h20_span(quantum, adjusted, invalid, label):
    """r3=TIMER020, result r0=nominal span. Admit only a native AA tuple."""
    return [
        f'ldr r0,={quantum:#x}', 'ldrh r0,[r0]', 'ldr.w r2,[r3,#0x54c]',
        'ldr.w ip,[r3,#0x558]', 'add.w ip,ip,#10', 'cmp ip,r2', f'bne.w {invalid}',
        'cmp r0,r2', f'beq {label}', 'sub.w ip,r2,r0', 'add.w ip,ip,#2',
        'cmp ip,#4', f'bhi.w {invalid}', f'ldr ip,={adjusted:#x}', 'ldrb ip,[ip]',
        'cmp ip,#1', f'bne.w {invalid}',
        *[op for channel, delta in ((1, 16), (2, 17), (5, 47)) for op in (
            f'ldr.w ip,[r3,#{0x540+4*channel}]', f'add.w ip,ip,#{delta}', 'cmp ip,r2',
            f'bne.w {invalid}')],
        f'{label}:']


def rf_interval(ref, streak, span, invalid, hold, *, seed=0):
    """r4=state, r2=IRQ timestamp. A single late IRQ must not bias two intervals."""
    return [
        f'ldr r0,[r4,#{ref}]', f'str r2,[r4,#{ref}]', 'subs r2,r2,r0',
        f'subs r2,r2,{span}', 'adds r2,#4', 'cmp r2,#8', 'bls adjacent',
        # A valid grid can exist while phase is still moving. Keep one
        # predicted interval even during acquisition, but never chain holds.
        'adds r2,#12', 'cmp r2,#32', f'bhi.w {invalid}',
        f'ldrb r1,[r4,#{streak}]', f'cmp r1,#{RF_HOLD}', f'beq.w {invalid}',
        f'adds r0,r0,{span}', f'str r0,[r4,#{ref}]',
        f'movs r1,#{RF_HOLD}', f'strb r1,[r4,#{streak}]', *hold, 'adjacent:',
        # A CC3 that was already pending at entry cannot authorize a trim.
        'cmp r10,#0', f'bne.w {invalid}',
        f'ldrb r1,[r4,#{streak}]', f'cmp r1,#{RF_HOLD}', 'itt eq',
        f'moveq r1,#{seed}', f'strbeq r1,[r4,#{streak}]']


def rf_error(lead, *, running=None):
    """r11 is the age at CC6. Select the first *deliverable* slot."""
    # A read-IRQ commit cannot move the compare already in progress. Project
    # that interval before choosing a slot, or the service boundary oscillates.
    age = ['mov r0,r11'] if running is None else ['add.w r0,r11,#125', f'subs r0,{running}']
    return [
        *age, f'cmp r0,#{PUBLISH_US}', 'it lt', 'addlt r0,#125', f'sub.w r0,r0,{lead}']


def plan(frame, now, interval, compare, count, period, *, latch_delay=0):
    """Read-only projection in local time. The running interval is immutable."""
    if interval not in (125, 1000) or period not in (125, 250, 500, 1000) or period < interval:
        raise ValueError('unsupported USB cadence')
    base = now + compare - count + period
    frames = (base + LEAD - now + interval // 2) // interval
    deadline = now + frames * interval
    while deadline - LEAD <= now + GUARD:
        frames += period // interval
        deadline += period
    error = deadline - LEAD - base
    step = 0 if abs(error) <= MAX_STEP else (MAX_STEP if error > 0 else -MAX_STEP)
    return ReadPlan((frame + frames) & (0x3fff if interval == 125 else 0x7ff),
                    base + step + latch_delay, deadline, period)


def wired_lines(native):
    """r0=CNT, r4=reservation, r5=stock CC, r6=timer, r7=SOF, r8=interval.

    Use the next adjustable compare as origin. r3 identifies the target SOF
    relative to the current frame, even when a report spans several SOFs.
    """
    return [
        'ldr.w r1,[r6,#0x540]', 'subs r1,r1,r0', f'cmp r5,#{native}',
        'ite eq', 'addeq r1,#125', 'addne r1,r5', f'adds r1,#{LEAD}',
        'mov r2,r8', 'add r0,r1,r2,lsr #1', '.hword 0xfbb0,0xf3f2',
        'mul r0,r3,r2', 'subs r0,r0,r1',
        'movs r1,#0', f'cmp r0,#{MAX_STEP}', 'it gt', f'movgt r1,#{MAX_STEP}',
        f'cmn r0,#{MAX_STEP}', 'it lt', f'movlt r1,#-{MAX_STEP}',
        'movs r2,#0', 'cmp r1,#0', 'bne streak',
        f'ldrb r2,[r4,#{STREAK}]', 'cmp r2,#2', 'it lo', 'addlo r2,#1',
        'streak:', f'strb r2,[r4,#{STREAK}]',
        f'cmp r5,#{native}', 'it eq', f'addeq r1,#{125-native}',
    ]
