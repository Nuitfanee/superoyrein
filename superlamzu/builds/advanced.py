"""Target-native FPS, timing counters and radio phase lock.

Only install() mutates a Builder. Importing this module never accesses a device.
"""
import struct

from superlamzu.config import protocol as P
from superlamzu.targets import target as T
from superlamzu.config.state_layout import (VERSION, ENABLED, LOCK_ON, FPS, LEAD, LAST, APPLIED, PENDING,
    LAST_CONN, LAST_POST, LOCK_OWNS, CUSTOM_REQUEST, COUNTER_START, FIELDS, OFF, inc,
    without_diagnostic_counters)
from superlamzu.config.timing import _get_lines, _set_lines
from superlamzu.sensors.fps import (PRESETS, LEGACY_PRESET_COUNT, SUPPORTED_PRESET_COUNTS,
    _fps_lines, _custom_fps_lines, install_fps)
from superlamzu.delivery.h20_session import CUSTOM_READBACK, _thorn_warm_queue, install_queue
from superlamzu.delivery.session import session_policy_init, session_policy_prepare
from superlamzu.platforms.h20_memory import memory_evidence, state_memory_evidence
from superlamzu.platforms.state import state_pointer, storage_lines as _state_storage_lines
from superlamzu.platforms.thumb import addr, call, tail

ADV_RAM, ADV_BYTES = T.ADV_RAM, T.ADV_BYTES
REPORT_TIMER, RADIO_EVENT = T.REPORT_TIMER, T.RADIO_EVENT
RSTATE, Q2 = T.RADIO_STATE, T.RADIO_QUEUE2
DIVIDER, TPMS, HOP = T.REPORT_DIVIDER, T.TICKS_PER_MS, T.HOP_INDEX
MODE, VARIANT = T.SENSOR_MODE, T.SENSOR_VARIANT
WR, RD = T.WR, T.RD
IRQ, DISPATCH = T.RADIO_IRQ, T.RECIPE_DISPATCH
STATE_PTR = T.SNAPSHOT_POINTER  # Three-byte shared-state pointer in the queue2 tail.
STATE_ALLOC = T.NATIVE_ALLOC

def capture(prefix, fail, *, target=T):
    REPORT_TIMER = target.REPORT_TIMER
    return (addr('r1', REPORT_TIMER + 0x54C) + ['mvn r0,#0', 'str r0,[r1]']
            + addr('r3', REPORT_TIMER + 0x4C)
            + ['movs r0,#1', 'str r0,[r3]', 'movs r3,#8', f'{prefix}_wait:',
               'ldr r0,[r1]', 'adds r0,#1', f'bne {prefix}_ok',
               'subs r3,#1', f'bne {prefix}_wait', f'b {fail}',
               f'{prefix}_ok:', 'subs r0,#1'])


def _idle_lines(*, target=T):
    # Adapt dev _idle_block to target LOCK ownership. r0=c, r1=&CC3, r7=R.
    return (['push {r4,r5,r6,r7,lr}', 'sub sp,#4'] + addr('r3', target.SMOOTHING_STATE)
        + ['ldrb r3,[r3]', 'tst r3,#128', 'beq out', 'and r3,r6,#255', 'cmp r3,#8', 'bne out',
           'ldrb r3,[r5,#0x186]', 'cmp r3,#8', 'bne out', 'ldr r2,[r1,#-12]',
           'subs r2,r2,r0', 'cmp r2,#16', 'blo out', 'ldrh r3,[r4,#4]', 'cmp r3,#0',
           'it eq', 'moveq r3,#80', 'lsrs r5,r7,#1', 'cmp r3,r5', 'bhs out',
           'add r6,r2,r3', 'mod:', 'cmp r6,r5', 'blo phased', 'subs r6,r6,r5', 'b mod',
           'phased:', 'lsrs r3,r5,#1', 'cmp r6,r3', 'bhi longer', 'cmp r6,#4', 'blo out',
           'add r3,r6,#16', 'cmp r2,r3', 'blo longer', 'subs r3,r2,r6', 'b set',
           'longer:', 'subs r3,r5,r6', 'cmp r3,#4', 'blo out', 'adds r3,r2',
           'set:', 'adds r3,r0', 'str r3,[r1,#-12]', 'movs r3,#1', 'strb r3,[r4,#12]',
           'out:', 'add sp,#4', 'pop {r4,r5,r6,r7,pc}'])


def _lock_lines(idle, *, target=T):
    from functools import partial
    call = partial(globals()["call"], target=target)
    capture = partial(globals()["capture"], target=target)
    DIVIDER, TPMS, REPORT_TIMER = target.REPORT_DIVIDER, target.TICKS_PER_MS, target.REPORT_TIMER
    # r4=ADV, r5=RSTATE, r6=pre ISR state/pending/connected/queue flags.
    return (['push {r4,r5,r6,r7,lr}', 'sub sp,#4', 'ldrb r0,[r4,#2]',
             'cmp r0,#0', 'beq out', 'tst r6,#0x100', 'beq out',
             'tst r6,#0x200', 'beq out', 'ldrb r0,[r5,#1]', 'cmp r0,#0',
             'beq out', 'ldrb r0,[r5,#2]', 'cmp r0,#0', 'beq out']
        + addr('r1', DIVIDER) + ['ldrb r1,[r1]', 'cmp r1,#1', 'bne out']
        + addr('r1', TPMS) + ['ldrb r1,[r1]', 'cmp r1,#1', 'beq rate',
             'cmp r1,#2', 'beq rate', 'cmp r1,#4', 'bne out', 'rate:',
             'movw r2,#1000', 'lsrs r1,r1,#1', 'lsr r7,r2,r1'] + capture('lc','failed')
        + ['ldr r3,[r1,#-12]', 'cmp r0,r3', 'bhi rescue',
           'ldrh r3,[r4,#6]', 'strh r0,[r4,#6]', 'cmp r0,r3', 'bhs candidate',
           'cmp.w r0,r7,lsr #1', 'bhs candidate', 'str r7,[r1,#-12]',
           'movs r3,#0', 'strb r3,[r4,#12]',
           'candidate:', 'tst r6,#0x400', 'beq idle', 'and r3,r6,#255',
           'cmp r3,#8', 'bne out', 'ldrb r3,[r5,#0x186]', 'cmp r3,#4', 'bne out',
           'ldrh r3,[r4,#4]', 'cmp r3,#0', 'it eq', 'moveq r3,#80',
           'cmp.w r3,r7,lsr #1', 'bhs skipped', 'subs r3,r7,r3',
           'add r0,r3', 'str r0,[r1,#-12]', 'movs r3,#1',
           'strb r3,[r4,#12]'] + inc('lock_adjust')
        + ['b out', 'rescue:', 'str r7,[r1,#-12]'] + addr('r3',REPORT_TIMER+12)
        + ['movs r0,#1', 'str r0,[r3]', 'movs r0,#0', 'strh r0,[r4,#6]',
           'strb r0,[r4,#12]']
        + inc('lock_rescue') + ['b out', 'failed:'] + inc('capture_fail')
        + ['skipped:'] + inc('lock_skip')
        + ['b out', 'idle:'] + call(idle)
        + ['out:', 'add sp,#4', 'pop {r4,r5,r6,r7,pc}'])


def _release_lines(*, target=T):
    ADV_RAM, DIVIDER, TPMS = target.ADV_RAM, target.REPORT_DIVIDER, target.TICKS_PER_MS
    REPORT_TIMER = target.REPORT_TIMER
    # Restore only an interval this runtime retimed. An explicit timer CLEAR
    # makes the disable transition independent of capture availability/phase.
    # Native rate/divider changes already own the timer; do not overwrite them.
    return (['push {r4,lr}', '.hword 0xf3ef,0x8c10', 'cpsid i']
        + addr('r4', ADV_RAM) + ['ldrb r0,[r4,#12]', 'cmp r0,#0', 'beq out']
        + addr('r1', DIVIDER) + ['ldrb r1,[r1]', 'cmp r1,#1', 'bne clear']
        + addr('r1', TPMS) + ['ldrb r1,[r1]', 'cmp r1,#1', 'beq rate',
           'cmp r1,#2', 'beq rate', 'cmp r1,#4', 'bne clear', 'rate:',
           'movw r2,#1000', 'lsrs r1,r1,#1', 'lsr r2,r2,r1']
        + addr('r1', REPORT_TIMER + 0x540) + ['str r2,[r1]']
        + addr('r1', REPORT_TIMER + 12) + ['movs r0,#1', 'str r0,[r1]',
           'clear:', 'movs r0,#0', 'strb r0,[r4,#12]', 'strh r0,[r4,#6]',
           'out:', '.hword 0xf38c,0x8810', 'pop {r4,pc}'])


def _radio_count_lines(*, target=T):
    from functools import partial
    capture = partial(globals()["capture"], target=target)
    HOP = target.HOP_INDEX
    return (['push {r4,r5,r6,lr}', 'ldrb r0,[r4,#1]', 'cmp r0,#0', 'beq out',
             'tst r6,#0x100', 'beq links', 'ldrb r0,[r5,#2]', 'cmp r0,#0',
             'beq links'] + inc('slot_ends')
        + ['ldrb r2,[r5,#0x186]', 'ldrb r1,[r4,#11]', 'strb r2,[r4,#11]',
           'and r0,r6,#255', 'cmp r0,#8', 'bne links',
           'cmp r2,#4', 'beq phase'] + inc('idle_slots')
        + ['b links','phase:']
        + capture('pc','capturebad')
        + [f'ldr r3,[r4,#{OFF["phase_sum_us"]}]', 'add r3,r0',
           f'str r3,[r4,#{OFF["phase_sum_us"]}]',
           f'ldr r3,[r4,#{OFF["phase_max_us"]}]', 'cmp r0,r3', 'it hi',
           f'strhi r0,[r4,#{OFF["phase_max_us"]}]',
           'subw r3,r1,#0x34c', 'ldr r3,[r3]', 'cmp r3,#2', 'ite eq',
           'ldreq r3,[r1,#-8]', 'ldrne r3,[r1,#-12]',
           f'str r3,[r4,#{OFF["period_us"]}]'] + inc('phase_count','r4','r3')
        + ['lsrs r0,r0,#7', 'cmp r0,#7', 'it hi', 'movhi r0,#7',
           f'add r1,r4,#{OFF["phase_bin0"]}', 'add r1,r0,lsl #2',
           'ldr r3,[r1]', 'adds r3,#1', 'str r3,[r1]', 'b links', 'capturebad:']
        + inc('capture_fail') + ['links:', 'tst r6,#0x100', 'beq conn'] + addr('r1', HOP)
        + ['ldrb r1,[r1]', 'ubfx r2,r6,#16,#8', 'cmp r1,r2', 'beq conn']
        + inc('hops') + ['conn:', 'ldrb r0,[r5,#1]', 'ldrb r1,[r4,#10]',
           'strb r0,[r4,#10]', 'cmp r0,r1', 'beq out', 'cmp r0,#0', 'beq lost']
        + inc('link_up') + ['b out', 'lost:'] + inc('link_lost')
        + ['out:', 'pop {r4,r5,r6,pc}'])


def install(b, *, telemetry=True):
    from superlamzu.sensors import recovery
    if not telemetry:
        from superlamzu.sensors import recipe
        recipe.install(b, T)
    guarded = getattr(b, 'sensor_recovery', None)
    evidence = memory_evidence(b.image)
    state_evidence = state_memory_evidence(b.image)
    fps, custom, preset_count = install_fps(b, telemetry=telemetry)
    getter = b.code('advanced_get', _get_lines(telemetry=telemetry, preset_count=preset_count))
    storage = b.code('advanced_state_storage', _state_storage_lines())
    from superlamzu.platforms.native_clock import install as install_clock, install_hooks as install_clock_hooks
    b.native_clock = install_clock(b)
    b.optical = dict(mode='stock', native=True, exposed=False)
    release = b.code('advanced_lock_release', _release_lines()) if telemetry else None
    if not telemetry:
        from superlamzu.sampling.native_timing import install as install_timing
        b.native_plock = install_timing(b, storage, b.native_clock)
        after_start = b.native_plock['start']
        before_off = b.native_plock['clock_off']
        install_clock_hooks(b, b.native_clock, after_start=after_start,
                            after_stop=b.native_plock['stop'],
                            before_hfxo_off=before_off)
    else:
        install_clock_hooks(b, b.native_clock)
    setter = b.code('advanced_set', _set_lines(getter, release, telemetry=telemetry, preset_count=preset_count,
        apply=b.native_plock['configure'] if not telemetry else None, guarded=guarded))
    from superlamzu.radio import live_delta
    slot_state = None
    if not telemetry:
        from superlamzu.sampling import slot_sample
        live_delta.install(b, T)
        slot_state = T.ADV_RAM + slot_sample.OFFSET + slot_sample.WANT
    from superlamzu.config.settings import install as install_settings
    settings = install_settings(b, getter, setter, preset_count, slot_state=slot_state)
    from superlamzu.radio.channels import install as install_channels
    channels = install_channels(b,settings,storage) if telemetry else settings
    if not telemetry:
        from superlamzu.radio.h20_frames import install as install_frames
        install_frames(b)
    get_route, set_route = channels['get'], channels['set']
    if not telemetry:
        from superlamzu.sensors import sensor_tune
        tune = sensor_tune.install_worker(b, T, has_m1=False)
        get_route, set_route = sensor_tune.router(b, T, get_route, set_route)
        get_route, set_route = live_delta.router(b, T, get_route, set_route)
        get_route, set_route = recipe.router(b, T, get_route, set_route)
        dispatch = recovery.dispatch(b, T, (settings['apply'], tune, fps), fps=fps)
    else:
        dispatch = b.code('advanced_recipe_dispatch',
            ['push {r4,r5,r6,lr}', 'mov r4,r0', 'mov r5,r1'] + call(DISPATCH)
            + ['mov r6,r0', 'mov r0,r4', 'mov r1,r5'] + call(settings['apply'])
            + ['cmp r4,#2', 'beq apply', 'cmp r4,#3', 'beq apply',
               'cmp r4,#4', 'beq apply', 'cmp r4,#6', 'beq apply', 'cmp r4,#7',
               'bne done', 'apply:'] + call(fps)
            + ['done:', 'mov r0,r6', 'pop {r4,r5,r6,pc}'])
    idle = b.code('advanced_idle_tracking', _idle_lines()) if telemetry else None
    lock = b.code('advanced_phase_lock', _lock_lines(idle)) if telemetry else None
    radiocount = b.code('advanced_radio_count', _radio_count_lines()) if telemetry else None
    if telemetry:
        radio = b.code('advanced_radio_irq',
        ([] if telemetry else addr('r0',ADV_RAM) + ['ldrb r1,[r0,#2]', 'cbz r1,passthru_fast'])
        + ['push {r4,r5,r6,r7,lr}', 'sub sp,#4']
        + (addr('r4',ADV_RAM) if telemetry else ['mov r4,r0'])
        + (['ldrb r0,[r4,#1]', 'ldrb r1,[r4,#2]', 'orrs r0,r1', 'beq passthru'] if telemetry
           else []) + addr('r5',RSTATE)
        + ['ldrb r6,[r5,#0x186]'] + addr('r1',Q2)
        + ['ldrb r1,[r1,#1]', 'cmp r1,#0', 'it eq', 'orreq r6,r6,#0x400']
        + addr('r1',RADIO_EVENT) + ['ldr r1,[r1]', 'cmp r1,#0', 'it ne',
           'orrne r6,r6,#0x100', 'ldrb r1,[r5,#1]', 'cmp r1,#0', 'it ne',
           'orrne r6,r6,#0x200'] + (addr('r1',HOP)
        + ['ldrb r1,[r1]', 'orr r6,r6,r1,lsl #16'] if telemetry else [])
        + ['movs r0,#0'] + call(IRQ)
        + ['mov r7,r0'] + call(lock) + (call(radiocount) if telemetry else [])
        + ['mov r0,r7', 'add sp,#4', 'pop {r4,r5,r6,r7,pc}']
        + (['passthru:', 'add sp,#4', 'pop {r4,r5,r6,r7,lr}'] if telemetry else [])
        + ['passthru_fast:', 'movs r0,#0'] + tail(IRQ))
    else:
        from superlamzu.sampling.native_plock import install_radio
        radio = install_radio(b, b.native_plock, telemetry=False)
        radio = slot_sample.install_radio(b, radio)
        get_route, set_route = slot_sample.router(b, get_route, set_route)
        b.symbols['advanced_radio_irq'] = radio
        b.native_plock['radio'] = radio
    init = install_queue(b, storage, settings, telemetry=telemetry)
    tick = b.code('advanced_tick', ['push {r0,r1,r4,lr}'] + addr('r4',ADV_RAM)
        + ['ldrb r0,[r4,#1]', 'cmp r0,#0', 'beq go'] + inc('ticks')
        + addr('r1',0x2300E07E) + ['ldrb r0,[r1]', 'cmp r0,#0', 'beq notready']
        + addr('r1',0x2300CA64) + ['ldr r0,[r1]', 'cmp r0,#0', 'bne notready']
        + addr('r1',0x2300CA6C) + ['ldr r0,[r1]', 'cmp r0,#0', 'bne notready']
        + addr('r1',0x2300E073) + ['ldrb r0,[r1]', 'and r0,r0,#0xf7',
           'cmp r0,#0xb7', 'bne unhealthy'] + addr('r1',0x2300E074)
        + ['ldrb r0,[r1]', 'cmp r0,#1', 'bne go', 'unhealthy:'] + inc('health_skip')
        + addr('r1',0x2300E073) + ['ldrh r0,[r1]', f'str r0,[r4,#{OFF["last_bad_status"]}]']
        + inc('health_trip') + ['b go', 'notready:'] + inc('not_ready')
        + ['go:', 'pop {r0,r1,r4,lr}'] + tail(0x0E07E6DC)) if telemetry else None
    burst = b.code('advanced_burst', ['push {r4,lr}'] + call(0x0E06CFE8)
        + addr('r4',ADV_RAM) + ['ldrb r1,[r4,#1]', 'cmp r1,#0', 'beq out',
           'cmp r0,#0', 'beq fail'] + inc('reads_started','r4','r1')
        + ['b out', 'fail:'] + inc('read_start_fail','r4','r1') + ['out:', 'pop {r4,pc}']) if telemetry else None
    done = b.code('advanced_spi_done', ['push {r0,r1,r4,lr}'] + addr('r4',ADV_RAM)
        + ['ldrb r2,[r4,#1]', 'cmp r2,#0', 'beq go', 'cmp r0,#0', 'beq bad',
           'cmp r1,#0', 'beq bad'] + inc('spi_ok','r4','r2')
        + ['b go', 'bad:'] + inc('spi_bad','r4','r2')
        + ['go:', 'pop {r0,r1,r4,lr}'] + tail(0x0E07E600)) if telemetry else None
    from superlamzu.delivery.h20_motion import install as install_motion, owned_call
    motion = b.code('advanced_motion', ['push {r0,r1,r4,lr}'] + addr('r4',ADV_RAM)
        + ['ldrb r1,[r4,#1]', 'cbz r1,go'] + inc('samples','r4','r1')
        + ['ldrb r1,[r0]', 'cbz r1,go'] + inc('samples_motion','r4','r1')
        + ['go:', 'pop {r0,r1,r4,lr}'] + owned_call(T.MOTION_NATIVE)) if telemetry else b.code(
            'advanced_motion', owned_call(T.MOTION_NATIVE, b))
    path = install_motion(b, direct_callback=motion if not telemetry else None)
    reinit = b.code('advanced_reinit', ['push {r0,r1,r4,lr}'] + addr('r4',ADV_RAM)
        + ['ldrb r1,[r4,#1]', 'cmp r1,#0', 'beq go'] + inc('reinit','r4','r1')
        + ['go:', 'pop {r0,r1,r4,lr}'] + tail(0x0E07E798)) if telemetry else None
    send = b.code('advanced_send', ['push {r4,r5,r6,lr}', 'mov r5,r0']
        + live_delta.mark_lines(b)
        + call(0x23002D54) + live_delta.finish_lines(b) + (addr('r4',ADV_RAM)
        + ['ldrb r1,[r4,#1]', 'cmp r1,#0', 'beq out', 'cmp r5,#9', 'bne out',
           'cmp r0,#1', 'beq queued', 'cmp r0,#6', 'bne out']
        + inc('tx_full','r4','r1') + ['b out', 'queued:']
        + inc('tx_queued','r4','r1') if telemetry else []) + ['out:', 'pop {r4,r5,r6,pc}'])
    def pointer(site, expected, new, reason):
        if b.image.get(site,4) != struct.pack('<I',expected):
            raise ValueError(f'{reason} pointer preimage changed')
        b.edit(site,struct.pack('<I',new|1),reason)
    pointer(0x0E07EDC0,DISPATCH|1,dispatch,'advanced worker recipe dispatch')
    pointer(0x0E073EDC,IRQ|1,radio,'advanced IRQ wrapper')
    if telemetry:
        pointer(0x0E0897AC,0x0E07E6DD,tick,'advanced tick')
        pointer(0x0E0897B0,0x0E07E601,done,'advanced SPI done')
    pointer(0x0E089205,0x0E071DC1,motion,'advanced motion callback')
    pointer(0x0E0879DC,0x23002D55,send,'advanced motion queue result')
    if telemetry:
        b.bl(0x0E07E716,burst,'advanced burst result counter')
        b.bl(0x0E07EA32,reinit,'advanced reinitialization counter')
    b.bl(0x0E07F876,init,'initialize advanced state once at queue startup')
    flags=P.F_FPS|P.F_LOCK|P.F_FPS_CUSTOM|P.F_SMOOTHING|P.F_ADV_SAVED|P.F_IDLE_TRACKING|P.F_MOTION_PATH
    if telemetry:
        flags |= P.F_STATS|P.F_CHANNELS|P.F_RADIO_OUTCOMES
    return dict(get=get_route,set=set_route,flags=flags,telemetry=telemetry,
                preset_count=preset_count,ram=evidence,
                state_ram=state_evidence,
                init=dict(address=init,hook=0x0E07F876,defaults=dict(fps=0,lock=0,stats=0)),
                hooks=dict(dispatch=dispatch,radio=radio,tick=tick,done=done,motion=motion,
                           burst=burst,lock=lock,idle=idle,release=release,radio_count=radiocount,
                           fps=fps,custom_fps=custom,send=send),
                persistence=True,settings=settings,channels=channels,motion_path=path,
                native_clock=b.native_clock,native_plock=getattr(b,'native_plock',None),
                layout_version=1,stats_fields=OFF,
                **({'sensor_tune': b.sensor_tune, 'sensor_recipe': b.sensor_recipe,
                    'sensor_recovery': b.sensor_recovery,
                    'slot_sampling': b.slot_sampling,
                    'wired_phase': b.wired_phase} if not telemetry else {}))


def verify(b):
    """Run the repository's real-Thumb checks against this exact Builder.

    Keep the static wire maps importable without Unicorn or an assembler;
    build verification loads the shared checks only when explicitly requested.
    """
    from superlamzu.builds.checks import run_checks
    return run_checks(b)
