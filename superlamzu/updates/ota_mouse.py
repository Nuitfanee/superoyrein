"""Install the paired-link bulk OTA worker and target-native ingress guards."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from superlamzu.builds import advanced as A
from superlamzu.updates import ota_digest
from superlamzu.config import protocol
from superlamzu.builds.common import assemble


# A word in the retired optical-direct reservation of the existing native
# allocation. Warm RF queue initialization preserves this reservation.
OWNER = 304
PONG_SESSION_OFFSET = 12
OP = 24
QUEUING, PENDING = 2, 3  # Session.mode in native/ota_mouse.c
ARMED = 1
SOURCE = Path(__file__).resolve().parents[1] / 'native' / 'ota_mouse.c'


def install_worker_image(b, source=SOURCE, *, pong=False):
    path = source.with_name('ota_mouse_pong.json') if pong else source.with_suffix('.json')
    images = json.loads(path.read_text(encoding='ascii'))
    text = bytes.fromhex(images['text'])
    if (images.get('target') != ('PONG_ZERO' if pong else None)
            or sha256(source.read_text(encoding='ascii').encode()).hexdigest() != images['source_sha256']
            or sha256(text).hexdigest() != images['sha256']):
        raise ValueError('bulk mouse worker and reproducible Thumb image disagree')
    base = b.alloc(source.stem + '_text', text, alignment=4)
    result = {k:base+v for k,v in images['symbols'].items()}
    if any(not base <= v < base+len(text) or v & 1 for v in result.values()):
        raise ValueError('invalid Thumb entry in mouse OTA worker')
    for name, entry in result.items():
        b.symbols[name] = entry
    return result


def _h20_relay(b, spec, ingress, grtc, *, patch=None):
    """Reassemble type-5 fragments before the native mailbox BL."""
    src, run, size = spec['copy']
    entry = install_worker_image(b, SOURCE.with_name('h20_relay.c'))['h20_fragment']
    limit = spec.get('limit')
    if limit is None:
        limit = b.alloc('h20_relay_capacity', b'\x40')
    config = b.alloc('h20_relay_config', struct.pack(
        '<5I', spec['length'], *spec['cursors'], limit, grtc), alignment=4)
    for i, ((site, expected), deliver) in enumerate(zip(spec['sites'].items(), spec['calls'], strict=True)):
        pc, call = run + site - src, run + deliver - src
        if (not src <= site < deliver < src + size or b.image.get(site, len(expected)) != expected
                or b.image.get(deliver, 4) != assemble(f'bl #{ingress:#x}', call)):
            raise ValueError(f'H20 configuration fragment path changed at {site:#x}')
        # SP+8 holds the native queue record, including its length.
        skip = (call + 4) if 'skip' not in spec else run + spec['skip'] - src
        native_length = []
        if 'skip' in spec:
            native_length = [
                'ldrb r2,[sp,#11]', 'cmp r2,#58', 'bhi skip',
                'ldrb r3,[sp,#12]', 'cmp r3,#1', 'bne send',
                'ldrb r3,[sp,#13]', 'cmp r3,#1', 'bne send',
                'adds r2,#6', 'cmp r2,r0', 'bne skip', 'send:',
            ]
        hook = b.code(f'h20_relay_consumer_{i}', [
            'add r0,sp,#8', f'ldr r1,={config:#x}', f'bl #{entry:#x}',
            'cbz r0,skip', *native_length, 'mov r1,r0', 'add r0,sp,#8', f'ldr.w pc,={call|1:#x}',
            'skip:', f'ldr.w pc,={skip|1:#x}', '.ltorg'])
        jump = assemble(['ldr.w pc,=' + hex(hook | 1), '.ltorg'], pc)
        if len(jump) > len(expected) or (len(expected) - len(jump)) % 2:
            raise ValueError('H20 fragment veneer exceeds its verified instruction window')
        jump += b'\x00\xbf' * ((len(expected) - len(jump)) // 2)
        reason = 'share the bounded configuration cursor across native RF consumers'
        if patch:
            patch(site, expected, jump, reason)
        else:
            b.edit(pc, jump, reason)


def ingress_lock(lookup, offset):
    # Ownership starts before the native busy flag is released, and lasts
    # through the ENTER reply, the switch delay and the entire bulk session.
    return [*lookup, 'beq old', f'ldr r2,[r2,#{offset}]', 'cbz r2,old',
            'ldr r2,[r2]', f'cmp r2,#{QUEUING}', 'bhs drop']


def _facts(t):
    if not hasattr(t, 'MODEL_SLUG'):
        return dict(
            pid=0x40, radio=0x5302C000, timer=0x53028000, grtc=0x5F99C770,
            radio_irq=44, timer_irq=40, ingress=0x23001ED4, busy=0x2300D1C2,
            usb=0x0E072248, relay=(0x23001FC4,0x23002098),
            reply_site=0x0E071694,
            wait_site=0x0E071612, wait=0x0E07CF08,
            guards={0x23001ED4:'70b50c4e0d463378', 0x0E072248:'15f0cafb',
                    0x0E0879E0:'5ff800f0d51e0023', 0x23001FC4:'fff786ff',
                    0x23002098:'fff71cff', 0x0E071612:'0bf079fc',
                    0x0E071694:'16f0a0f90128',
                    0x23002D54:'70b51e4b0c461a789ab3', 0x23002134:'054bd3f80c27',
                    t.STORAGE_WRITE:t.STORAGE_WRITE_PREIMAGE.hex()})
    x=t.mouse_address
    return dict(
        pid=t.FLASH_APP_PIDS['mouse'], radio=t.RF_IRQ_NATIVE['radio'],
        timer=t.RF_IRQ_NATIVE['timer'], grtc=t.first_sample_facts()['grtc'],
        radio_irq=138, timer_irq=133, ingress=x(0x20003B04), busy=x(0x2000E51F),
        usb=x(0x2007BA04), relay=(x(0x200040CE),),
        reply_site=x(0x20A02),
        wait_site=x(0x2097E), wait=x(0x2A550),
        guards={x(0x20003B04):'70b50d4e0d463378',
                x(0x200040CE):assemble(f'bl #{x(0x20003b04):#x}',x(0x200040ce)).hex(),
                x(0x2007BA04):assemble(f'bl #{x(0x20003b04):#x}',x(0x2007ba04)).hex(),
                x(0x2097E):assemble(f'bl #{x(0x2a550):#x}',x(0x2097e)).hex(),
                x(0x20A02):'9847012801d1',
                x(0x20005358):'38b51a4b0c461a785ab3',
                x(0x33898):'084611461a4609b1',x(0x27958):'f8b51e4b054698420e46144633d8'})


def _bound_write(b,t,storage):
    from superlamzu.updates.ota_install import check_target_length

    stage=storage['staging']
    # r3 is the target length bound by ARM, independent of the running image.
    args = [*check_target_length(b,'r3',storage['capacity']), 'cmp r0,r3', 'bhs bad', 'subs r3,r0',
            'cmp r2,r3', 'bhi bad', 'cmp r2,#0', 'beq bad', 'cmp r2,#48', 'bhi bad',
            'orr r3,r0,r2', 'tst r3,#15', 'bne bad', 'tst r1,#3', 'bne bad']
    if 'write_native' in storage:
        args += [f'ldr r3,={stage-0x0E000000:#x}','add r0,r3',
                 f'b.w #{storage["write_native"]:#x}']
    else:
        x=t.mouse_address
        args += ['mov r3,r2', 'mov r2,r1',f'ldr r1,={stage:#x}', 'add r1,r0',
                 f'ldr r0,={x(0x35A40):#x}',*A.tail(x(0x33898),target=t)]
    return b.code('ota_write_stage',args+['bad:','movs r0,#1','bx lr','.ltorg'])


def _ingress(b,t,f):
    entry=f['ingress']
    # The native HID and radio paths share a single mailbox. The original
    # call site's LR identifies the source before that mailbox is published.
    router=b.code('ota_source',[
        'push {r2,r3}', 'cmp r1,#6', 'blo drop', 'ldrb r2,[r0,#4]',
        f'cmp r2,#{protocol.GROUP}','bne old','ldrb r2,[r0,#5]',
        f'cmp r2,#{protocol.GET}','beq ext',f'cmp r2,#{protocol.SET}','bne old',
        'ext:', 'cmp r1,#64','bhi drop','ldrb r2,[r0,#3]','cmp r2,#2','blo drop',
        'adds r2,#6','cmp r2,r1','bhi drop','ldrb r2,[r0,#2]',
        f'ldr r3,={f["usb"]+5:#x}','cmp lr,r3','beq wired',
        *[part for ea in f['relay'] for part in (f'ldr r3,={ea+5:#x}','cmp lr,r3','beq radio')],
        'b drop','wired:','cmp r2,#0','bne drop','b check','radio:','cmp r2,#2','bne drop',
        # A new request may arrive after native busy clears but before wait.
        'check:', *ingress_lock(A.state_pointer('r2','r3','r12',target=t), OWNER),
        'old:', 'pop {r2,r3}', 'push {r4-r6,lr}',f'ldr r6,={f["busy"]:#x}',
        'mov r5,r1','ldrb r3,[r6]',f'ldr.w pc,={entry+9:#x}',
        'drop:','pop {r2,r3}','bx lr','.ltorg'])
    b.edit(entry,assemble(['ldr.w pc,[pc,#0]',f'.word {router|1:#x}'],entry),
           'check SLZ1 route and payload size at native USB/RF ingress')
    return router


def _queue_reply(b, t, *, queue, send, grtc, busy, lookup, offset, sentinel_ring=False):
    # The native worker can skip RF output and still clear busy. Observe the
    # actual queue5 call before either caller releases the shared mailbox.
    capacity = ([
        'ldrb r3,[r2,#2]', 'cmp r3,#24', 'bne full',
        'ldrb r3,[r2,#3]', 'cmp r3,#12', 'bne full',
        'ldrb r3,[r2]', 'ldrb r2,[r2,#1]', 'cmp r3,#24', 'bhs full',
        'cmp r2,#24', 'bhs full', 'subs r3,r2', 'subs r3,#1', 'it mi', 'addmi r3,#24',
    ] if sentinel_ring else [
        'ldrb r3,[r2]', 'cbnz r3,full',
        'ldrb r3,[r2,#4]', 'cmp r3,#24', 'bne full',
        'ldrb r3,[r2,#5]', 'cmp r3,#12', 'bne full',
        'ldrb r3,[r2,#3]', 'ldrb r2,[r2,#2]', 'cmp r3,#24', 'bhs full',
        'cmp r2,#24', 'bhs full', 'subs r3,r2', 'it le', 'addle r3,#24',
    ])
    return b.code('ota_queue_reply', [
        'push {r4,lr}', 'ldrb r2,[r4,#4]', f'cmp r2,#{protocol.GROUP}', 'bne ordinary',
        'ldrb r2,[r4,#5]', f'cmp r2,#{protocol.GET}', 'beq ext',
        f'cmp r2,#{protocol.SET}', 'bne ordinary', 'ext:',
        # The reply producer owns queue5. Admit whole SLZ1 replies only:
        # the native sender can fail after publishing a partial prefix.
        'ldrb r4,[r1]',
        f'ldr r2,={queue:#x}', *capacity,
        'add r3,r3,r3,lsl #2', 'cmp r3,r4', 'blo full', 'b send',
        'ordinary:', 'movs r4,#0', 'send:', *A.call(send, target=t),
        'cbz r4,done', 'b result', 'full:', 'movs r0,#6',
        'result:', *lookup, 'beq release', f'ldr r4,[r2,#{offset}]', 'cbz r4,release',
        'ldr r2,[r4]', f'cmp r2,#{QUEUING}', 'bne release', 'cmp r0,#1', 'bne refused',
        f'ldr r2,={grtc:#x}', 'ldr r2,[r2]', 'str r2,[r4,#4]',
        f'movs r2,#{PENDING}', 'str r2,[r4]', 'b done',
        'refused:', 'movs r2,#0', 'str r2,[r4]',
        'release:', 'cmp r0,#1', 'beq done',
        'movs r2,#0', f'ldr r3,={busy:#x}', 'strb r2,[r3]',
        # LM20 replaces both BLX and CMP. H20 retains the original CMP.
        'done:', 'cmp r0,#1', 'pop {r4,pc}', '.ltorg'])


def _handoff(b, t, config, worker):
    """Quiesce the native IR circuit only after the ENTER reply was queued."""
    run = [f'ldr r0,={config:#x}', *A.call(worker, target=t)]
    if hasattr(t, 'MODEL_SLUG'):
        from MAYA_X_V2.optical_facts import checked
        rate = checked(b, t)['writer']
        x = t.mouse_address
        sleep, wake = x(0x19C7C), x(0x19D38)
        descriptor, output, pin = x(0x2000A458), 0x500D8200, 16
    else:
        rate = 0x0E0695EC
        sleep, wake = 0x0E0698B8, 0x0E06993C
        descriptor, output, pin = 0x2300A4D8, 0x5F938400, 128
        for site, guard in ((sleep, '38b5fff771fefff7d3fd0120154c2378'),
                            (wake, '08b501230c4a13700c4a1370fff768fd')):
            if b.image.get(site, 16) != bytes.fromhex(guard):
                raise ValueError(f'optical power owner changed at {site:#x}')
    # r4=session, r5/r6=the native CC1/CC2 to restore if the worker
    # declines the handoff. Native sleep disconnects both timer and GPIO.
    return [
        'ldr r0,[r1]', f'cmp r0,#{PENDING}', 'bne.w pass', 'mov r4,r1', 'movs r6,#0',
        f'ldr r2,={descriptor:#x}', 'ldr r2,[r2]', 'cbz r2,unbound',
        f'ldr r2,={t.CLICK_TIMER:#x}', 'ldr r6,[r2,#0x548]', 'cbnz r6,bound',
        'unbound:', 'b run', 'bound:', 'ldr r0,[r2,#0x54c]', 'cbnz r0,cancel',
        'ldr r5,[r2,#0x544]', *A.call(sleep, target=t),
        f'ldr r2,={t.CLICK_TIMER:#x}', 'ldr r0,[r2,#0x548]', 'ldr r1,[r2,#0x1c8]',
        'orrs r0,r1', 'ldr r1,[r2,#0x1c4]', 'orrs r0,r1', 'bne restore',
        f'ldr r2,={output:#x}', f'movs r0,#{pin}', 'str r0,[r2,#8]', 'dsb sy',
        'ldr r1,[r2]', 'tst r1,r0', 'bne restore',
        'run:', 'mov r1,r4', *run, 'cbz r6,cancel',
        # Active bulk exits by reset. A returning worker never took the radio.
        'restore:', *A.call(wake, target=t), 'mov r0,r5', 'mov r1,r6',
        *A.call(rate, target=t),
        'cancel:', 'movs r0,#0', 'str r0,[r4]']


def install(b,t):
    from superlamzu.updates import ota_install
    from superlamzu.platforms import native_clock
    from superlamzu.sampling import native_plock
    if (b.profile != 'SUPER' or OWNER % 4 or OWNER < native_clock.OFFSET+native_clock.BYTES
            or OWNER+4 > native_plock.CONTROL_OFFSET):
        raise ValueError('mouse bulk OTA requires the SUPER native heap reservation')
    f=_facts(t)
    for ea,raw in f['guards'].items():
        if b.image.get(t.flash_source(ea),len(raw)//2) != bytes.fromhex(raw):
            raise ValueError(f'mouse OTA native owner changed at {ea:#x}')
    image_len=b.alloc('ota_image_len', bytes(4), alignment=4)
    storage=ota_install.install(b,t)
    code=install_worker_image(b)
    digest=ota_digest.install(b,t)
    write=_bound_write(b,t,storage)
    values=(storage['base'],storage['staging'],storage['span'],t.SP,t.RESET,
            f['pid'],f['radio'],f['timer'],f['grtc'],t.RADIO_STATE,
            t.SENSOR_LINK['transport'],t.SENSOR_LINK['wired'],f['radio_irq'],f['timer_irq'],
            storage['prepare']|1,storage['commit']|1,write|1,t.NATIVE_ALLOC|1,digest|1,
            image_len,storage['capacity'],storage['restart']|1,ota_install.minimum_length(b))
    config=b.alloc('ota_mouse_config',struct.pack(f'<{len(values)}I',*values),alignment=4)
    owner=A.state_pointer('r1','r2','r3',target=t)
    if not hasattr(t, 'MODEL_SLUG'):
        _h20_relay(b, t.MOUSE_RELAY, f['ingress'], f['grtc'])
    q = t.MOTION_PRIORITY_FIXTURE
    reply = _queue_reply(b, t, queue=q['qbase'] + 5*q['stride'], send=q['send'],
                         grtc=f['grtc'], busy=f['busy'], offset=OWNER,
                         lookup=A.state_pointer('r2', 'r3', 'r12', target=t))
    b.bl(f['reply_site'], reply, 'qualify OTA handoff on actual RF enqueue')
    cmd=b.code('ota_dispatch',[
        'push {r4,lr}','mov r4,r0',*owner,'bne have',
        # Shared allocation only on ARM. Ordinary GET can report capacity
        # and running checksum without leaving a live session behind.
        'ldrb r0,[r4,#8]','cmp r0,#2','bne scratch',
        *A.call(b.symbols['advanced_state_storage'],target=t),'mov r1,r0','cbz r1,scratch',
        'have:',f'adds r1,#{OWNER}','b run','scratch:', 'sub sp,#8','movs r0,#0','str r0,[sp]',
        'ldrb r0,[r4,#8]','cmp r0,#2','beq oom','mov r1,sp',
        f'ldr r0,={config:#x}','mov r2,r4',*A.call(code['ota_command'],target=t),
        'add sp,#8','pop {r4,pc}','oom:','movs r0,#0','add sp,#8','pop {r4,pc}',
        'run:',f'ldr r0,={config:#x}','mov r2,r4','pop {r4,lr}',
        *A.tail(code['ota_command'],target=t),'.ltorg'])
    hook=b.code('ota_after_reply',[
        'push {r0-r6,lr}',*owner,'beq.w pass',f'ldr r1,[r1,#{OWNER}]','cmp r1,#0','beq.w pass',
        'ldr r0,[r1]', f'cmp r0,#{QUEUING}', 'itt eq', 'moveq r0,#0', 'streq r0,[r1]',
        *_handoff(b,t,config,code['ota_worker']),'pass:',
        'pop {r0-r6,lr}',*A.tail(f['wait'],target=t),'.ltorg'])
    b.bl(f['wait_site'],hook,'service mouse bulk OTA after native configuration reply')
    ingress=_ingress(b,t,f)
    b.ota=dict(storage,command=cmd,config=config,frame=code['ota_frame'],length_address=image_len,
               take=code['ota_take'],worker=code['ota_worker'],wait_site=f['wait_site'],
               queue_reply=reply, reply_site=f['reply_site'],
               native_wait=f['wait'],radio=f['radio'],timer=f['timer'],grtc=f['grtc'],
               ingress=f['ingress'],ingress_guard=ingress,usb_lr=f['usb']+5,
               radio_lrs=[a+5 for a in f['relay']],write=write,hash=digest,owner_offset=OWNER)
    return b.ota


def finalize(b):
    """Record the effective length used for the running APP checksum."""
    ota = b.ota
    length = ((b.output_end + 15) & ~15) - ota['base']
    if not 0 < length <= ota['capacity']:
        raise ValueError('mouse APP extends past its OTA writable prefix')
    address = b.symbols['ota_image_len']
    if any(b.reasons.get(address + i) != 'ota_image_len' or b.changes[address + i] for i in range(4)):
        raise ValueError('invalid OTA length reservation')
    b.changes.update(enumerate(struct.pack('<I', length), address))
    ota['image_len'] = length


def install_pong(b, query, *, session, owner_offset=PONG_SESSION_OFFSET):
    """Adapt PONG's native session and reply queue to the shared H20 worker."""
    from superlamzu.builds.common import assemble
    from superlamzu.delivery import pong_session
    from superlamzu.platforms.thumb import call
    from superlamzu.radio import pong_status_yield as turn
    from superlamzu.sampling.pong_plock import RF_LINK
    from superlamzu.sampling.pong_wired_phase import TRANSPORT, WIRED
    from superlamzu.targets.pong_zero import (
        MOUSE, MOUSE_ALLOC, MOUSE_APP_PID, MOUSE_CONFIG_REPLY, MOUSE_CONFIG_UNLOCK,
        MOUSE_POLICY_SITES, MOUSE_RELAY,
    )
    from superlamzu.sensors.pong_policy import MAILBOX_BUSY, NATIVE_INGRESS
    from superlamzu.updates import ota_install, ota_protocol as wire

    if (getattr(b, 'profile', 'SUPER') != 'SUPER'
            or (b.target.model, b.target.role) != ('PONG_ZERO', 'mouse')
            or owner_offset != PONG_SESSION_OFFSET
            or session.get('bytes', 0) < owner_offset + 4
            or query.get('length_address') != b.symbols.get('ota_image_len')
            or session.get('ensure') not in b.symbols.values()):
        raise ValueError('PONG OTA requires the shared op24 length and native Mouse session')

    digest = ota_digest.install(b, MOUSE)
    storage = ota_install.install_pong_storage(b, query)
    storage['write'] = _bound_write(b, MOUSE, storage)
    owner_lookup = pong_session.lookup('r1')
    code = install_worker_image(b, pong=True)
    values = (
        storage['base'], storage['staging'], storage['span'], *ota_install.P_RAM,
        MOUSE_APP_PID, 0x5302C000, 0x53028000, 0x5F99C770, RF_LINK, TRANSPORT, WIRED,
        44, 40, storage['prepare'] | 1, storage['commit'] | 1, storage['write'] | 1,
        MOUSE_ALLOC | 1,
        digest | 1, query['length_address'], query['limit'], storage['restart'] | 1,
        ota_install.minimum_length(b),
    )
    config = b.alloc('ota_mouse_config', struct.pack(f'<{len(values)}I', *values), alignment=4)
    ensure = session['ensure']
    command = b.code('ota_update_command', [
        'push {r4-r6,lr}', 'mov r4,r0', *owner_lookup, 'bne owner',
        'ldrb r0,[r4,#8]', f'cmp r0,#{wire.ARM}', 'bne scratch',
        *call(ensure, target=MOUSE), 'cbz r0,bad', *owner_lookup, 'beq bad',
        'owner:', f'adds r1,#{owner_offset}',
        f'ldr r0,={config:#x}', 'mov r2,r4', *call(code['ota_command'], target=MOUSE),
        'pop {r4-r6,pc}',
        'scratch:', 'sub sp,#8', 'movs r0,#0', 'str r0,[sp]', 'mov r1,sp',
        f'ldr r0,={config:#x}', 'mov r2,r4', *call(code['ota_command'], target=MOUSE),
        'add sp,#8', 'pop {r4-r6,pc}',
        'bad:', 'movs r0,#0', 'pop {r4-r6,pc}', '.ltorg',
    ])
    reply_site, resume_site = MOUSE_CONFIG_REPLY, MOUSE_CONFIG_UNLOCK
    queue_send, mutex_release = 0x0E084E68, 0x0E07AF90
    for site in (reply_site, resume_site):
        if site not in MOUSE_POLICY_SITES:
            raise ValueError(f'PONG OTA queue handoff site is not registered at {site:#x}')

    queue = turn.QUEUE_BASE + 5 * turn.QUEUE_STRIDE
    handoff_timeout_us = 1_500_000
    _h20_relay(b, MOUSE_RELAY, NATIVE_INGRESS, 0x5F99C770, patch=b.patch)
    q5 = turn.install_q5(b)
    reply = _queue_reply(b, MOUSE, queue=queue, send=queue_send, grtc=0x5F99C770,
                         busy=MAILBOX_BUSY, lookup=pong_session.lookup('r2'), offset=owner_offset,
                         sentinel_ring=True)
    wait = b.code('ota_wait_radio', ['wfe', 'bx lr'])
    resume = b.code('ota_after_config_release', [
        'push {r4-r6,lr}', f'ldr r4,={queue:#x}', 'ldrb r4,[r4,#1]',
        *call(mutex_release, target=MOUSE), 'mov r6,r0',
        *owner_lookup, 'beq done', f'ldr r5,[r1,#{owner_offset}]', 'cbz r5,done',
        'ldr r0,[r5]', f'cmp r0,#{QUEUING}', 'beq cancel', f'cmp r0,#{PENDING}', 'bne done',
        # PONG's native Q5 sender can still be publishing the ENTER reply
        # when the config mutex is released. Let that reply retire before the
        # shared worker takes the radio; abort only when the original link is
        # gone or the bounded handoff window has elapsed.
        'check:', 'ldr r0,=0x5f99c770', 'ldr r0,[r0]', 'ldr r1,[r5,#4]', 'subs r0,r1',
        f'ldr r1,={handoff_timeout_us}', 'cmp r0,r1', 'bhs cancel',
        f'ldr r1,={TRANSPORT:#x}', 'ldrb r0,[r1]', 'cmp r0,#1', 'bne cancel',
        f'ldr r1,={WIRED:#x}', 'ldrb r0,[r1]', 'cbnz r0,cancel',
        f'ldr r1,={RF_LINK:#x}', 'ldrb r0,[r1]', 'cbz r0,cancel',
        'ldrb r0,[r1,#1]', 'cbz r0,cancel',
        f'ldr r1,={queue:#x}', 'ldrb r0,[r1,#1]', 'cmp r0,r4', 'bne cancel',
        'ldrb r0,[r1]', 'cmp r0,r4', 'bne sleep',
        f'ldr r1,={turn.PENDING:#x}', 'ldrb r0,[r1]', 'cmp r0,#5', 'beq sleep',
        f'ldrb r0,[r1,#{turn.ACTIVE - turn.PENDING}]', 'cmp r0,#5', 'beq sleep',
        f'ldrb r0,[r1,#{turn.ACTIVE_KIND - turn.PENDING}]', 'cmp r0,#5', 'beq sleep',
        f'ldrb r0,[r1,#{turn.OUTSTANDING - turn.PENDING}]', 'cmp r0,#5', 'beq sleep',
        f'ldrb r0,[r1,#{turn.ACK_SEEN - turn.PENDING}]', 'cmp r0,#1', 'bne sleep',
        f'ldr r0,={config:#x}', 'mov r1,r5',
        *call(code['ota_worker'], target=MOUSE), 'b done',
        'sleep:', f'bl #{wait:#x}', 'b check',
        'cancel:', 'movs r0,#0', 'str r0,[r5]',
        'done:', 'mov r0,r6', 'pop {r4-r6,pc}', '.ltorg',
    ])
    for site, entry, reason in (
            (reply_site, reply, 'handoff OTA after the native queue accepts its reply'),
            (resume_site, resume, 'run the shared OTA worker after the native config mutex releases')):
        b.patch(site, MOUSE_POLICY_SITES[site], assemble(f'bl #{entry:#x}', site), reason)

    metadata = dict(storage, operation=OP, command=command, config=config,
                    owner_bytes=4,
                    frame=code['ota_frame'], take=code['ota_take'], worker=code['ota_worker'],
                    worker_command=code['ota_command'], hash=digest, owner_offset=owner_offset,
                    pid=MOUSE_APP_PID, length_address=query['length_address'], capacity=query['limit'],
                    transport=TRANSPORT, wired=WIRED, radio=0x5302C000,
                    timer=0x53028000, grtc=0x5F99C770, radio_irq=44, timer_irq=40,
                    restart=storage['restart'], native_write=ota_install.P_NATIVE_DRIVER,
                    queue_reply=reply, reply_site=reply_site,
                    queue_send=queue_send, resume=resume, resume_site=resume_site,
                    wait_radio=wait, handoff_timeout_us=handoff_timeout_us,
                    mutex_release=mutex_release, session_ensure=ensure,
                    session_bytes=session['bytes'], q5=q5)
    return metadata
