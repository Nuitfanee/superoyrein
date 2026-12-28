"""Receiver-local custom5: ordered requests, native generation and durable defaults."""
import struct

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p


def _transfer(address, link=False):
    return [f'ldr ip,={address|1:#x}', 'blx ip' if link else 'bx ip']


def selection_checks(code, call, *, spec):
    """Build the shared search-pair reader and five-channel validator."""
    search = code('search', [
        f'ldr r2,={spec["mode"]:#x}', 'ldrb r2,[r2]', f'cmp r2,#{spec["modes"]-1}',
        'bhi unknown', f'ldr r3,={spec["search"]:#x}', 'add.w r3,r3,r2,lsl #1',
        'ldrb r1,[r3]', 'ldrb r2,[r3,#1]', 'subs r0,r1,#2','cmp r0,#78','bhi unknown',
        'subs r0,r2,#2','cmp r0,#78','bls done',
        'unknown:','movs r1,#0','movs r2,#0','done:','bx lr'])
    # A record (0) may contain stock, ordinary offsets, or the exact fixed table.
    # Literal SET (1) accepts ordinary offsets; decoded SET and generation (2) accept both tables.
    fixed = p.HOP_PRESET_TABLE
    fixed_word = int.from_bytes(fixed[:4], 'little')
    validate = code('validate', [
        'push {r3-r7,lr}', 'mov r4,r0','mov r7,r1','cbz r1,intrinsic', *call(search),
        'cbz r1,unknown', 'mov r5,r1','mov r6,r2','cmp r7,#2','bne ordinary','b table',
        'intrinsic:','ldr r0,[r4]','ldrb r1,[r4,#4]','orrs r0,r1','beq good',
        'movs r5,#255','mov r6,r5','movs r7,#2',
        'table:','ldr r0,[r4]',f'ldr r1,={fixed_word:#x}','cmp r0,r1','bne ordinary',
        'ldrb r0,[r4,#4]',f'cmp r0,#{fixed[4]}','beq start','ordinary:','movs r7,#0',
        'start:','movs r3,#0', 'slot:', 'ldrb r2,[r4,r3]','cbnz r7,guard',
        f'subs r0,r2,#{p.HOP_MIN}', f'cmp r0,#{p.HOP_MAX-p.HOP_MIN}',
        'bhi bounds','guard:','subs r0,r2,r5','adds r0,#2','cmp r0,#4','bls collision',
        'subs r0,r2,r6','adds r0,#2','cmp r0,#4','bls collision','mov r1,r3',
        'prior:','cbz r1,next','subs r1,#1','ldrb r0,[r4,r1]','cmp r0,r2',
        'beq duplicate','b prior','next:','adds r3,#1','cmp r3,#5','bne slot',
        'good:','movs r0,#0','b out','collision:','movs r0,#2','b out','unknown:','movs r0,#3',
        'b out','bounds:','movs r0,#4','b out','duplicate:','movs r0,#5','out:','pop {r3-r7,pc}'])
    return search, validate


def install(b, spec, mapping):
    thorn = spec['family'] == 1
    if thorn:
        from superlamzu.radio import receiver_hop_nv_h20 as nv
    else:
        from MAYA_X_V2 import receiver_hop_nv as nv
    for site, data in {**spec['guards'], nv.BOOT_CALL: nv.BOOT_PREIMAGE}.items():
        if b.image.get(mapping(site), len(data)) != data:
            raise ValueError(f'native receiver hop-table preimage changed at {site:#x}')
    rows = []
    for i in range(5):
        raw = b.image.get(mapping(spec['bands'])+i*spec['stride'], spec['stride'])
        if not 1 <= raw[0] < spec['stride']:
            raise ValueError('invalid native channel row length')
        rows.append(tuple(raw[1:1+raw[0]]))
    if tuple(rows) != p.HOP_ROWS[p.HOP_FAMILIES[spec['family']]]:
        raise ValueError('native stock hop rows differ from the protocol baseline')
    first, saved, status = spec['first'], spec['saved'], spec['status']
    step = spec['state_stride']
    state = [base+i*step for base in (first,saved) for i in range(5)] + [status]
    if len(set(state)) != len(state) or any(
            struct.pack('<I', address) in b.image.data for address in state):
        raise ValueError('receiver hop-table padding overlaps a native or extension owner')
    # H20 puts these helpers in one Flash pool. LM20 also has small executable
    # allocations in the native SRAM copy, so its calls must support both banks.
    def call(entry):
        return [f'bl #{entry:#x}'] if thorn else _transfer(entry, True)

    def code(name, lines):
        return b.code('receiver_custom5_'+name, [*lines, '.ltorg'])

    def copier(read):
        src, dst = ('r1','r0') if read else ('r0','r1')
        return code('gather' if read else 'scatter', [
            'movs r2,#5', 'byte:', f'ldrb r3,[{src}],#{step if read else 1}',
            f'strb r3,[{dst}],#{1 if read else step}', 'subs r2,#1','bne byte','bx lr'])

    if step == 1:
        gather = scatter = code('copy', ['movs r2,#5',f'b.w #{nv.NATIVE_COPY:#x}'])
    else:
        gather, scatter = copier(True), copier(False)
    search, validate = selection_checks(code, call, spec=spec)
    fixed = p.HOP_PRESET_TABLE
    fixed_word = int.from_bytes(fixed[:4], 'little')
    # Strip the historical tag only after checking the sealed channel record.
    link = getattr(b, 'h20_relock' if thorn else 'lm20_relock', None)
    validator = validate
    if link:
        validator = code('record_fields', [
            'push {r4-r6,lr}', 'mov r4,r0', 'ldrb r5,[r4]', 'and r6,r5,#127',
            'strb r6,[r4]', *call(validate), 'strb r5,[r4]', 'pop {r4-r6,pc}'])
    load, save = nv.install(b, spec, validate=validator)

    def publish(base):
        if step == 1:
            return [f'ldr r0,={base:#x}','mov r1,sp',*call(scatter)]
        return ['mov r0,sp',f'ldr r1,={base:#x}',*call(scatter)]

    prepare, untag = [], []
    select_link = None
    if link:
        select_link = link['auto']
        untag = ['ldrb r0,[sp]', 'and r0,r0,#127', 'strb r0,[sp]']
        if thorn:
            from . import sync_peer
            b.sync_peer = sync_peer.install_receiver(b, link)
            prepare += sync_peer.arm(b.sync_peer['base'])
        else:
            from . import lm20_slot_receiver
            prepare += lm20_slot_receiver.install_peer(b, link)

    # Native settings initialization runs in the boot thread before RF startup.
    # Flash never enters the generator or GET, even on the first connection.
    boot = code('boot', [
        'push {r4,lr}', *call(nv.BOOT_CALLEE), 'mov r4,r0','sub sp,#8','mov r0,sp',
        *call(load), *untag, *publish(saved), *publish(first), *prepare,
        'add sp,#8','mov r0,r4','pop {r4,pc}'])
    b.bl(nv.BOOT_CALL, boot, 'restore receiver custom5 after native settings initialization')

    native_head = (['push.w {r0,r1,r2,r4-r11,lr}','movs r2,#0','mov r6,r2'] if thorn
                   else ['movs r2,#0','push.w {r4-r11,lr}','mov r6,r2'])
    native = code('native', native_head + _transfer(spec['entry']+8))
    lock = ['.hword 0xf3ef,0x8710','cpsid i']  # r7 = caller's PRIMASK
    unlock = ['.hword 0xf387,0x8810']
    gen = code('generator', [
        'push {r0-r7,lr}','sub sp,#12', *lock, 'mov r0,sp', f'ldr r1,={first:#x}',
        *call(gather), f'ldr r5,={status:#x}','movs r0,#32','strb r0,[r5]',*unlock,
        'add r3,sp,#12','ldm r3,{r0-r3}',*call(native),'mov r6,r0',*lock,
        'ldrb.w r0,[sp]','cbz r0,finish','mov r0,sp','movs r1,#2',*call(validate),
        'cbnz r0,finish', f'ldr r1,={spec["table"]:#x}', 'ldr r0,[sp]','str r0,[r1]',
        'ldrb.w r0,[sp,#4]','strb r0,[r1,#4]','movs r0,#16',
        'finish:','strb r0,[r5]',*unlock,'mov r0,r6','add sp,#28','pop {r4-r7,pc}'])
    b.edit(spec['entry'], assemble(['ldr.w pc,[pc,#0]',f'.word {gen|1:#x}'],spec['entry']),
           'apply validated ordered channels after native generation')

    # H20's enclosing fine-SOF/op17 router has already checked both selectors.
    selectors = [] if thorn else [
        'ldrb r3,[r4,#2]','cmp r3,#0','bne invalid','ldrb r3,[r4,#6]','cmp r3,#0','bne invalid']
    # The five input bytes are a selector, not radio channels. Translate once
    # at ingress. All status and radio consumers then see the same actual table.
    selector = p.HOP_PRESET_SELECTOR
    selector_word = int.from_bytes(selector[:4], 'little')
    from superlamzu.config.product_version import reply_lines
    router = code('command', [
        'push {r4-r7,lr}', 'sub sp,#12','mov r4,r0','movs r7,#0',
        *selectors,
        'ldrb r3,[r4,#7]', f'cmp r3,#{p.PRODUCT_VERSION}', 'bne channels',
        'ldrb r3,[r4,#5]', f'cmp r3,#{p.GET}', 'bne invalid',
        'ldrb r3,[r4,#3]', 'cmp r3,#2', 'bne invalid', *reply_lines(), 'b done', 'channels:',
        'ldrb r3,[r4,#5]',f'cmp r3,#{p.GET}','bne set_cmd','ldrb r3,[r4,#3]',
        'cmp r3,#2','beq reply','b invalid','set_cmd:',f'cmp r3,#{p.SET}','bne invalid',
        'ldrb r3,[r4,#3]','ldrb r6,[r4,#8]','cmp r6,#1','bhi invalid',
        'beq custom','cmp r3,#3','bne invalid','movs r0,#0',
        'str r0,[sp]','strb.w r0,[sp,#4]','b accept','custom:','cmp r3,#8','bne invalid',
        'ldr r2,[r4,#9]','ldrb r3,[r4,#13]','movs r1,#1',
        f'ldr r0,={selector_word:#x}','cmp r2,r0','bne decoded',f'cmp r3,#{selector[4]}','bne decoded',
        f'ldr r2,={fixed_word:#x}',f'movs r3,#{fixed[4]}','movs r1,#2',
        'decoded:','str r2,[sp]','strb.w r3,[sp,#4]','mov r0,sp',*call(validate),
        'mov r7,r0','cbnz r0,reply','accept:', 'mov r0,sp',*call(save),'mov r7,r0','cbnz r0,reply',
        *lock, *publish(saved), *publish(first),
        *unlock,'movs r7,#0','b reply','invalid:','movs r0,#0xa2','strb r0,[r4]','b done',
        'reply:','strb r7,[r4,#12]', f'movs r0,#{p.CUSTOM5_VERSION}','strb r0,[r4,#8]',
        f'movs r0,#{spec["family"]}','strb r0,[r4,#9]',*lock,
        'add r0,r4,#13',f'ldr r1,={first:#x}',*call(gather),'ldrb r0,[r4,#13]',
        'cmp r0,#0','it ne','movne r0,#1','strb r0,[r4,#10]',
        'add r0,r4,#26',f'ldr r1,={saved:#x}',*call(gather), f'ldr r0,={status:#x}',
        'ldrb r0,[r0]','strb r0,[r4,#11]','movs r2,#0','movs r3,#0','cmp r0,#32',
        'beq active',f'ldr r1,={spec["table"]:#x}','ldr r2,[r1]','ldrb r3,[r1,#4]',
        'active:','str r2,[r4,#18]','strb r3,[r4,#22]',*call(search),
        'strb r1,[r4,#23]','strb r2,[r4,#24]',f'ldr r1,={spec["mode"]:#x}',
        'ldrb r1,[r1]','strb r1,[r4,#25]',*unlock, f'movs r0,#{p.HOP_STATUS_BYTES}',
        'strb r0,[r4,#3]','done:','add sp,#12','pop {r4-r7,pc}'])
    b.custom5 = dict(entry=gen, native=native, command=router, boot=boot, boot_call=nv.BOOT_CALL,
                     saved=saved, select_link=select_link,
                     load=load, save=save, rows=rows, state=state, operation=p.CUSTOM5,
                     version=p.CUSTOM5_VERSION, family=spec['family'], persistence='save-on-set',
                     test_table_mhz=[p.HOP_BASE_MHZ+offset for offset in fixed], test_table_persistence='save-on-set',
                     mode='next native channel generation; no live switch')
    return router
