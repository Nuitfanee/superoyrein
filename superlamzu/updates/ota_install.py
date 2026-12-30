"""Target-native commit and storage ownership for the paired bulk updater."""
from dataclasses import dataclass
from hashlib import sha256
import struct


H_PRIMARY, H_SECONDARY, H_SPAN, H_STATE = 0x0E067000, 0x0E106000, 0x9F000, 0x0E052000
L_PRIMARY, L_SECONDARY, L_SPAN, L_STATE = 0x15000, 0x92000, 0x7D000, 0x14000
READY, PENDING, COPYING = 0x13572468, 0xA5A55A5A, 0x5AA55AA5
H_PREFIX = 0x48000
P_PRIMARY, P_SPAN = 0x0E067000, H_SPAN
P_SECONDARY, P_STATE = 0x0E106000, H_STATE
P_MINIMUM, P_CAPACITY = 16, 0x2F000  # one MRAM line through the owned APP window
# nRF54H20 CPURAD local SRAM (192 KiB). Initial MSP may equal the exclusive end.
P_RAM = (0x23000000, 0x23030000)
P_NATIVE_DRIVER, P_NATIVE_DEVICE = 0x0E081BD0, 0x0E0854D0
P_RESET = 0x0E06E86C


# CRCs identify the compatible factory ABI, not the mouse or its image.
# These are the vectors, normal boot handoff, selector, copier, state service,
# memory driver, vtables and source/destination partition descriptors.
LM_BOOT_REGIONS = (
    (0, 8, 0xAF99E769), (0x7F4, 124, 0x68DE4F8D), (0x920, 384, 0x0023D505),
    (0xD30, 360, 0x59A954B0), (0x1388, 76, 0xFBBA830B), (0x18DC, 96, 0xEA3B26F3),
    (0x4BA0, 176, 0x591780E2), (0x94E0, 70, 0xEECA56B7), (0xC238, 36, 0x9E57F4CC),
    (0xD716, 74, 0xFA04FD6A), (0xD9C4, 12, 0x74C4C3DC), (0xE304, 28, 0x83CB9A04),
    (0xE41C, 68, 0x945ED84E),
)


@dataclass(frozen=True)
class H20Storage:
    primary: int
    secondary: int
    span: int
    state: int
    prefix: int
    app_base: int = 0x0E000000
    app_limit: int = 0x0E200000

    def validate(self):
        windows = ((self.primary, self.span), (self.secondary, self.span), (self.state, 32))
        for start, length in windows:
            if (start & 15 or length & 15 or not
                    self.app_base <= start < start + length <= self.app_limit):
                raise ValueError('OTA storage is outside its aligned APP/MRAM window')
        ordered = sorted(windows)
        if any(a+n > b for (a, n), (b, _) in zip(ordered, ordered[1:])):
            raise ValueError('H20 OTA storage windows overlap')
        if not 0 < self.prefix <= self.span or self.prefix & 15:
            raise ValueError('H20 OTA APP capacity exceeds the aligned slot')


def geometry(model):
    if model == 'THORN_V2':
        return H_PRIMARY, H_SECONDARY, H_SPAN
    if model == 'PONG_ZERO':
        return P_PRIMARY, P_SECONDARY, P_SPAN
    if model in ('MAYA_X_V2', 'MAYA_S_V2'):
        return L_PRIMARY, L_SECONDARY, L_SPAN
    raise ValueError(f'unknown OTA mouse model: {model}')


def state_address(model):
    return H_STATE if geometry(model)[0] in (H_PRIMARY, P_PRIMARY) else L_STATE


def pong_geometry():
    """PONG H20 slot addresses and writable APP prefix."""
    return H20Storage(P_PRIMARY, P_SECONDARY, P_SPAN, P_STATE, P_CAPACITY)


def _guard(builder, address, length, expected):
    if sha256(builder.image.get(address, length)).hexdigest() != expected:
        raise ValueError(f'OTA factory service preimage mismatch at {address:#x}')


def _thread_and_size(span):
    # IPSR, PRIMASK, BASEPRI and FAULTMASK. Native RRAM serialization needs
    # its ordinary preemptible thread context.
    return [f'ldr r1,={span:#x}', 'cmp r0,r1', 'bne.w bad',
            '.hword 0xf3ef,0x8105', '.hword 0xf3ef,0x8210', 'orrs r1,r2',
            '.hword 0xf3ef,0x8211', 'orrs r1,r2', '.hword 0xf3ef,0x8213',
            'orrs r1,r2', 'bne.w bad']


def minimum_length(builder):
    """The universal installer needs one aligned line containing MSP and Reset."""
    if getattr(getattr(builder, 'target', None), 'model', None) == 'PONG_ZERO':
        return P_MINIMUM
    return (builder.image.end - builder.image.base + 15) & ~15


def check_target_length(builder, register, capacity, failure='bad'):
    return [f'tst {register},#15', f'bne.w {failure}',
            f'ldr r12,={minimum_length(builder):#x}', f'cmp {register},r12', f'blo.w {failure}',
            f'ldr r12,={capacity:#x}', f'cmp {register},r12', f'bhi.w {failure}']


def install_crc32(b):
    """Emit CRC32(r0=address, r1=nonzero byte count)."""
    table = []
    for i in range(16):
        word = i
        for _ in range(4):
            word = (word >> 1) ^ (0xedb88320 if word & 1 else 0)
        table.append(word)
    addr = b.alloc('ota_boot_crc_table', struct.pack('<16I', *table), alignment=4)
    return b.code('ota_boot_crc', [
        'push {r4,r5}', f'ldr r4,={addr:#x}', 'movs r2,#0', 'mvns r2,r2',
        'next:', 'ldrb r3,[r0],#1', 'eors r2,r3',
        *(['and r5,r2,#15', 'ldr r5,[r4,r5,lsl #2]', 'eor r2,r5,r2,lsr #4'] * 2),
        'subs r1,#1', 'bne next', 'mvns r0,r2', 'pop {r4,r5}', 'bx lr', '.ltorg'])


def _direct_ready(state):
    # Until READY is cleared, even a torn pre-commit still boots the primary.
    return [
        f'ldr r4,={state:#x}', 'ldr r1,[r4]', f'ldr r2,={READY:#x}',
        'cmp r1,r2', 'bne.w bad', 'ldr r1,[r4,#8]', 'cmp r1,#0', 'beq ready',
        f'ldr r2,={COPYING:#x}', 'bics r1,r2', 'bne.w bad',
        'ldr r1,[r4,#4]', f'ldr r2,={PENDING:#x}', 'cmp r1,r2', 'bne.w bad',
        'ready:']


def _lm(b, t):
    x = t.mouse_address
    s = t.MODEL_SLUG == 'MAYA_S_V2'
    _guard(b, x(0x21440), 0xC0,
           '98bc8d744a4341500c75bce58d2dd33d7af5147f88b91cc58619b9005c72fd5d' if s else
           'c705428877e4a88f1b040ce41945ad205507d729ede92b5e549409d5783add6e')
    _guard(b, x(0x20F40), 0x50,
           '06b96bee12f8d171b70c6199734e3a49e573507b85a771c5603b6e787656c055' if s else
           '7ee9c9ee694e1c68cac59888ddda53a7388518826a5c1884caab82c5ace3daf7')
    crc = install_crc32(b)
    table = b.alloc('ota_native_copy_abi', b''.join(struct.pack('<III', *entry)
                                                    for entry in LM_BOOT_REGIONS), alignment=4)
    prepare = b.code('ota_native_ready', [
        'push {r4-r6,lr}', *_thread_and_size(L_SPAN),
        f'ldr r1,={x(0x2000E51E):#x}', 'ldrb r1,[r1]', 'cmp r1,#0', 'bne.w bad',
        *_direct_ready(L_STATE),
        f'ldr r4,={table:#x}', f'movs r6,#{len(LM_BOOT_REGIONS)}',
        'region:', 'ldmia r4!,{r0,r1,r5}', f'bl #{crc:#x}', 'cmp r0,r5', 'bne.w bad',
        'subs r6,#1', 'bne region',
        f'ldr r0,={x(0x35A40):#x}', f'bl #{x(0x34754):#x}',
        'cmp r0,#1', 'bne.w bad', 'movs r0,#0', 'pop {r4-r6,pc}',
        'bad:', 'movs r0,#1', 'pop {r4-r6,pc}', '.ltorg'])
    commit = b.code('ota_native_commit', [
        'push {r4,lr}', 'sub sp,#16', *check_target_length(b, 'r1', L_SPAN, 'fail'),
        f'bl #{prepare:#x}', 'cmp r0,#0', 'bne.w fail',
        f'ldr r4,={L_STATE:#x}', 'movs r0,#1', f'bl #{x(0x21440):#x}',
        'cmp r0,#1', 'bne.w fail', 'dsb sy', 'ldr r0,[r4]', f'ldr r1,={READY:#x}',
        'cmp r0,r1', 'bne.w fail', 'ldr r0,[r4,#4]', f'ldr r1,={PENDING:#x}',
        'cmp r0,r1', 'bne.w fail', 'ldr r0,[r4,#8]', f'ldr r1,={COPYING:#x}',
        'cmp r0,r1', 'beq native_commit',
        # The original service still clears a nonzero READY when COPYING
        # has already been stored. Read it back first to make that last
        # native write safe at any byte boundary.
        'ldmia r4,{r0-r3}', f'ldr r2,={COPYING:#x}', 'strd r0,r1,[sp]', 'strd r2,r3,[sp,#8]',
        f'ldr r0,={x(0x35A40):#x}', 'mov r1,r4', 'mov r2,sp', 'movs r3,#16',
        f'bl #{x(0x33898):#x}', 'cmp r0,#0', 'bne.w fail', 'dsb sy',
        'ldmia r4,{r0-r3}', 'ldr r12,[sp]', 'cmp r0,r12', 'bne.w fail',
        'ldr r12,[sp,#4]', 'cmp r1,r12', 'bne.w fail',
        'ldr r12,[sp,#8]', 'cmp r2,r12', 'bne.w fail',
        'ldr r12,[sp,#12]', 'cmp r3,r12', 'bne.w fail',
        'native_commit:',
        'movs r0,#2', f'bl #{x(0x21440):#x}', 'cmp r0,#1', 'bne.w fail',
        'dsb sy', 'ldr r0,[r4]', 'cmp r0,#0', 'bne.w fail', 'ldr r0,[r4,#4]',
        f'ldr r1,={PENDING:#x}', 'cmp r0,r1', 'bne.w fail', 'ldr r0,[r4,#8]',
        f'ldr r1,={COPYING:#x}', 'cmp r0,r1', 'bne.w fail',
        'movs r0,#0', 'add sp,#16', 'pop {r4,pc}',
        'fail:', 'movs r0,#1', 'add sp,#16', 'pop {r4,pc}', '.ltorg'])
    restart = b.code('ota_native_restart', [
        f'ldr r1,={x(0x2007FBE0):#x}', 'movs r0,#0', 'str r0,[r1]', 'dsb sy',
        f'b.w #{x(0x20F40):#x}', '.ltorg'])
    return dict(prepare=prepare, commit=commit, restart=restart, capacity=L_SPAN,
                boot_regions=LM_BOOT_REGIONS, copy_page=4096)


def _thorn(b, t):
    _guard(b, t.STORAGE_WRITE, 22,
           'ac571980745df7495a404c775d0ddef6a4c81edf228ec7f568e9d8c30524450a')
    _guard(b, t.STORAGE_DRIVER, len(t.STORAGE_DRIVER_BYTES), sha256(t.STORAGE_DRIVER_BYTES).hexdigest())
    _guard(b, 0x0E0877E0, 26,
           '0d5c4b465e140f90dbb75f744244d741b359fc0816fd7970d6c7c850c7dd38ae')
    _guard(b, 0x0E0725C0, 36,
           'e8360d84ce72d8af5f3d24df6e5f2bfaecc715a9328b1f1898ccb9f3bfcf9edb')
    slots = H20Storage(H_PRIMARY, H_SECONDARY, H_SPAN, H_STATE, H_PREFIX)
    return _h20_direct(b, slots, write=t.STORAGE_WRITE, restart=0x0E0725C0)


def install_pong_storage(b, query):
    """Stage directly in the OEM secondary and publish through the H20 driver."""
    from superlamzu.config import pong_settings
    from superlamzu.targets.pong_zero import FACTORY_DATA_RANGES, MRAM_BASE, MOUSE

    if (b.extension_range is None
            or (b.target.model, b.target.role) != (MOUSE.model, MOUSE.role)
            or query.get('base') != P_PRIMARY or b.image.base != P_PRIMARY
            or query.get('length_address') != b.symbols.get('ota_image_len')
            or query.get('limit') != b.extension_range[1] - P_PRIMARY):
        raise ValueError('PONG OTA installer and op24 image geometry disagree')

    slots = pong_geometry()
    if query['limit'] != slots.prefix:
        raise ValueError('PONG OTA capacity differs from the registered Mouse APP tail')
    owners = tuple((MRAM_BASE + lo, MRAM_BASE + hi) for lo, hi in FACTORY_DATA_RANGES[MOUSE.role])
    for start, size in ((slots.primary, slots.span), (slots.secondary, slots.span),
                        (slots.state, 32)):
        if any(start < high and low < start + size for low, high in owners):
            raise ValueError('PONG OTA storage overlaps a known Mouse factory owner')
    for start, size in ((slots.secondary, slots.span), (slots.state, 32)):
        b.check_mram_record(start - MRAM_BASE, size)

    for address, expected in pong_settings._DRIVER_GUARDS.items():
        if b.image.get(address, len(expected)) != expected:
            raise ValueError(f'PONG OTA native write preimage mismatch at {address:#x}')
    if b.image.get(P_RESET, 28) != bytes.fromhex(
            'bff34f8f0549064bca6802f4e0621343cb60bff34f8f00bffde700bf'):
        raise ValueError(f'PONG OTA reset preimage mismatch at {P_RESET:#x}')
    if b.image.get(MOUSE.BASE, 8) != MOUSE.SP.to_bytes(4, 'little') + MOUSE.RESET.to_bytes(4, 'little'):
        raise ValueError('PONG OTA factory vectors changed')

    write = b.code('ota_pong_native_write', [
        'mov r3,r2', 'mov r2,r1', 'mov r1,r0', f'ldr r0,={P_NATIVE_DEVICE:#x}',
        f'b.w #{P_NATIVE_DRIVER:#x}', '.ltorg',
    ])
    return _h20_direct(b, slots, write=write, restart=P_RESET)


def _h20_direct(b, slots, *, write, restart):
    """The worker writes the APP in place; B4 publishes only the copy request."""
    slots.validate()
    if b.image.base != slots.primary or not 0 < b.image.end - b.image.base <= slots.prefix:
        raise ValueError('factory APP does not fit the H20 installation window')
    prepare = b.code('ota_native_ready', [
        'push {r4,lr}', *_thread_and_size(slots.span), *_direct_ready(slots.state),
        'movs r0,#0', 'pop {r4,pc}', 'bad:', 'movs r0,#1', 'pop {r4,pc}', '.ltorg'])
    put = _h20_copy(b, write, _h20_match(b))
    publish = _h20_publish(b, slots.state, put)
    commit = b.code('ota_native_commit', [
        'push {r4,lr}', *check_target_length(b, 'r1', slots.prefix),
        f'bl #{prepare:#x}', 'cbnz r0,bad',
        # Verify the complete copy request before clearing READY.
        f'ldr r0,={READY:#x}', f'ldr r1,={COPYING:#x}', f'bl #{publish:#x}', 'cbnz r0,bad',
        'movs r0,#0', f'ldr r1,={COPYING:#x}', f'bl #{publish:#x}',
        'dsb sy', 'pop {r4,pc}', 'bad:', 'movs r0,#1', 'pop {r4,pc}', '.ltorg'])
    return dict(base=slots.primary, staging=slots.secondary, span=slots.span,
                native_state=slots.state, capacity=slots.prefix, write_native=write,
                prepare=prepare, commit=commit, restart=restart)


def _h20_match(b):
    return b.code('ota_words_equal', [
        'next:', 'ldr r3,[r0],#4', 'ldr r12,[r1],#4', 'cmp r3,r12', 'bne bad',
        'subs r2,#4', 'bne next', 'movs r0,#0', 'bx lr', 'bad:', 'movs r0,#1', 'bx lr'])


def _h20_copy(b, write_native, match):
    return b.code('ota_mram_copy', [
        'push {r4-r8,lr}', 'mov r4,r0', 'mov r5,r1', 'mov r6,r2',
        'next:', 'cmp.w r6,#0x800', 'ite hi', 'movhi.w r7,#0x800', 'movls r7,r6',
        'mov r0,r4', 'mov r1,r5', 'mov r2,r7', f'bl #{match:#x}', 'cmp r0,#0', 'beq.w done',
        'sub.w r0,r4,#0x0e000000', 'mov r1,r5', 'mov r2,r7', f'bl #{write_native:#x}',
        'cmp r0,#0', 'bne.w out', 'dsb sy', 'mov r0,r4', 'mov r1,r5', 'mov r2,r7',
        f'bl #{match:#x}', 'cmp r0,#0', 'bne.w out',
        'done:', 'adds r4,r7', 'adds r5,r7', 'subs r6,r7', 'bne.w next',
        'movs r0,#0', 'out:', 'pop {r4-r8,pc}', '.ltorg'])


def _h20_publish(b, state, put):
    return b.code('ota_h20_publish_state', [
        'push {r4-r6,lr}', 'sub sp,#16', 'mov r4,r0', 'mov r5,r1', f'ldr r6,={state:#x}',
        'ldr r0,[r6,#12]', 'str r0,[sp,#12]', 'str r4,[sp]', f'ldr r0,={PENDING:#x}',
        'str r0,[sp,#4]', 'str r5,[sp,#8]', 'mov r0,r6', 'mov r1,sp', 'movs r2,#16',
        f'bl #{put:#x}', 'add sp,#16', 'pop {r4-r6,pc}', '.ltorg'])


def install(builder, target):
    model = getattr(target, 'MODEL_SLUG', 'THORN_V2')
    primary, secondary, span = geometry(model)
    if (target.BASE, target.APP_EXTENSION[1]) != (primary, secondary):
        raise ValueError(f'{model} native installer and APP geometry disagree')
    if model == 'THORN_V2':
        return _thorn(builder, target)
    return dict(_lm(builder, target), base=primary, staging=secondary, span=span,
                native_state=state_address(model))
