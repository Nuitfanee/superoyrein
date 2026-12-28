"""Apply an ordered PONG CPURAD selection at native hop-table generation."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.targets.pong_zero import RECEIVER_CHANNEL_SITES as SITES, RECEIVER_CPURAD

from . import pong_receiver_hop_nv as nv, pong_receiver_native as native_rx
from .pong_receiver_queues import guard_padding, lock, unlock
from .receiver_channels import selection_checks

GENERATOR, BANDS, BAND_STRIDE = 0x0E0C4A40, 0x0E0C6A35, 11
MODE, SEARCH, TABLE = 0x230062FA, 0x23003B50, 0x23008636
SEED, SEED_SHADOW = 0x230062E8, 0x23003680
AD, AD_READY, AD_DMA = 0x0E0C57EA, 0x0E0C583C, native_rx.RADIO_STATE + 0x89
ROTATE, ROTATION_INDEX = 0x0E0C4F04, 0x230074FA
FAMILY, SEARCH_MODES = 2, 4
_PADS = tuple(native_rx.RADIO_QUEUE1 + queue * 640 + pad for queue in (-1, 0, 1) for pad in (6, 7))
PENDING, ORIGIN = _PADS[:5], _PADS[5]
GENERATING, INTERRUPTED, CUSTOM = 0x20, 0x21, 0x10
SNAPSHOT_BYTES = 14
ram = native_rx.receiver_runtime
_GUARDS = {
    **SITES,
    GENERATOR + 8: bytes.fromhex("4b4bdff830919f7bdff82cc185b00ceb4703d9f80000dff824810393"),
    0x0E0C4B6C: bytes.fromhex("3e2d8cbf3e3dc5f13e05b4e7ec620023e8620023503b0023193b00233686002380360023"),
    AD: bytes.fromhex("fff729f9ad232a4aa372ab7b"),
    ROTATE: bytes.fromhex("38b5504c94f889114b1e072b"),
    0x0E0C4D50: bytes.fromhex("054bd3f80c2722f00042c3f8"),
    0x0E0C6A6C: bytes.fromhex("021e3250021e3250030209040000"),
    native_rx.RADIO_QUEUE_INIT: bytes.fromhex(
        "4ff420734ff480715843054b195041f61911c2180c30184491809060704700bfc8640023"),
    0x0E0C5F00: bytes.fromhex("2de9f0410646104631b31ab34ff42078"),
    native_rx.ACK_RETIRE: bytes.fromhex("30b54ff420740c49"),
}


def native_guards(image):
    native_rx.guard(image, _GUARDS, "channel generation")
    guard_padding(image, _PADS, "hop selection")
    rows = []
    for i in range(5):
        row = image.get(BANDS + i * BAND_STRIDE, BAND_STRIDE)
        if not 1 <= row[0] < BAND_STRIDE:
            raise ValueError("invalid native PONG channel row length")
        rows.append(list(row[1:row[0] + 1]))
    if tuple(map(tuple, rows)) != p.HOP_ROWS[p.HOP_FAMILIES[FAMILY]]:
        raise ValueError("PONG native five-slot bands differ from the selection family")
    return rows


def hook_bytes(metadata):
    return assemble(["ldr.w pc,[pc,#0]", f".word {metadata['entry'] | 1:#x}"], ram(GENERATOR))


def _call(entry):
    return [f"bl #{entry:#x}"]


def _pending(reg, *, store=False):
    return [insn for offset, location in enumerate(PENDING)
            for insn in (f"ldr r1,={location:#x}",
                         f"ldrb r2,[{reg},#{offset}]" if store else "ldrb r2,[r1]",
                         "strb r2,[r1]" if store else f"strb r2,[{reg},#{offset}]")]


def _table(src, dest, offset=0):
    return [insn for i in range(5)
            for insn in (f"ldrb r2,[{src},#{i}]", f"strb r2,[{dest},#{i + offset}]")]


def _decode_custom(code):
    selector, preset = p.HOP_PRESET_SELECTOR, p.HOP_PRESET_TABLE
    selector_word, preset_word = (int.from_bytes(value[:4], "little") for value in (selector, preset))
    return code("decode", [
        *_table("r1", "r0"), "ldr r2,[r0]", "ldrb r3,[r0,#4]", f"ldr r1,={selector_word:#x}",
        "cmp r2,r1", "bne literal", f"cmp r3,#{selector[4]}", "bne literal",
        f"ldr r2,={preset_word:#x}", f"movs r3,#{preset[4]}", "str r2,[r0]", "strb r3,[r0,#4]",
        "movs r1,#2", "bx lr", "literal:", "movs r1,#1", "bx lr",
    ])


def _untag(reg):
    return [f"ldrb r0,[{reg}]", "and r0,#127", f"strb r0,[{reg}]"]


def _select(code, decode, validate):
    return code("select", [
        "push {r4-r7,lr}", "sub sp,#12", "mov r4,r0", "cmp r1,#0", "beq stock",
        "cmp r1,#1", "bne invalid", "cmp r4,#0", "beq invalid",
        "mov r0,sp", "mov r1,r4", *_call(decode),
        *lock(7), "mov r0,sp", *_call(validate), "cbnz r0,unlock", "b publish",
        "stock:", "movs r0,#0", "str r0,[sp]", "strb.w r0,[sp,#4]", *lock(7),
        "publish:", *_pending("sp", store=True),
        "unlock:", unlock(7), "b out",
        "invalid:", "movs r0,#255", "out:", "add sp,#12", "pop {r4-r7,pc}",
    ])


def _snapshot(code, search):
    return code("snapshot", [
        "push {r4-r6,lr}", "mov r4,r0", *lock(6), *_pending("r4"), *_untag("r4"),
        f"ldr r1,={ORIGIN:#x}", "ldrb r2,[r1]", f"cmp r2,#{GENERATING}",
        "blo active", f"movs r2,#{GENERATING}", "strb r2,[r4,#5]", "movs r2,#0",
        *(f"strb r2,[r4,#{i}]" for i in range(6, 11)), "b info",
        "active:", "strb r2,[r4,#5]", f"ldr r1,={TABLE:#x}", *_table("r1", "r4", 6),
        "info:", *_call(search), "strb r1,[r4,#11]", "strb r2,[r4,#12]",
        f"ldr r1,={MODE:#x}", "ldrb r2,[r1]", "strb r2,[r4,#13]",
        unlock(6), "movs r0,#0", "pop {r4-r6,pc}",
    ])


def _generate(code, native, search, validate):
    # Own only the two bounded publications, not the native PRNG/retry loop.
    # An overlapping native generation invalidates the custom publication.
    return code("generate", [
        "push.w {r0-r7,lr}", "sub sp,#12", f"ldr r4,={ORIGIN:#x}",
        *lock(7), "ldrb r0,[r4]", f"cmp r0,#{GENERATING}", "bhs nested",
        f"movs r0,#{GENERATING}", "strb r0,[r4]", *_pending("sp"), *_untag("sp"),
        *_call(search), "strb.w r1,[sp,#6]", "strb.w r2,[sp,#7]",
        f"ldr r1,={MODE:#x}", "ldrb r2,[r1]", "strb.w r2,[sp,#5]",
        unlock(7), "add r3,sp,#12", "ldm r3,{r0-r3}", *_call(native), "mov r6,r0",
        *lock(7), "movs r0,#0", "ldrb r1,[r4]", f"cmp r1,#{GENERATING}", "bne finish",
        "ldrb.w r1,[sp]", "cbz r1,finish",
        f"ldr r1,={MODE:#x}", "ldrb r1,[r1]", "ldrb.w r2,[sp,#5]", "cmp r1,r2", "bne finish",
        *_call(search), "ldrb.w r0,[sp,#6]", "cmp r0,r1", "bne changed",
        "ldrb.w r0,[sp,#7]", "cmp r0,r2", "bne changed",
        "mov r0,sp", "movs r1,#2", *_call(validate), "cbnz r0,finish",
        f"ldr r1,={TABLE:#x}", "mov r3,sp", *_table("r3", "r1"), f"movs r0,#{CUSTOM}", "b finish",
        "changed:", "movs r0,#0", "finish:", "strb r0,[r4]", unlock(7),
        "mov r0,r6", "add sp,#28", "pop {r4-r7,pc}",
        "nested:", f"movs r0,#{INTERRUPTED}", "strb r0,[r4]", unlock(7), "add sp,#12",
        "pop.w {r0-r7,lr}", f"ldr.w pc,={native | 1:#x}",
    ])


def _durable(builder, code, decode, validate, snapshot):
    # Only the channel offsets survive a restart.
    validate_fields = code("record_fields", [
        "push {r4-r6,lr}", "mov r4,r0", "ldrb r5,[r4]", *_untag("r4"),
        "mov r0,r4", *_call(validate), "strb r5,[r4]", "pop {r4-r6,pc}",
    ])
    load, save = nv.install(builder, validate=validate_fields)
    follows_peer = hasattr(builder, "h20_relock")
    boot = code("boot", [
        "push {r4,r5,lr}", "sub sp,#12", *_call(nv.BOOT_CALLEE), "mov r4,r0",
        "mov r0,sp", *_call(load), *_untag("sp"), *lock(5), *_pending("sp", store=True), unlock(5),
        "mov r0,r4", "add sp,#12", "pop {r4,r5,pc}",
    ])
    builder.patch(nv.BOOT_CALL, SITES[nv.BOOT_CALL], assemble(f"bl #{boot:#x}", nv.BOOT_CALL),
                  "restore PONG CPURAD hop selection before native RF startup")

    command = code("command", [
        "push {r4-r7,lr}", "sub sp,#20", "mov r4,r0", "movs r5,#0",
        "ldrb r2,[r4,#5]", f"cmp r2,#{p.GET}", "bne set",
        "cmp r1,#2", "beq reply", "b invalid",
        "set:", f"cmp r2,#{p.SET}", "bne invalid",
        "ldrb r2,[r4,#8]", "cmp r2,#1", "beq custom", "bhi invalid",
        "cmp r1,#3", "bne invalid", "str r5,[sp]", "strb.w r5,[sp,#4]", "b persist",
        "custom:", "cmp r1,#8", "bne invalid", "mov r0,sp", "add r1,r4,#9",
        *_call(decode), "mov r0,sp", *lock(7), *_call(validate), unlock(7),
        "mov r5,r0", "cbnz r5,reply",
        "persist:", "mov r0,sp",
        *_call(save), "mov r5,r0", "cbnz r5,reply",
        *lock(7), *_pending("sp", store=True), unlock(7),
        "reply:", "mov r0,sp", *_call(snapshot),
        f"movs r0,#{p.CUSTOM5_VERSION}", "strb r0,[r4,#8]", f"movs r0,#{FAMILY}", "strb r0,[r4,#9]",
        "ldrb r1,[sp]", "cmp r1,#0", "ite eq", "moveq r0,#0", "movne r0,#1", "strb r0,[r4,#10]",
        "ldrb r0,[sp,#5]", "strb r0,[r4,#11]", "strb r5,[r4,#12]",
        "mov r1,sp", *_table("r1", "r4", 13), *_table("r1", "r4", 26),
        # Snapshot bytes 6..13 are exactly active[5], search[2], mode.
        "add r1,sp,#6", "add r3,r4,#18",
        *(insn for i in range(8) for insn in (f"ldrb r2,[r1,#{i}]", f"strb r2,[r3,#{i}]")),
        f"movs r0,#{p.HOP_STATUS_BYTES}", "b out",
        "invalid:", "movs r0,#0", "out:", "add sp,#20", "pop {r4-r7,pc}",
    ])
    return dict(command=command, boot=boot, boot_call=nv.BOOT_CALL, load=load, save=save,
                saved_link=None, follow=follows_peer, operation=p.CUSTOM5, version=p.CUSTOM5_VERSION, family=FAMILY,
                persistence="save-on-set", record_offset=nv.RECORD_OFFSET, record_bytes=nv.RECORD_BYTES,
                test_table_mhz=[p.HOP_BASE_MHZ + f for f in p.HOP_PRESET_TABLE])


def install(builder, *, durable=False):
    """Apply the pending selection at the next native hop-table generation.

    The durable variant wires the public command and an independent MRAM journal.
    """
    if (builder.target.model, builder.target.role) != (RECEIVER_CPURAD.model, RECEIVER_CPURAD.role):
        raise ValueError("PONG channel selection requires the CPURAD APP")
    rows = native_guards(builder.image)
    if builder.extension_range is None:
        builder.prepare()

    def code(name, lines):
        return builder.code("pong_channels_" + name, [*lines, ".ltorg"])

    search, validate = selection_checks(code, _call, spec=dict(mode=MODE, search=SEARCH, modes=SEARCH_MODES))
    decode = _decode_custom(code)
    native = code("native", [
        "movs r2,#0", "push.w {r4-r11,lr}", "mov r6,r2",
        f"ldr.w pc,={ram(GENERATOR + 8) | 1:#x}",
    ])
    snapshot = _snapshot(code, search)
    entries = dict(entry=_generate(code, native, search, validate), native=native,
                   snapshot=snapshot, rows=rows, state=list(_PADS), table=TABLE,
                   snapshot_bytes=SNAPSHOT_BYTES, applies="next native generation")
    if durable:
        entries.update(_durable(builder, code, decode, validate, snapshot))
    else:
        entries.update(select=_select(code, decode, validate), persistence="session")
    builder.patch(GENERATOR, SITES[GENERATOR], hook_bytes(entries), "select PONG channels after native generation")
    return entries


class _ChannelReplay:
    SET, GET = 0x23017E01, 0x23017E21
    SEARCHES = bytes((10, 54, 25, 77, 9, 65, 20, 72))
    RADIO = 0x5302C000

    def __init__(self, cpu, metadata=None):
        self.cpu, self.metadata = cpu, metadata
        cpu.uc.mem_map(self.RADIO, 0x1000)

    def configure(self, mode=0, search=SEARCHES, seed=1):
        self.cpu.uc.mem_write(MODE, bytes((mode,)))
        self.cpu.uc.mem_write(SEARCH, search)
        self.cpu.put32(SEED, seed)

    def select(self, values=None, action=1):
        if values is not None:
            self.cpu.uc.mem_write(self.SET, values)
        return self.cpu.run(self.metadata["select"], self.SET if values is not None else 0, action)

    def snapshot(self):
        c = self.cpu
        assert c.run(self.metadata["snapshot"], self.GET) == 0
        return bytes(c.uc.mem_read(self.GET, SNAPSHOT_BYTES))

    def generate(self):
        c = self.cpu
        result = c.run(ram(GENERATOR), count=200000)
        return result, c.u32(SEED), c.u32(SEED_SHADOW), self.table()

    def table(self):
        return bytes(self.cpu.uc.mem_read(TABLE, 5))

    def advertise(self):
        c = self.cpu
        c.uc.mem_write(AD_DMA, b"\xa5" * 12)
        for reg, value in (("r4", native_rx.RADIO_STATE), ("r5", MODE - 14), ("r6", AD_DMA)):
            c.setreg(reg, value)
        c.ends.add(ram(AD_READY))
        c.setreg("ipsr", 56)
        try:
            c.run(ram(AD), count=200000)
            assert c.reg("pc") == ram(AD_READY)
        finally:
            c.setreg("ipsr", 0)
            c.ends.remove(ram(AD_READY))
        assert c.u32(self.RADIO + 0xED0) == AD_DMA and c.u32(self.RADIO) == 1
        return bytes(c.uc.mem_read(AD_DMA, 12))

    def rotations(self):
        c = self.cpu
        c.uc.mem_write(native_rx.RADIO_STATE + 0x189, b"\x08")
        c.uc.mem_write(ROTATION_INDEX, b"\0")
        c.put32(0x230064B8, 1)
        c.put32(0x230064BC, 0)
        result = []
        for i in (1, 2, 3, 4, 0):
            c.run(ram(ROTATE))
            assert c.byte(ROTATION_INDEX) == i
            result.append(c.u32(self.RADIO + 0x708))
        return result


def _paired_mouse(image, wire, table):
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import replay_layout
    from superlamzu.targets.pong_zero import mouse_runtime

    decode, copied = 0x0E089686, 0x0E0896EE
    raw = bytes.fromhex("94f846300b2badd194f84730ad2ba9d1fff77ffd")
    if image.get(decode, len(raw)) != raw:
        raise ValueError("PONG Mouse native 0xAD preimage changed")
    with Arm(image, layout=replay_layout()) as c:
        c.uc.mem_map(0x53020000, 0x10000)
        state = 0x2300CE60
        c.uc.mem_write(state + 0x46, wire)
        for address, expected, insn in ((0x0E0896CA, "d3e88f2f", "ldrb.w r2,[r3]"),
                                        (0x0E0896D0, "c3e88f2f", "strb.w r2,[r3]")):
            assert image.get(address, 4) == bytes.fromhex(expected)
            runtime = mouse_runtime(address)
            c.uc.mem_write(runtime, assemble(insn, runtime))
        for reg, value in (("r4", state), ("r5", 0x5302C000), ("r6", 1), ("r8", 0x2300CE59)):
            c.setreg(reg, value)
        c.ends.add(mouse_runtime(copied))
        c.run(mouse_runtime(decode))
        assert c.reg("pc") == mouse_runtime(copied)
        assert bytes(c.uc.mem_read(0x2300CFF2, 5)) == table


def verify(candidate, original, *, metadata, mouse=None):
    """Replay a guarded export through native generation, handshake and tune."""
    from unicorn import UC_HOOK_CODE

    from superlamzu.platforms.emulation import Arm

    from .pong_receiver_queue_checks import verify_radio_ownership

    if not __debug__:
        raise RuntimeError("PONG channel verification requires Python without -O")
    assert metadata["rows"] == native_guards(original)
    for name in ("entry", "native", "select", "snapshot"):
        address = metadata[name]
        if address & 1 or not original.end <= address < candidate.end or address not in candidate.mem:
            raise ValueError(f"PONG channel entry is outside the APP tail: {name}")
    if candidate.get(GENERATOR, len(SITES[GENERATOR])) != hook_bytes(metadata):
        raise ValueError("PONG channel generator hook differs in the exported image")

    selection = bytes((80, 3, 68, 41, 17))
    layout = native_rx.replay_layout()
    with Arm(original, layout=layout) as s, Arm(candidate, layout=layout) as c:
        stock, actual = _ChannelReplay(s), _ChannelReplay(c, metadata)
        assert actual.snapshot()[:11] == bytes(11)
        for mode in (0, 1, 2):
            for seed in (0, 1, 0xDEADBEEF):
                stock.configure(mode, seed=seed)
                actual.configure(mode, seed=seed)
                assert actual.generate() == stock.generate()
        for mode in (0, 1):
            actual.configure(mode)
            previous = actual.table()
            assert actual.select(selection) == 0 and actual.table() == previous
            for invalid, reason in ((bytes((2,)) + selection[1:], 4), (selection[:4] + selection[:1], 5)):
                assert actual.select(invalid) == reason and actual.snapshot()[:5] == selection
            assert actual.select(action=2) == 255
            wire = actual.advertise()
            assert wire[:8] == bytes((11, 0xAD, mode)) + selection
            assert actual.rotations() == list(selection[1:] + selection[:1])
            if mouse is not None:
                _paired_mouse(mouse, wire, selection)
        collision = bytes((39, 12, 25, 77))
        stock.configure(search=collision, seed=123)
        actual.configure(search=collision, seed=123)
        assert actual.select(selection) == 2
        assert actual.generate() == stock.generate()
        assert actual.snapshot()[:6] == selection + b"\2"
        stock.configure(SEARCH_MODES)
        actual.configure(SEARCH_MODES)
        assert actual.select(selection) == 3
        assert actual.generate() == stock.generate()
        assert actual.snapshot()[:6] == selection + b"\3"

        actual.configure()
        assert actual.select(p.HOP_PRESET_SELECTOR) == 0
        assert actual.snapshot()[:5] == p.HOP_PRESET_TABLE
        wire = actual.advertise()
        assert wire[:8] == bytes((11, 0xAD, 0)) + p.HOP_PRESET_TABLE
        assert actual.rotations() == list(p.HOP_PRESET_TABLE[1:] + p.HOP_PRESET_TABLE[:1])
        if mouse is not None:
            _paired_mouse(mouse, wire, p.HOP_PRESET_TABLE)
        assert actual.select(action=0) == 0 and actual.table() == p.HOP_PRESET_TABLE

        cut = ram(0x0E0C4A9C)
        assert actual.select(selection) == 0
        assert c.preempt((ram(GENERATOR), ()), (metadata["snapshot"], (actual.GET,)), cut)
        current = bytes(c.uc.mem_read(actual.GET, SNAPSHOT_BYTES))
        assert current[:11] == selection + bytes((GENERATING,)) + bytes(5)
        c.uc.mem_write(actual.SET, selection[::-1])
        assert c.preempt((ram(GENERATOR), ()), (metadata["select"], (actual.SET, 1)), cut)
        assert actual.snapshot()[:11] == selection[::-1] + bytes((CUSTOM,)) + selection
        assert actual.generate()[3] == selection[::-1]
        c.setreg("primask", 1)
        assert actual.generate()[3] == selection[::-1] and c.reg("primask") == 1
        assert actual.snapshot()[:5] == selection[::-1] and c.reg("primask") == 1
        c.setreg("primask", 0)

        def change(_uc, *_):
            c.uc.mem_write(MODE, b"\1")

        hook = c.uc.hook_add(UC_HOOK_CODE, change, begin=cut, end=cut)
        try:
            actual.configure(0)
            assert actual.generate()[3] != selection[::-1] and actual.snapshot()[5] == 0
        finally:
            c.uc.hook_del(hook)
        assert actual.generate()[3] == selection[::-1] and not c.reg("basepri") and not c.reg("primask")
    with Arm(original, layout=layout) as c:
        verify_radio_ownership(c, _PADS)
    return dict(result="PASS", native_seed_cases=9, advertised=True, native_rotation=True,
                generation_fallback=True, second_stack_snapshot=True, paired_mouse=mouse is not None,
                persistence="session", public_operation=False)


def verify_durable(candidate, original, *, metadata, mouse=None):
    from .pong_receiver_channel_checks import verify as replay

    return replay(candidate, original, metadata=metadata, mouse=mouse)
