"""Apply an ordered PONG CPURAD selection at native hop-table generation."""

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as p
from superlamzu.radio.receiver_channels import selection_checks

from . import receiver_hop_nv as nv, receiver_native as n


ram = n.runtime
_PADS = n.CHANNEL_PADS
GENERATOR, BANDS, BAND_STRIDE = 0x0E0C3EC8, 0x0E0C3608, 21
MODE, SEARCH, TABLE = 0x23006476, 0x23002E23, 0x230079A3
SEED, SEED_SHADOW = 0x23006440, 0x23002A00
AD, AD_READY, AD_DMA = 0x0E0C4C1E, 0x0E0C4C70, 0x23006531
ROTATE = 0x0E0C4110
PENDING, ORIGIN = _PADS[:5], _PADS[5]
GENERATING, INTERRUPTED, CUSTOM = 0x20, 0x21, 0x10
SNAPSHOT_BYTES = 14
PATCH_SITES = {
    GENERATOR: bytes.fromhex("2de9f74f00221646"),
    nv.BOOT_CALL: bytes.fromhex("01f00bf8"),
}
_GUARDS = {
    **PATCH_SITES,
    0x0E0B20A0: bytes.fromhex("4ff420734ff480715843034bc218195041f619139380704778540023"),
    0x0E0BAD28: bytes.fromhex("08b50548054a0021121a06f08bffbde8084007f046bc00bf70410023147a0023"),
    0x0E0C3BAC: bytes.fromhex("2de9f84f0746924699b192b1eff31188602383f31288bff36f8f4ff4207909fb"),
    0x0E0C3BE4: bytes.fromhex("6b799342f9d94ff0190ba87806f10e031bfb0030204401f06bfdab780bfb0363234483f80ca0ab78"),
    0x0E0C3C38: bytes.fromhex("78540023"),
    0x0E0C3C3C: bytes.fromhex("38b503460846d1b14ff4207253430d4de9184a78a2b91922cc7802fb04342c44247b00f8"),
    GENERATOR + 8: bytes.fromhex("454f464b386893f80ee0dff814c1dff81481454d"),
    0x0E0C3FF0: bytes.fromhex("08360c0e1df30100232e0023a3790023"),
    0x0E0C42C8: bytes.fromhex("fff7fefd2b7a394a"),
    0x0E0C4522: bytes.fromhex("fff7d1fc0b220e4b1a70e36a"),
    AD: bytes.fromhex("fff753f9ad23344aa372b37b1068e37233491379e0600b710b236372d4f80930c4f88930"
                      "d1f801306b60d1f805301c21ab60032384f88931144bc3f81017d3f8001441f00101c3f80014"
                      "0121c3f8d05e1960"),
    0x0E0C4CC8: bytes.fromhex("f1640023"),
    0x0E0C4CD4: bytes.fromhex("68640023"),
    ROTATE: bytes.fromhex("10b54c4991f88901431e072b43d8"),
    0x0E0C41E4: bytes.fromhex("1e4a8b70d25c1e4b1a701878bde81040fff708bf"),
    0x0E0BCB0A: bytes.fromhex("10b50024e0b20134f5f7c5fa062cf9d110bd"),
    0x0E0B1D58: bytes.fromhex("f0b589b00af0d5fe"),
}


def native_guards(image):
    n.guard(image, _GUARDS, "hop generation and queue ownership")
    for pad in _PADS:
        if pad.to_bytes(4, "little") in image.data:
            raise ValueError(f"native reference to PONG hop queue padding at {pad:#x}")
    rows = []
    for i in range(5):
        row = image.get(BANDS + i * BAND_STRIDE, BAND_STRIDE)
        rows.append(list(row[1:row[0] + 1]))
    if tuple(map(tuple, rows)) != p.HOP_ROWS["thorn"]:
        raise ValueError("PONG native five-slot bands differ from the H20 selection family")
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


def _snapshot(code, search):
    return code("snapshot", [
        "push {r4-r6,lr}", "mov r4,r0", *n.lock(6), *_pending("r4"), *_untag("r4"),
        f"ldr r1,={ORIGIN:#x}", "ldrb r2,[r1]", f"cmp r2,#{GENERATING}",
        "blo active", f"movs r2,#{GENERATING}", "strb r2,[r4,#5]", "movs r2,#0",
        *(f"strb r2,[r4,#{i}]" for i in range(6, 11)), "b info",
        "active:", "strb r2,[r4,#5]", f"ldr r1,={TABLE:#x}", *_table("r1", "r4", 6),
        "info:", *_call(search), "strb r1,[r4,#11]", "strb r2,[r4,#12]",
        f"ldr r1,={MODE:#x}", "ldrb r2,[r1]", "strb r2,[r4,#13]",
        n.unlock(6), "movs r0,#0", "pop {r4-r6,pc}",
    ])


def _generate(code, native, search, validate):
    # Bound the state publications around the native PRNG and retry loop.
    # An overlapping native generation invalidates the custom publication.
    return code("generate", [
        "push.w {r0-r7,lr}", "sub sp,#12", f"ldr r4,={ORIGIN:#x}",
        *n.lock(7), "ldrb r0,[r4]", f"cmp r0,#{GENERATING}", "bhs nested",
        f"movs r0,#{GENERATING}", "strb r0,[r4]", *_pending("sp"), *_untag("sp"),
        *_call(search), "strb.w r1,[sp,#6]", "strb.w r2,[sp,#7]",
        f"ldr r1,={MODE:#x}", "ldrb r2,[r1]", "strb.w r2,[sp,#5]",
        n.unlock(7), "add r3,sp,#12", "ldm r3,{r0-r3}", *_call(native), "mov r6,r0",
        *n.lock(7), "movs r0,#0", "ldrb r1,[r4]", f"cmp r1,#{GENERATING}", "bne finish",
        "ldrb.w r1,[sp]", "cbz r1,finish",
        f"ldr r1,={MODE:#x}", "ldrb r1,[r1]", "ldrb.w r2,[sp,#5]", "cmp r1,r2", "bne finish",
        *_call(search), "ldrb.w r0,[sp,#6]", "cmp r0,r1", "bne changed",
        "ldrb.w r0,[sp,#7]", "cmp r0,r2", "bne changed",
        "mov r0,sp", "movs r1,#2", *_call(validate), "cbnz r0,finish",
        f"ldr r1,={TABLE:#x}", "mov r3,sp", *_table("r3", "r1"), f"movs r0,#{CUSTOM}", "b finish",
        "changed:", "movs r0,#0", "finish:", "strb r0,[r4]", n.unlock(7),
        "mov r0,r6", "add sp,#28", "pop {r4-r7,pc}",
        "nested:", f"movs r0,#{INTERRUPTED}", "strb r0,[r4]", n.unlock(7), "add sp,#12",
        "pop.w {r0-r7,lr}", f"ldr.w pc,={native | 1:#x}",
    ])


def _durable(builder, code, decode, validate, snapshot):
    # Only the channel offsets survive a restart.
    validate_fields = code("record_fields", [
        "push {r4-r6,lr}", "mov r4,r0", "ldrb r5,[r4]", *_untag("r4"),
        "mov r0,r4", *_call(validate), "strb r5,[r4]", "pop {r4-r6,pc}",
    ])
    load, save = nv.install(builder, validate=validate_fields)
    boot = code("boot", [
        "push {r4,r5,lr}", "sub sp,#12", *_call(nv.BOOT_CALLEE), "mov r4,r0",
        "mov r0,sp", *_call(load), *_untag("sp"), *n.lock(5), *_pending("sp", store=True), n.unlock(5),
        "mov r0,r4", "add sp,#12", "pop {r4,r5,pc}",
    ])
    builder.patch(nv.BOOT_CALL, PATCH_SITES[nv.BOOT_CALL], assemble(f"bl #{boot:#x}", nv.BOOT_CALL),
                  "restore PONG CPURAD hop selection before native RF startup")

    command = code("command", [
        "push {r4-r7,lr}", "sub sp,#20", "mov r4,r0", "movs r5,#0",
        "ldrb r2,[r4,#5]", f"cmp r2,#{p.GET}", "bne set",
        "cmp r1,#2", "beq reply", "b invalid",
        "set:", f"cmp r2,#{p.SET}", "bne invalid",
        "ldrb r2,[r4,#8]", "cmp r2,#1", "beq custom", "bhi invalid",
        "cmp r1,#3", "bne invalid", "str r5,[sp]", "strb.w r5,[sp,#4]", "b persist",
        "custom:", "cmp r1,#8", "bne invalid", "mov r0,sp", "add r1,r4,#9",
        *_call(decode), "mov r0,sp", *n.lock(7), *_call(validate), n.unlock(7),
        "mov r5,r0", "cbnz r5,reply",
        "persist:", "mov r0,sp",
        *_call(save), "mov r5,r0", "cbnz r5,reply",
        *n.lock(7), *_pending("sp", store=True), n.unlock(7),
        "reply:", "mov r0,sp", *_call(snapshot),
        f"movs r0,#{p.CUSTOM5_VERSION}", "strb r0,[r4,#8]", "movs r0,#1", "strb r0,[r4,#9]",
        "ldrb r1,[sp]", "cmp r1,#0", "it eq", "moveq r0,#0", "strb r0,[r4,#10]",
        "ldrb r0,[sp,#5]", "strb r0,[r4,#11]", "strb r5,[r4,#12]",
        "mov r1,sp", *_table("r1", "r4", 13), *_table("r1", "r4", 26),
        # Snapshot bytes 6..13 are exactly active[5], search[2], mode.
        "add r1,sp,#6", "add r3,r4,#18",
        *(insn for i in range(8) for insn in (f"ldrb r2,[r1,#{i}]", f"strb r2,[r3,#{i}]")),
        f"movs r0,#{p.HOP_STATUS_BYTES}", "b out",
        "invalid:", "movs r0,#0", "out:", "add sp,#20", "pop {r4-r7,pc}",
    ])
    return dict(command=command, boot=boot, boot_call=nv.BOOT_CALL, load=load, save=save,
                operation=p.CUSTOM5, version=p.CUSTOM5_VERSION, family=1,
                persistence="save-on-set", record_offset=nv.RECORD_OFFSET, record_bytes=nv.RECORD_BYTES,
                test_table_mhz=[p.HOP_BASE_MHZ + f for f in p.HOP_PRESET_TABLE])


def install(builder):
    """Restore the selection from its journal and apply it at native generation."""
    rows = native_guards(builder.image)
    if builder.extension_range is None:
        builder.prepare()

    def code(name, lines):
        return builder.code("pong_channels_" + name, [*lines, ".ltorg"])

    search, validate = selection_checks(code, _call, spec=dict(mode=MODE, search=SEARCH, modes=2))
    decode = _decode_custom(code)
    native = code("native", [
        "push.w {r0-r2,r4-r11,lr}", "movs r2,#0", "mov r6,r2",
        f"ldr.w pc,={ram(GENERATOR + 8) | 1:#x}",
    ])
    snapshot = _snapshot(code, search)
    entries = dict(entry=_generate(code, native, search, validate), native=native,
                   snapshot=snapshot, rows=rows, state=list(_PADS), table=TABLE,
                   snapshot_bytes=SNAPSHOT_BYTES, applies="next native generation")
    entries.update(_durable(builder, code, decode, validate, snapshot))
    builder.patch(GENERATOR, PATCH_SITES[GENERATOR], hook_bytes(entries), "select PONG channels after native generation")
    return entries
