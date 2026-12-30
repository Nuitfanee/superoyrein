"""PONG PAW3950 stock/custom frame timing on complete native recipes."""
from superlamzu.config import protocol as P
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import MOUSE

PRESET_COUNT = 1
CAPS_FLAGS = P.F_FPS | P.F_FPS_CUSTOM
SESSION_OFFSET, STATE_BYTES = 0, 12
STOCK_TIMING = (
    (0x11, (40, 3, 1)), (0x21, (40, 3, 1)), (0x31, (40, 3, 1)),
    (0x41, (20, 3, 2)), (0x42, (20, 2, 2)), (0x53, (20, 2, 2)),
)
TIMING_REGISTERS = ((7, 0x42), (6, 0x53), (6, 0x62))
REQUESTED, APPLIED, FLAGS, WANTED, READBACK = 0, 1, 2, 3, 8
DIRTY = WANTED + 3
VERIFIED, BUSY, STALE = 1, 2, 4
SAVE_PRIMASK = ".hword 0xf3ef,0x8c10"
LOAD_PRIMASK = ".hword 0xf38c,0x8810"


def _retire(reg, flags):
    return [f"ldrb {flags},[{reg},#{FLAGS}]", f"tst {flags},#{BUSY | STALE}", "ite ne",
            f"movne {flags},#{STALE}", f"moveq {flags},#0"]


def _clear(reg, zero):
    return [f"movs {zero},#0", f"strb {zero},[{reg},#{APPLIED}]", f"str {zero},[{reg},#{READBACK}]"]


def _worker_start(b, name, *, begin, session_lookup=lookup):
    return b.code(f"pong_fps_{name}", [
        *session_lookup("r1"), "beq out", SAVE_PRIMASK, "cpsid i",
        *([f"movs r2,#{BUSY}"] if begin else _retire("r1", "r2")),
        *_clear("r1", "r3"), f"strb r2,[r1,#{FLAGS}]", LOAD_PRIMASK,
        "out:", "bx lr",
    ])


def _finish(b, transaction):
    # Both columns of the runtime rows hold the selected expected value;
    # the shared transaction chooses verify-only (stock) or write/read (custom).
    rows = []
    for offset, index in enumerate((1, 2, 0)):
        page, reg = TIMING_REGISTERS[index]
        rows.extend((f"ubfx r1,r7,#{8 * index},#8", "orr r1,r1,r1,lsl #8",
                     f"movw r0,#{page | reg << 8}", "orr r0,r0,r1,lsl #16",
                     f"str r0,[sp,#{offset * 4}]"))
    values = tuple(dict.fromkeys(timing for _, timing in STOCK_TIMING))
    stock = []
    for index, value in enumerate(values):
        stock.extend(line for recipe, timing in STOCK_TIMING if timing == value
                     for line in (f"cmp r5,#{recipe}", f"beq stock{index}"))
    stock.extend(("b invalid",))
    for index, value in enumerate(values):
        stock.extend((f"stock{index}:", f"ldr r7,={int.from_bytes(bytes(value), 'little'):#x}", "b execute"))
    known = [line for recipe, _ in STOCK_TIMING for line in (f"cmp r5,#{recipe}", "beq checked_recipe")]
    return b.code("pong_fps_finish", [
        "push {r4-r7,lr}", "sub sp,#12", "mov r5,r0", *lookup("r4"), "beq.w done",
        SAVE_PRIMASK, "cpsid i", f"ldrb r0,[r4,#{FLAGS}]", f"cmp r0,#{BUSY}", "bne stale_before",
        f"ldrb r6,[r4,#{REQUESTED}]", f"ldrb r7,[r4,#{WANTED}]", f"ldrh r1,[r4,#{WANTED + 1}]",
        "orr r7,r7,r1,lsl #8", LOAD_PRIMASK,
        f"cmp r6,#{P.CUSTOM_FPS_ID}", "bne.w stock", *known, "b invalid", "checked_recipe:",
        "uxtb r0,r7", "cbz r0,invalid", "ubfx r0,r7,#8,#8", "lsrs r1,r7,#16", "cbz r1,invalid",
        "cmp r0,r1", "blo invalid", "b execute",
        "stock:", "cmp r6,#0", "bne invalid", *stock,
        "execute:", *rows, "mov r0,sp", "movs r1,#3", f"cmp r6,#{P.CUSTOM_FPS_ID}", "ite eq",
        "moveq r2,#1", "movne r2,#0", *call(transaction, target=MOUSE), "b publish",
        "stale_before:", LOAD_PRIMASK, "invalid:", "movs r0,#0",
        "publish:", SAVE_PRIMASK, "cpsid i", f"ldrb r1,[r4,#{FLAGS}]", f"cmp r1,#{BUSY}", "bne stale",
        "cmp r0,#1", "bne clear", f"strb r6,[r4,#{APPLIED}]", f"cmp r6,#{P.CUSTOM_FPS_ID}",
        "itt eq", "orreq r7,r7,#0x01000000", f"streq r7,[r4,#{READBACK}]",
        f"movs r1,#{VERIFIED}", f"strb r1,[r4,#{FLAGS}]", "b unmask",
        "stale:", "cmp r0,#2", "it ne", "movne r0,#0",
        "clear:", "movs r1,#0", f"strb r1,[r4,#{FLAGS}]",
        "unmask:", LOAD_PRIMASK, "b out", "done:", "movs r0,#0",
        "out:", "add sp,#12", "pop {r4-r7,pc}", ".ltorg",
    ])


def _command(b, ensure, enqueue, *, session_lookup=lookup, target=MOUSE):
    return b.code("pong_fps_command", [
        "push {r4-r8,lr}", "mov r4,r0", "ldrb r5,[r4,#7]", f"cmp r5,#{P.FPS}", "beq operation",
        f"cmp r5,#{P.FPS_CUSTOM}", "bne.w bad", "operation:", "ldrb r0,[r4,#6]", "cmp r0,#0", "bne.w bad",
        "ldrb r3,[r4,#3]", "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq get",
        f"cmp r0,#{P.SET}", "bne.w bad", f"cmp r5,#{P.FPS}", "bne custom",
        "cmp r3,#3", "bne.w bad", "ldrb r6,[r4,#8]", "cmp r6,#0", "bne.w bad", "b queue",
        "custom:", "cmp r3,#5", "bne.w bad", "ldrb r7,[r4,#8]", "cmp r7,#0", "beq.w bad",
        "ldrb r8,[r4,#9]", "ldrb r0,[r4,#10]", "cmp r0,#0", "beq.w bad", "cmp r8,r0", "blo.w bad",
        "orr r8,r8,r0,lsl #8", f"movs r6,#{P.CUSTOM_FPS_ID}",
        "queue:", *call(ensure, target=target), "cmp r0,#0", "beq.w bad",
        SAVE_PRIMASK, "cpsid i", f"cmp r6,#{P.CUSTOM_FPS_ID}", "itt eq",
        f"strbeq r7,[r0,#{WANTED}]", f"strheq r8,[r0,#{WANTED + 1}]",
        f"strb r6,[r0,#{REQUESTED}]", *_retire("r0", "r1"), *_clear("r0", "r2"),
        f"strb r1,[r0,#{FLAGS}]", LOAD_PRIMASK, *call(enqueue, target=target), "b reply",
        "get:", "cmp r3,#2", "bne.w bad",
        "reply:", SAVE_PRIMASK, "cpsid i", *session_lookup("r1"), "beq empty",
        f"ldrb r0,[r1,#{REQUESTED}]", f"ldrb r2,[r1,#{APPLIED}]", f"ldrb r3,[r1,#{FLAGS}]",
        f"tst r3,#{VERIFIED}", "ite eq", "moveq r3,#1", "movne r3,#0", "b fields",
        "empty:", "movs r0,#0", "movs r2,#0", "movs r3,#1",
        "fields:", "strb r0,[r4,#8]", "strb r2,[r4,#9]", "strb r3,[r4,#10]", f"cmp r5,#{P.FPS_CUSTOM}",
        "beq custom_reply", f"movs r0,#{PRESET_COUNT}", "strb r0,[r4,#11]", "movs r0,#6", "b success",
        "custom_reply:", "cbz r1,empty_custom", f"ldrb r0,[r1,#{WANTED}]", f"ldrh r2,[r1,#{WANTED + 1}]",
        f"ldr r3,[r1,#{READBACK}]", "b store_custom", "empty_custom:", "movs r0,#0", "movs r2,#0", "movs r3,#0",
        "store_custom:", "strb r0,[r4,#11]", "strh r2,[r4,#12]", "strh r3,[r4,#14]",
        "lsrs r3,#16", "strh r3,[r4,#16]", "movs r0,#12",
        "success:", "strb r0,[r4,#3]", LOAD_PRIMASK, "movs r0,#1", "pop {r4-r8,pc}",
        "bad:", "movs r0,#0", "pop {r4-r8,pc}", ".ltorg",
    ])


def _native_finish(b, transaction, *, session_lookup=lookup, target=MOUSE):
    # Stock is implicit after a reload. Restore its three timing bytes only
    # when a previous custom transaction may still own them.
    modes, stock = [], []
    for index, values in enumerate(dict.fromkeys(values for _, values in STOCK_TIMING)):
        modes += [line for mode, timing in STOCK_TIMING if timing == values
                  for line in (f"cmp r5,#{mode}", f"beq stock{index}")]
        stock += [f"stock{index}:", f"ldr r7,={int.from_bytes(bytes(values), 'little'):#x}", "b transact"]
    rows = []
    for offset, index in enumerate((1, 2, 0)):
        page, reg = TIMING_REGISTERS[index]
        rows += [f"ubfx r1,r7,#{8 * index},#8", f"movw r0,#{page | reg << 8}",
                 "orr r0,r0,r1,lsl #24", f"str r0,[sp,#{offset * 4}]"]
    return b.code("pong_fps_finish", [
        "push {r4-r7,lr}", "sub sp,#12", "mov r5,r0", "mov r6,r1", *session_lookup("r4"), "beq.w skip",
        SAVE_PRIMASK, "cpsid i", f"ldrb r0,[r4,#{DIRTY}]", "cmp r6,#0", "beq same_mode",
        "movs r0,#0", f"strb r0,[r4,#{DIRTY}]", "b wanted",
        "same_mode:", f"ldrb r2,[r4,#{FLAGS}]", f"cmp r2,#{VERIFIED}", "beq unchanged",
        "wanted:", f"ldrb r6,[r4,#{REQUESTED}]", "orrs r0,r6", "bne load",
        f"strb r6,[r4,#{APPLIED}]", f"movs r0,#{VERIFIED}", f"strb r0,[r4,#{FLAGS}]",
        "unchanged:", LOAD_PRIMASK, "b skip",
        "load:", f"ldrb r7,[r4,#{WANTED}]", f"ldrh r1,[r4,#{WANTED + 1}]", "orr r7,r7,r1,lsl #8",
        f"movs r0,#{BUSY}", f"strb r0,[r4,#{FLAGS}]", "movs r0,#1", f"strb r0,[r4,#{DIRTY}]",
        LOAD_PRIMASK, f"cmp r6,#{P.CUSTOM_FPS_ID}", "beq transact", *modes, "b skipped_mode", *stock,
        "transact:", *rows, "mov r0,sp", "movs r1,#3", "movs r2,#1", *call(transaction, target=target),
        "b publish", "skipped_mode:", "movs r0,#0",
        "publish:", SAVE_PRIMASK, "cpsid i", f"ldrb r1,[r4,#{FLAGS}]", f"cmp r1,#{BUSY}", "bne stale",
        "cmp r0,#1", "bne stale", f"strb r6,[r4,#{APPLIED}]", "cmp r6,#0", "it ne", "movne r6,#1",
        f"strb r6,[r4,#{DIRTY}]", f"movs r1,#{VERIFIED}", "b flags",
        "stale:", "movs r1,#0", "flags:", f"strb r1,[r4,#{FLAGS}]", LOAD_PRIMASK, "b out",
        "skip:", "movs r0,#1", "out:", "add sp,#12", "pop {r4-r7,pc}", ".ltorg",
    ])


def install(b, *, transaction, enqueue, lean=False, session_lookup=lookup, target=MOUSE):
    """Install thread callbacks; caller qualifies complete recipes and queues requests."""
    if (b.target.model, b.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG FPS requires the PONG Mouse APP")
    session = getattr(b, "session", {})
    if not session.get("ensure") or session["bytes"] < SESSION_OFFSET + STATE_BYTES:
        raise ValueError("PONG FPS requires the native Mouse session block")
    command = _command(b, session["ensure"], enqueue, session_lookup=session_lookup, target=target)
    begin = {} if lean else dict(begin=_worker_start(b, "begin", begin=True))
    invalidate = _worker_start(b, "invalidate", begin=False, session_lookup=session_lookup)
    finish = (_native_finish(b, transaction, session_lookup=session_lookup, target=target)
              if lean else _finish(b, transaction))
    return dict(command=command,
                **begin,
                invalidate=invalidate,
                finish=finish,
                state_offset=SESSION_OFFSET, state_bytes=STATE_BYTES, preset_count=PRESET_COUNT,
                persistence="session-only", **({"register_readback": False} if lean else {}))


def command_lines(metadata, *, target=MOUSE):
    """Register both operations in the PONG Mouse group-1 dispatcher."""
    return ((P.FPS, "fps_get", ["fps_get:", "b fps_pair"]),
            (P.FPS_CUSTOM, "fps_custom", [
                "fps_custom:", "fps_pair:", "mov r0,r4", *call(metadata["command"], target=target),
                "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
            ]))


def verify(candidate, original):
    """Replay exported FPS controls through USB and the native sensor worker."""
    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import SENSOR_OWNED, _PolicyReplay, _packet, replay_layout
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT
    from .pong_policy_checks import rebuild_queues

    if not __debug__:
        raise RuntimeError("PONG FPS verification requires Python without -O")
    stock_id, custom_id = 0, P.CUSTOM_FPS_ID
    presets, custom = (0, P.FPS), (0, P.FPS_CUSTOM)

    def confirm(board, command, payload, result):
        expected = bytes((0xA1, 0, 0, len(result), P.GROUP, command, *result))
        assert board.exchange(command, payload) == expected.ljust(64, b"\0")

    def presets_status(requested, applied, pending):
        return (*presets, requested, applied, pending, PRESET_COUNT)

    def custom_status(requested, applied, pending, wanted, valid):
        return (*custom, requested, applied, pending, *wanted, *(wanted if valid else (0, 0, 0)), valid)

    def timing(sensor):
        return tuple(sensor.registers[field] for field in TIMING_REGISTERS)

    layout = replay_layout()
    for recipe, expected in STOCK_TIMING:
        mode, variant = divmod(recipe, 16)
        with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
            before, after = _PolicyReplay(stock), _PolicyReplay(patched)
            confirm(after, P.GET, presets, presets_status(stock_id, stock_id, 1))
            patched.run(MOUSE_HEAP_INIT)
            caps = after.exchange(P.GET, (0, P.CAPS))
            fields = P.decode_capabilities(caps[6:18])
            assert fields["flags"] & CAPS_FLAGS == CAPS_FLAGS and fields["preset_count"] == PRESET_COUNT
            for board in (before, after):
                board.post_native_mode(mode, x=7000 if (mode, variant) == (4, 2) else 800)
                board.consume_sensor()
                assert board.sensor.page == 0 and timing(board.sensor) == expected
            added = after.sensor.events[len(before.sensor.events):]
            assert [(page, reg) for kind, page, reg, _, _ in added
                    if (page, reg) in TIMING_REGISTERS and kind == "r"] == [(6, 0x53), (6, 0x62), (7, 0x42)]
            assert not any(kind == "w" and (page, reg) in TIMING_REGISTERS for kind, page, reg, *_ in added)
            confirm(after, P.GET, presets, presets_status(stock_id, stock_id, 0))
            confirm(after, P.GET, custom, custom_status(stock_id, stock_id, 0, (0, 0, 0), 0))

    invalid = ((P.GET, (*custom, 0)), (P.SET, (*presets, 1)), (P.SET, (*presets, 255)),
               (P.SET, (*custom, 0, 4, 1)), (P.SET, (*custom, 20, 4, 0)), (P.SET, (*custom, 20, 2, 4)))
    with Arm(candidate, layout=layout) as patched:
        board = _PolicyReplay(patched)
        patched.run(MOUSE_HEAP_INIT)
        for command, payload in invalid:
            assert board.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        assert not board.pending_sensor() and not board.sensor.events
        board.post_native_mode(4)
        board.consume_sensor()
        rebuild_queues(patched)
        confirm(board, P.GET, presets, presets_status(stock_id, stock_id, 1))
        for wanted in ((31, 4, 4), (61, 9, 2)):
            board.sensor.events.clear()
            confirm(board, P.SET, (*custom, *wanted), custom_status(custom_id, stock_id, 1, wanted, 0))
            assert board.pending_sensor() == 1 and not board.sensor.events
            board.consume_sensor()
            assert timing(board.sensor) == wanted and board.sensor.page == 0
            confirm(board, P.GET, custom, custom_status(custom_id, custom_id, 0, wanted, 1))
        board.sensor.fault = lambda event: event == ("r", 6, 0x53, wanted[1])
        board.post_native_mode(4, x=7000)
        board.consume_sensor()
        confirm(board, P.GET, custom, custom_status(custom_id, stock_id, 1, wanted, 0))
        assert board.sensor.page == 0 and patched.u32(SENSOR_OWNED) == 0
        board.sensor.fault = None
        confirm(board, P.SET, (*custom, *wanted), custom_status(custom_id, stock_id, 1, wanted, 0))
        board.consume_sensor()
        confirm(board, P.GET, custom, custom_status(custom_id, custom_id, 0, wanted, 1))
        # Event 1 can short-circuit, and event 10 can stop before the native
        # bootstrap has posted a complete recipe. Neither validates new FPS.
        patched.uc.mem_write(0x2300D957, b"\xB7\0")
        patched.stub(0x0E07CBB0, 0)
        for event in (1, 10):
            board.sensor.events.clear()
            board.post_sensor_event(event)
            board.consume_sensor()
            assert not board.pending_sensor() and not board.sensor.events
            confirm(board, P.GET, custom, custom_status(custom_id, stock_id, 1, wanted, 0))
            board.post_native_mode(4, x=7000)
            board.consume_sensor()
            confirm(board, P.GET, custom, custom_status(custom_id, custom_id, 0, wanted, 1))
        confirm(board, P.SET, (*presets, stock_id), presets_status(stock_id, stock_id, 1))
        board.consume_sensor()
        assert timing(board.sensor) == dict(STOCK_TIMING)[0x42] and board.sensor.page == 0
        confirm(board, P.GET, custom, custom_status(stock_id, stock_id, 0, wanted, 0))
    return dict(result="PASS", native_recipes=len(STOCK_TIMING), custom_recipes=2, rejections=len(invalid),
                spi_faults=1, interrupted_reloads=2, preset_count=PRESET_COUNT, persistence="session-only")
