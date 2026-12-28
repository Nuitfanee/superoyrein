"""PONG PAW3950 stock landing readback through the native sensor worker."""

from superlamzu.config import protocol as P
from superlamzu.config.settings import VALUES
from superlamzu.delivery.pong_session import lookup
from superlamzu.platforms.thumb import call
from superlamzu.targets.pong_zero import MOUSE

STATE_OFFSET, STATE_BYTES = 12, 1
PENDING, VERIFIED, FAILED, IN_FLIGHT = 2, 4, 64, 128
WORKING = PENDING | IN_FLIGHT
CAPS_FLAGS = P.F_SMOOTHING
STOCK = {0x11: 0x02, 0x21: 0x02, 0x31: 0x02, 0x41: 0x90, 0x42: 0x90, 0x53: 0x90}
LANDING = (0x0C, 0x4D)
SAVE_PRIMASK = ".hword 0xf3ef,0x8c10"
LOAD_PRIMASK = ".hword 0xf38c,0x8810"


def _mark(builder, name, value):
    return builder.code(f"pong_smoothing_{name}", [
        *lookup("r1"), "beq out", f"movs r2,#{value}", f"strb r2,[r1,#{STATE_OFFSET}]",
        "out:", "bx lr",
    ])


def _finish(builder, transaction):
    # A complete native reload restores the production value; this stage
    # selects the bank and confirms the readback without overriding it.
    selectors, options = [], []
    for value in dict.fromkeys(STOCK.values()):
        key = f"stock_{value:x}"
        for recipe, stock in STOCK.items():
            if stock == value:
                selectors.extend((f"cmp r0,#{recipe}", f"beq {key}"))
        state = VERIFIED | (VALUES.index(value) << 3)
        row = builder.alloc(f"pong_smoothing_{key}", bytes((*LANDING, value, 0)), alignment=4)
        options.extend((f"{key}:", f"ldr r0,={row:#x}", f"movs r5,#{state}", "b verify"))

    return builder.code("pong_smoothing_finish", [
        "push {r4-r6,lr}", *lookup("r4"), "beq.w skipped",
        f"ldrb r1,[r4,#{STATE_OFFSET}]", f"cmp r1,#{WORKING}", "bne.w skipped",
        *selectors, f"movs r5,#{PENDING}", "movs r0,#1", "b publish", *options,
        "verify:", "movs r1,#1", "movs r2,#0", *call(transaction, target=MOUSE),
        "cmp r0,#1", "it ne", f"movne r5,#{PENDING | FAILED}",
        "publish:", SAVE_PRIMASK, "cpsid i", f"ldrb r1,[r4,#{STATE_OFFSET}]",
        f"cmp r1,#{WORKING}", "it eq", f"strbeq r5,[r4,#{STATE_OFFSET}]",
        LOAD_PRIMASK, "pop {r4-r6,pc}",
        "skipped:", "movs r0,#1", "pop {r4-r6,pc}", ".ltorg",
    ])


def _command(builder, ensure, enqueue):
    return builder.code("pong_smoothing_command", [
        "push {r4,lr}", "mov r4,r0", "ldrb r0,[r4,#6]", "cbnz r0,invalid",
        "ldrb r3,[r4,#3]", "ldrb r0,[r4,#5]", f"cmp r0,#{P.GET}", "beq get",
        f"cmp r0,#{P.SET}", "bne invalid", "cmp r3,#3", "bne invalid",
        "ldrb r0,[r4,#8]", "cbnz r0,invalid",
        *call(ensure, target=MOUSE), "cbz r0,invalid",
        f"movs r1,#{PENDING}", f"strb r1,[r0,#{STATE_OFFSET}]", *call(enqueue, target=MOUSE), "b reply",
        "get:", "cmp r3,#2", "bne invalid",
        "reply:", *lookup("r1"), "beq response", f"ldrb r1,[r1,#{STATE_OFFSET}]", f"bic r1,r1,#{IN_FLIGHT}",
        "response:", "strb r1,[r4,#8]", "movs r0,#3", "strb r0,[r4,#3]",
        "movs r0,#1", "pop {r4,pc}", "invalid:", "movs r0,#0", "pop {r4,pc}",
    ])


def install(builder, *, transaction, enqueue):
    if (builder.target.model, builder.target.role) != (MOUSE.model, MOUSE.role):
        raise ValueError("PONG smoothing requires the PONG Mouse APP")
    session = getattr(builder, "session", {})
    if not session.get("ensure") or session["bytes"] < STATE_OFFSET + STATE_BYTES:
        raise ValueError("PONG smoothing requires the native Mouse session block")
    return dict(operation=P.SMOOTHING, command=_command(builder, session["ensure"], enqueue),
                begin=_mark(builder, "begin", WORKING),
                invalidate=_mark(builder, "invalidate", PENDING),
                finish=_finish(builder, transaction), state_offset=STATE_OFFSET, state_bytes=STATE_BYTES,
                restore="stock")


def command_lines(metadata):
    return (P.SMOOTHING, "smoothing", [
        "smoothing:", "mov r0,r4", *call(metadata["command"], target=MOUSE),
        "cmp r0,#1", "bne.w bad", "pop {r0-r4,pc}",
    ])


def verify(candidate, original, *, metadata):
    """Replay stock landing selection from native USB through actual SPI wrappers."""
    from superlamzu.platforms.emulation import Arm
    from superlamzu.targets.pong_zero import MOUSE_HEAP_INIT
    from .pong_policy import (
        MAILBOX, SENSOR_OWNED, _PolicyReplay, _native_recipe_prefix, _packet, _slz1_hooks, _verify_hooks,
        replay_layout,
    )
    from .pong_policy_checks import rebuild_queues
    from .pong_sensor_state import SENSOR_BUSY

    _verify_hooks(candidate, original, _slz1_hooks(metadata))
    landing = metadata["smoothing"]
    op = (0, P.SMOOTHING)
    cases = ((1, 800, 0x11), (2, 800, 0x21), (3, 800, 0x31),
             (4, 6999, 0x41), (4, 7000, 0x42), (5, 800, 0x53))

    def require(reply, command, state):
        expected = bytes((0xA1, 0, 0, 3, P.GROUP, command, *op, state))
        assert reply == expected.ljust(64, b"\0")

    for mode, cpi, recipe in cases:
        with Arm(original, layout=replay_layout()) as stock, Arm(candidate, layout=replay_layout()) as built:
            factory, board = _PolicyReplay(stock), _PolicyReplay(built)
            built.run(MOUSE_HEAP_INIT)
            require(board.exchange(P.GET, op), P.GET, 0)
            for replay in (factory, board):
                replay.post_native_mode(mode, x=cpi, y=cpi)
                replay.consume_sensor()
            value = STOCK[recipe]
            assert factory.sensor.registers[LANDING] == value
            native = _native_recipe_prefix(factory, mode, metadata)
            assert board.sensor.events[:len(native)] == native
            reads = board.sensor.events[len(native):]
            assert ("r", *LANDING, value, True) in reads
            assert not [entry for entry in reads if entry[:3] == ("w", *LANDING)]
            assert board.sensor.page == 0
            require(board.exchange(P.GET, op), P.GET, VERIFIED | VALUES.index(value) << 3)

    rejected = ((P.GET, (1, P.SMOOTHING)), (P.GET, (*op, 0)), (P.SET, op),
                (P.SET, (*op, 1)), (P.SET, (*op, 0, 0)))
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = _PolicyReplay(cpu)
        cpu.run(MOUSE_HEAP_INIT)
        for command, payload in rejected:
            assert board.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        assert not board.pending_sensor() and not board.sensor.events
        board.post_native_mode(4)
        board.consume_sensor()
        board.sensor.events.clear()
        board.sensor.registers[LANDING] = 0x13
        require(board.exchange(P.SET, (*op, 0)), P.SET, PENDING)
        assert board.pending_sensor() == 1 and not board.sensor.events
        board.consume_sensor()
        assert board.sensor.registers[LANDING] == 0x90

        for bank_unknown in (False, True):
            def fault(event):
                if bank_unknown:
                    return event == ("w", LANDING[0], 0x7F, 0)
                return event[:3] == ("r", *LANDING)

            board.sensor.fault = fault
            require(board.exchange(P.SET, (*op, 0)), P.SET, PENDING)
            board.consume_sensor()
            require(board.exchange(P.GET, op), P.GET, PENDING | FAILED)
            assert bool(cpu.u32(SENSOR_OWNED)) == bank_unknown
            assert board.sensor.page == (LANDING[0] if bank_unknown else 0)
            board.sensor.fault = None
            board.exchange(P.SET, (*op, 0))
            board.consume_sensor()
            require(board.exchange(P.GET, op), P.GET, VERIFIED | VALUES.index(0x90) << 3)

        cpu.run(landing["begin"])
        cpu.put32(SENSOR_OWNED, 1)
        cpu.put32(SENSOR_BUSY, 1)
        cpu.setreg("basepri", 0x60)
        cpu.uc.mem_write(MAILBOX, b"\xA1" + _packet(P.SET, (*op, 0))[1:])
        assert cpu.preempt((landing["finish"], (0x41,)), (metadata["command"], ()), MOUSE.RD)
        assert cpu.reg("basepri") == 0x60 and not cpu.reg("primask")
        cpu.setreg("basepri", 0)
        cpu.put32(SENSOR_OWNED, 0)
        cpu.put32(SENSOR_BUSY, 0)
        require(board.exchange(P.GET, op), P.GET, PENDING)
        board.consume_sensor()
        require(board.exchange(P.GET, op), P.GET, VERIFIED | VALUES.index(0x90) << 3)
        rebuild_queues(cpu)
        require(board.exchange(P.GET, op), P.GET, PENDING)

    return dict(result="PASS", recipe_cases=len(cases), rejected=len(rejected),
                spi_faults=2, interleaves=1, stock_only=True)
