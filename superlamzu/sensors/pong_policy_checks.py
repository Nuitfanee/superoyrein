"""PONG USB/configuration/PAW worker fixtures and exported image checks."""
import struct

from superlamzu.builds.common import assemble
from superlamzu.config import protocol as P
from superlamzu.config.product_version import version_bytes
from superlamzu.targets.pong_zero import (
    MOUSE, MOUSE_CPI_SITES, MOUSE_HEAP_INIT, MOUSE_POLICY_SITES, MOUSE_RECIPE_SITES, MOUSE_SENSOR_SPI_SITES,
    MOUSE_TIMER_START, MOUSE_WARM_SITES,
)

from . import pong_ceilite as ce, pong_cpi
from .pong_sensor_state import (
    CE_RECIPE, COMMAND_CALL, CONFIG_MUTEX, CONFIG_RELEASED, CONFIG_SIGNAL, CONFIG_WORKER, DEFAULT,
    FIRST_ORIGIN, INGRESS_SOURCE, MAILBOX, MAILBOX_BUSY, NATIVE_INGRESS, POLICY_FIELDS, POST, PROFILE_RATE,
    QUEUE_REBUILD_CALL, RATE_WORK_HANDLER, RATE_WORK_INIT, READY, SECOND_ORIGIN, SENSOR_BUFFER, SENSOR_BUSY,
    SENSOR_OWNED, SENSOR_QUEUE, SENSOR_RELEASED, SENSOR_WORKER, SPI_READY, SPI_READ_BUF, SPI_RX_POINTER,
    SPI_TRANSFER, SPI_TX_POINTER, SPI_WRITE_BUF, SUPPORT, USB_BUFFER, USB_DEVICE, USB_GET, USB_SET,
    WORKER_DISPATCH, WORKER_RELEASE,
)


def replay_layout():
    from superlamzu.platforms.emulation import MemoryLayout
    from superlamzu.targets.pong_zero import MOUSE_RAM_CODE, MOUSE_RAM_DATA

    return MemoryLayout(((0x23000000, 0x30000),), 0x2302E000, 0x2302FF00,
                        ((MOUSE.BASE, 0x23000000, 0x79C), MOUSE_RAM_CODE, MOUSE_RAM_DATA))


def rebuild_queues(cpu):
    """Run the native rebuild at its caller, including installed lifecycle hooks."""
    resume = QUEUE_REBUILD_CALL + 4
    cpu.ends.add(resume)
    try:
        cpu.run(QUEUE_REBUILD_CALL)
        assert cpu.reg("pc") == resume
    finally:
        cpu.ends.remove(resume)


def _packet(command, payload, *, length=None, target=0, group=P.GROUP):
    report = bytearray(64)
    report[2:6] = bytes((target, len(payload) if length is None else length, group, command))
    report[6:6 + len(payload)] = bytes(payload)
    return bytes(report)


class _FeatureReplay:
    """Execute the USB callbacks, copied ingress and native configuration worker."""
    def __init__(self, cpu):
        self.cpu = cpu
        self.notified = 0
        self.locked = False
        cpu.put32(USB_DEVICE, USB_DEVICE)
        cpu.stub(0x230053E8, effect=self.notify)
        cpu.stub(0x0E07B0FC, effect=self.wait)
        cpu.stub(0x0E07AEA0, effect=self.lock)
        cpu.stub(0x0E07AF90, effect=self.unlock)

    def notify(self, cpu):
        assert cpu.reg("r0") == CONFIG_SIGNAL
        self.notified += 1

    def wait(self, cpu):
        assert cpu.reg("r0") == CONFIG_SIGNAL and self.notified == 1
        self.notified -= 1

    def lock(self, cpu):
        assert cpu.reg("r0") == CONFIG_MUTEX and not self.locked
        self.locked = True

    def unlock(self, cpu):
        assert cpu.reg("r0") == CONFIG_MUTEX and self.locked
        self.locked = False

    def _usb(self, callback, count, report_type, second_stack):
        cpu = self.cpu
        args = (USB_DEVICE, report_type, 0, count)
        if not second_stack:
            cpu.put32(cpu.layout.stack, USB_BUFFER)
            return cpu.run(callback, *args, count=10000)
        stack = cpu.layout.stack - 0x8000
        cpu.put32(stack, USB_BUFFER)
        cpu.setreg("sp", stack)
        cpu.setreg("lr", cpu.stop | 1)
        for reg, value in enumerate(args):
            cpu.setreg(f"r{reg}", value)
        cpu.uc.emu_start(callback | 1, cpu.stop, count=10000)
        assert cpu.reg("pc") == cpu.stop
        return cpu.reg("r0")

    def receive(self, raw, *, count=64, report_type=3, second_stack=False):
        self.cpu.uc.mem_write(USB_BUFFER, raw)
        return self._usb(USB_SET, count, report_type, second_stack)

    def consume_report(self, *, stop=CONFIG_RELEASED, count=150000):
        self.cpu.ends.add(stop)
        try:
            self.cpu.run(CONFIG_WORKER, count=count)
        finally:
            self.cpu.ends.remove(stop)
        assert self.cpu.reg("pc") == stop and not self.notified
        assert self.locked == (stop != CONFIG_RELEASED)

    def usb_reply(self, *, second_stack=False):
        self.cpu.uc.mem_write(USB_BUFFER, b"\xA5" * 64)
        assert self._usb(USB_GET, 64, 3, second_stack) == 64
        return bytes(self.cpu.uc.mem_read(USB_BUFFER, 64))

    def exchange(self, command, payload, **transport):
        assert self.receive(_packet(command, payload, **transport)) == 0
        assert self.cpu.byte(MAILBOX_BUSY) and self.notified == 1
        self.consume_report()
        assert not self.cpu.byte(MAILBOX_BUSY)
        return self.usb_reply()


class _SensorReplay:
    """Model wire effects while executing the native PAW SPI wrappers."""
    def __init__(self, cpu):
        self.events, self.registers = [], {}
        self.page = 0
        self.read_register = None
        self.fault = None
        self.committed_thresholds = None
        self.committed_resolution = None
        cpu.put32(SPI_RX_POINTER, SPI_READ_BUF)
        cpu.put32(SPI_TX_POINTER, SPI_WRITE_BUF)
        cpu.put32(0x23009FD4, 1)
        cpu.stub(SPI_TRANSFER, effect=self.transfer)
        cpu.stub(SPI_READY, 1)
        for entry in (0x0E07D880, 0x0E07D868, 0x0E0827C6):
            cpu.stub(entry)

    def check_lock(self, cpu):
        assert cpu.u32(SENSOR_OWNED) == 1
        assert cpu.u32(SENSOR_BUSY) == 1

    def transfer(self, cpu):
        tx, tx_count, rx, rx_count = (cpu.reg(r) for r in ("r0", "r1", "r2", "r3"))
        return self.transfer_args(cpu, tx, tx_count, rx, rx_count)

    def transfer_args(self, cpu, tx, tx_count, rx, rx_count):
        self.check_lock(cpu)
        if tx == SPI_WRITE_BUF:
            assert (tx_count, rx, rx_count) == (1, 0, 0)
            self.read_register = cpu.byte(tx)
            return 0
        assert self.read_register is not None
        wire_reg, self.read_register = self.read_register, None
        reg = wire_reg & 0x7F
        if wire_reg & 0x80:
            assert (tx, tx_count, rx, rx_count) == (SPI_WRITE_BUF + 4, 1, 0, 0)
            value = cpu.byte(tx)
            if not self.accept("w", reg, value):
                return -1
            if reg == 0x7F:
                self.page = value
            elif self.page == 0 and reg == 0x3A and value == 0x5A:
                self.registers.clear()
                self.committed_thresholds = None
                self.committed_resolution = None
            elif self.page == 0 and reg == 0x47 and value == 1:
                self.committed_thresholds = tuple(self.registers.get(k) for k in POLICY_FIELDS[1:])
                self.committed_resolution = tuple(
                    self.registers.get((0, reg)) for reg in pong_cpi.CPI_REGISTERS)
            else:
                self.registers[self.page, reg] = value
            return 0
        assert (tx, tx_count, rx, rx_count) == (0, 0, SPI_READ_BUF, 1)
        value = (self.page if reg == 0x7F else
                 self.registers.get((self.page, reg), 0x80 if reg == 0x6C else 0))
        if not self.accept("r", reg, value):
            return -1
        cpu.uc.mem_write(SPI_READ_BUF, bytes((value,)))
        return 0

    def accept(self, operation, register, value):
        event = (operation, self.page, register, value)
        ok = self.fault is None or not self.fault(event)
        self.events.append((*event, ok))
        return ok

    def fields(self):
        return tuple(self.registers[k] for k in POLICY_FIELDS)


class _PolicyReplay(_FeatureReplay):
    def __init__(self, cpu, *, sensor=_SensorReplay):
        super().__init__(cpu)
        self.sensor = sensor(cpu)
        self.setup_queue()

    def setup_queue(self):
        self.cpu.uc.mem_write(SENSOR_QUEUE, struct.pack(
            "<9I", SENSOR_QUEUE, SENSOR_QUEUE, 12, 10, SENSOR_BUFFER,
            SENSOR_BUFFER + 120, SENSOR_BUFFER, SENSOR_BUFFER, 0))
        for entry in (0x0E07BC04, 0x0E083346, 0x0E08339A):
            self.cpu.stub(entry)

    def pending_sensor(self):
        return self.cpu.u32(SENSOR_QUEUE + 32)

    def post_native_mode(self, mode, *, x=800, y=800):
        self.cpu.uc.mem_write(pong_cpi.REQUEST_Y, struct.pack("<HH", y, x))
        self.cpu.uc.mem_write(READY, b"\1")
        assert self.cpu.run(0x0E07C5F0, mode, 0, 0, 0) == 0

    def post_sensor_event(self, event, input1=0, input2=0):
        message = SENSOR_BUFFER + 0x100
        self.cpu.uc.mem_write(message, struct.pack("<III", event, input1, input2))
        assert self.cpu.run(POST, message, 0, 0, 0) == 0

    def native_rate_job(self, mode, *, alternate=False, simulate_period=True):
        cpu = self.cpu
        cpu.run(RATE_WORK_INIT)
        cpu.uc.mem_write(FIRST_ORIGIN, bytes((not alternate,)))
        cpu.uc.mem_write(SECOND_ORIGIN, bytes((alternate,)))
        cpu.uc.mem_write(PROFILE_RATE, bytes((mode,)))
        for service in (0x0E07D766, 0x0E06DF54, 0x0E071EA0):
            cpu.stub(service)
        if simulate_period:
            cpu.stub(0x0E06C0A4)
        return cpu.u32(RATE_WORK_HANDLER) & ~1, (RATE_WORK_HANDLER - 4,)

    def set_native_rate(self, rate, *, alternate=False):
        entry, args = self.native_rate_job(rate, alternate=alternate)
        self.cpu.run(entry, *args)
        assert self.cpu.byte(ce.RATE) == rate

    def consume_sensor(self):
        assert self.pending_sensor()
        self.cpu.ends.add(SENSOR_RELEASED)
        try:
            self.cpu.run(SENSOR_WORKER, count=150000)
        finally:
            self.cpu.ends.remove(SENSOR_RELEASED)
        assert self.cpu.reg("basepri") == 0 and self.cpu.reg("primask") == 0
        assert self.cpu.reg("pc") == SENSOR_RELEASED


def _verify_hooks(candidate, original, hooks):
    if not __debug__:
        raise RuntimeError("PONG Mouse SLZ1 verification requires Python without -O")
    for site, entry, source, runtime in hooks:
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError("PONG Mouse SLZ1 entry is outside the APP tail")
        before = MOUSE_POLICY_SITES.get(site) or MOUSE_RECIPE_SITES.get(site) or MOUSE_CPI_SITES[site]
        after = assemble(source, runtime)
        if original.get(site, len(before)) != before or candidate.get(site, len(after)) != after:
            raise ValueError(f"PONG Mouse SLZ1 replay requires the recorded hook at {site:#x}")


def _slz1_hooks(metadata):
    ingress, command = (metadata[name] for name in ("ingress", "command"))
    return (
        (INGRESS_SOURCE, ingress, ("ldr.w pc,[pc,#0]", f".word {ingress | 1:#x}"), NATIVE_INGRESS),
        (COMMAND_CALL, command, f"bl #{command:#x}", COMMAND_CALL),
    )


def _native_recipe_prefix(factory, mode, metadata):
    events = factory.sensor.events
    if mode != 5 or "cpi" not in metadata:
        return events
    # In m5, the checked CPI restore replaces just the last native writes.
    assert [event[:3] for event in events[-5:]] == [
        ("w", 0, reg) for reg in (*pong_cpi.CPI_REGISTERS, pong_cpi.CPI_COMMIT_REGISTER)]
    return events[:-5]


def _verify_readonly(candidate, original, metadata, op, payload):
    from superlamzu.platforms.emulation import Arm

    _verify_hooks(candidate, original, _slz1_hooks(metadata))
    command = metadata["command"]
    good = _packet(P.GET, (0, op))
    reply = bytes((0xA1, 0, 0, len(payload), P.GROUP, P.GET, *payload)).ljust(64, b"\0")
    invalid = ((P.SET, (0, op)), (P.GET, (1, op)), (P.GET, (0, op, 1)))
    # Group0 GET 0x81 length 16 is the original driver GetFW request.
    native = ((0x81, (), dict(group=0, length=16)), (P.GET, (), {}),
              (P.GET, (0, op), dict(length=1)), (P.SET, (0, P.STATS), {}))
    layout = replay_layout()
    with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
        factory, built = _FeatureReplay(stock), _FeatureReplay(patched)
        assert factory.exchange(P.GET, (0, op)) != reply
        assert built.exchange(P.GET, (0, op)) == reply
        for cmd, args in invalid:
            assert built.exchange(cmd, args) == b"\xA2" + _packet(cmd, args)[1:]
        for cmd, args, transport in native:
            assert built.exchange(cmd, args, **transport) == factory.exchange(cmd, args, **transport)
        for target in (1, 2, 3):
            assert built.receive(_packet(P.GET, (0, op), target=target)) == 0
            assert not patched.byte(MAILBOX_BUSY) and not built.notified
        assert built.receive(_packet(P.GET, (0, op), length=59)) == 0
        assert built.receive(good, count=63) == (-134 & 0xFFFFFFFF)
        assert not patched.byte(MAILBOX_BUSY) and not built.notified

        assert built.receive(good) == 0
        built.consume_report(stop=command)
        assert patched.byte(MAILBOX_BUSY) and patched.byte(MAILBOX) == 0xA0
        saved = patched.uc.context_save()
        assert built.receive(_packet(0xFF, (), group=0), second_stack=True) == 0
        pending = built.usb_reply(second_stack=True)
        assert pending[0] == 0xA0 and patched.byte(MAILBOX_BUSY) and not built.notified
        patched.uc.context_restore(saved)
        patched.ends.add(CONFIG_RELEASED)
        patched.uc.emu_start(command | 1, patched.stop, count=20000)
        assert patched.reg("pc") == CONFIG_RELEASED and not built.locked
        assert not patched.byte(MAILBOX_BUSY) and built.usb_reply() == reply
    return dict(result="PASS", commands=1 + len(invalid), native_commands=len(native),
                admission_rejections=5, interleaves=1)


def verify_version(candidate, original, *, metadata):
    """Replay the exported Mouse version and preserved native HID behavior."""
    return dict(**_verify_readonly(candidate, original, metadata, P.PRODUCT_VERSION,
                                   bytes((0, P.PRODUCT_VERSION, *version_bytes('PONG_ZERO')))),
                version=list(version_bytes('PONG_ZERO')))


def verify_capabilities(candidate, original, *, metadata):
    """Replay the exported Mouse CAPS GET and check its declared support."""
    # Use installed owners and the PONG native range, independent of the
    # builder's option flags and of other mice's default CPI ceiling.
    flags = 0
    for key, mask in (("fps", P.F_FPS | P.F_FPS_CUSTOM), ("debounce", P.F_DB),
                      ("smoothing", P.F_SMOOTHING), ("motion_path", P.F_MOTION_PATH),
                      ("lock_timing", P.F_LOCK | P.F_IDLE_TRACKING),
                      ("saved_settings", P.F_ADV_SAVED)):
        if key in metadata:
            flags |= mask
    payload = P.capabilities(flags, preset_count=1, cpi_max=30000)
    return dict(**_verify_readonly(candidate, original, metadata, P.CAPS, payload),
                capabilities=P.decode_capabilities(payload))


def _assert_recipe(board, effect, control, state, revision, mode=0):
    key = (0, P.SENSOR_RECIPE)
    raw = board.exchange(P.GET, key)
    assert raw[:10] == bytes((0xA1, 0, 0, 13, P.GROUP, P.GET, *key, P.SENSOR_RECIPE_VERSION, 0x0F))
    assert raw[10:19] == (bytes((effect, control, P.RECIPE_STATES.index(state), mode))
                          + revision.to_bytes(4, "little") + b"\0")
    assert P.encode_recipe(P.decode_recipe(raw[6:19])["requested"]) == (P.SENSOR_RECIPE_VERSION, effect, control)


def _verify_optics_overrides(candidate, original, *, metadata):
    from itertools import product

    from superlamzu.platforms.emulation import Arm
    from . import pong_fps
    from .pong_sensor_state import RIPPLE_CHOICE

    landing = {2: (0x90, 0x90, 1, 0x9C), 3: (4, 4, 1, 0x9C), 4: (2, 2, 10, 16)}
    landing_fields = ((0x0C, 0x4D), (0x18, 0x54), (0, 0x78), (0, 0x79))
    ripple = (0x0D, 0x4F)
    deadzone = (6, 0x6B)
    downshift = ((5, 0x44), (0, 0x4F), (0, 0x4E), (0, 0x52), (0, 0x51))
    fields = (*landing_fields, ripple, deadzone, *downshift)
    strobe_fields = (ripple, *downshift)
    key = (0, P.SENSOR_RECIPE)

    def choices(land, high, dead, down):
        values = dict(zip(landing_fields, landing.get(land, ())))
        if high:
            values[ripple] = (0, 0x80, 0x81, 0x82)[high - 1]
        if dead:
            values[deadzone] = 0 if dead == 1 else 0x3F
        if down:
            values.update(zip(downshift, (0x45, 0x57, 2, 0x57, 2), strict=True))
        return values

    def writes(events):
        return [(page, register, value) for op, page, register, value, ok in events
                if op == "w" and register != 127 and ok]

    layout = replay_layout()
    with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as built:
        assert built.run(MOUSE_HEAP_INIT) == 0
        factory, board = _PolicyReplay(stock), _PolicyReplay(built)
        for replay in (factory, board):
            replay.sensor.registers.update({(0x18, 0x54): 0x27, ripple: 0x80})
            replay.post_native_mode(1)
            replay.consume_sensor()
        assert board.sensor.events == factory.sensor.events
        snapshot = metadata["recipe"]["landing_snapshot"]
        assert bytes(built.uc.mem_read(snapshot, 4)) == bytes(4)
        previous = {}
        revision = 0

        def assert_fields(selected):
            for field in fields:
                wanted = selected.get(field, factory.sensor.registers[field])
                assert board.sensor.registers[field] == wanted, (field, wanted, board.sensor.registers[field])
            assert board.sensor.page == 0 and not built.u32(SENSOR_OWNED)
            assert not board.pending_sensor()

        def select(options, mode):
            nonlocal previous, revision
            land, high, dead, down = options
            effect = land | high << 3 | dead << 6
            values = choices(*options)
            touched = previous.keys() | values.keys()
            board.sensor.events.clear()
            board.exchange(P.SET, (*key, P.SENSOR_RECIPE_VERSION, effect, down))
            revision += 1
            _assert_recipe(board, effect, down, "pending" if touched else "stock", revision)
            assert not board.sensor.events and board.pending_sensor() == 1
            board.consume_sensor()
            expected = [(*k, values.get(k, factory.sensor.registers[k])) for k in fields if k in touched]
            if any(k in touched for k in strobe_fields):
                expected.append((0, 0x47, 1))
            assert writes(board.sensor.events) == expected, (options, board.sensor.events)
            if not touched:
                assert not board.sensor.events
            assert_fields(values)
            _assert_recipe(board, effect, down, "verified" if values else "stock", revision, mode if values else 0)
            previous = values

        board.sensor.events.clear()
        board.sensor.fault = lambda event: event[:3] == ("r", 0x18, 0x54)
        board.exchange(P.SET, (*key, P.SENSOR_RECIPE_VERSION, 2, 0))
        board.consume_sensor()
        revision += 1
        _assert_recipe(board, 2, 0, "failed", revision)
        assert not writes(board.sensor.events)
        assert_fields({})
        board.sensor.fault = None

        matrix = tuple(product((0, 2, 3, 4), range(5), (0, 1, 3), (0, 1)))
        for options in matrix:
            select(options, 0x11)
        selected, effect = matrix[-1], 4 | 4 << 3 | 3 << 6
        assert bytes(built.uc.mem_read(snapshot, 4)) == bytes(factory.sensor.registers[k] for k in landing_fields)
        rebuild_queues(built)
        _assert_recipe(board, effect, 1, "verified", revision, 0x11)
        assert bytes(built.uc.mem_read(snapshot, 4)) == bytes(factory.sensor.registers[k] for k in landing_fields)

        def native(operation, *, unchanged=False):
            for replay in (factory, board):
                replay.sensor.events.clear()
                operation(replay)
                replay.consume_sensor()
            actual, expected = board.sensor.events, factory.sensor.events
            assert (actual == expected if unchanged else actual[:len(expected)] == expected), (actual, expected)
            assert_fields(previous)

        for flag in (0x100, 0, 0x100):
            for replay in (factory, board):
                replay.sensor.events.clear()
                replay.post_sensor_event(7, flag)
                replay.consume_sensor()
                assert replay.cpu.byte(RIPPLE_CHOICE) == bool(flag)
            assert not board.sensor.events, board.sensor.events
            assert writes(factory.sensor.events) == [(0x0D, 0x4F, 0x82 if flag else 0x80)]
            assert_fields(previous)
        native(lambda replay: replay.post_sensor_event(5, 2), unchanged=True)
        native(lambda replay: replay.post_sensor_event(9, 1))
        native(lambda replay: replay.post_sensor_event(9, 0), unchanged=True)

        for mode, x, via_cpi in ((0x41, 800, False), (0x42, 7000, False), (0x41, 50, True),
                                 (0x53, 800, False), (0x41, 800, False),
                                 (0x21, 800, False), (0x31, 800, False)):
            if via_cpi:
                wanted_fps = (61, 9, 2)
                board.exchange(P.SET, (0, P.FPS_CUSTOM, *wanted_fps))
                board.consume_sensor()
                native(lambda replay: replay.cpu.run(pong_cpi.NATIVE_REQUEST, x, 800))
                assert tuple(board.sensor.registers[k] for k in pong_fps.TIMING_REGISTERS) == wanted_fps
                assert board.sensor.committed_resolution == factory.sensor.committed_resolution
                board.exchange(P.SET, (0, P.FPS, 0))
                board.consume_sensor()
            else:
                native(lambda replay: replay.post_native_mode(mode >> 4, x=x))
            _assert_recipe(board, effect, 1, "verified", revision, mode)
            select((0, 0, 0, 0), mode)
            select(selected, mode)
        select((0, 0, 0, 0), 0x31)
        for event, argument in ((7, 0), (5, 1), (9, 1), (9, 0)):
            native(lambda replay: replay.post_sensor_event(event, argument), unchanged=True)

    return dict(recipe_combinations=len(matrix), recipe_stock_restores=8, landing_snapshot_failure=True,
                native_optics_preserved=True)


def _verify_landing_sleep(candidate, original, *, metadata):
    from superlamzu.platforms.emulation import Arm
    from . import pong_recipe
    from .pong_warm_exit_checks import _SleepReplay

    recipe = (0, P.SENSOR_RECIPE, P.SENSOR_RECIPE_VERSION)
    fields = ((0x0C, 0x4D), (0x18, 0x54), (0, 0x78), (0, 0x79))
    cases = ((False, 4, 2, False), (True, 4, 2, False), (False, 5, 4, True), (True, 5, 4, True))
    layout = replay_layout()
    for deep, first_mode, effect, clear_before_mode in cases:
        with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as built:
            assert built.run(MOUSE_HEAP_INIT) == 0
            factory, board = _SleepReplay(stock), _SleepReplay(built)
            snap_dirty = metadata["recipe"]["state"] + pong_recipe.SNAPSHOT_DIRTY

            def read_fields(replay):
                return tuple(replay.sensor.registers[field] for field in fields)

            for replay in (factory, board):
                replay.sensor.registers[0x18, 0x54] = 0x27
                assert replay.cpu.run(MOUSE_TIMER_START) == 1
                replay.post_native_mode(1)
                replay.consume_sensor()
            board.exchange(P.SET, (*recipe, effect, 0))
            board.consume_sensor()
            selected = (0x90, 0x90, 1, 0x9C) if effect == 2 else (2, 2, 10, 16)
            assert read_fields(board) == selected and not built.byte(snap_dirty)

            for replay in (factory, board):
                replay.sensor.events.clear()
                replay.sleep(deep=deep)
                replay.wake()
            assert board.sensor.events == factory.sensor.events
            assert built.byte(snap_dirty) == (0 if deep else pong_recipe.SNAP_REST)

            wanted = 0 if clear_before_mode else effect
            if clear_before_mode:
                board.sensor.events.clear()
                board.exchange(P.SET, (*recipe, 0, 0))
                board.consume_sensor()
                _assert_recipe(board, 0, 0, "pending", 2)
                assert not board.sensor.events
                assert built.byte(snap_dirty) == (0 if deep else pong_recipe.SNAP_REST)

            for replay in (factory, board):
                replay.sensor.events.clear()
                replay.post_native_mode(first_mode)
                replay.consume_sensor()
            assert board.sensor.events[:len(factory.sensor.events)] == factory.sensor.events
            if wanted:
                _assert_recipe(board, wanted, 0, "verified", 1, 0x41)
                assert read_fields(board) == selected
                board.exchange(P.SET, (*recipe, 0, 0))
                board.consume_sensor()
            _assert_recipe(board, 0, 0, "stock", 2)
            assert read_fields(board) == read_fields(factory), (deep, first_mode, read_fields(board), read_fields(factory))
            assert not built.byte(snap_dirty) and board.sensor.page == 0 and not built.u32(SENSOR_OWNED)
    return len(cases)


def verify_lean(candidate, original, *, metadata):
    """Compare actual .11 worker SPI with stock, then exercise opt-in work."""
    from superlamzu.platforms.emulation import Arm
    from . import pong_fps, pong_recipe
    from .paw3950 import encode_xy
    from .pong_sensor_state import NATIVE_BSS_CLEAR, SENSOR_BUSY
    from .pong_warm_checks import _verify_healthy
    from .pong_warm_exit_checks import SHUTDOWN_RETURN, STANDBY_RETURN, _SleepReplay

    policy = metadata["policy"]
    dispatch, release = policy["dispatch"], policy["release"]
    standby_site, standby = (metadata["recipe"][k] for k in ("landing_standby_write", "landing_standby"))
    _verify_hooks(candidate, original, _slz1_hooks(metadata) + (
        (WORKER_DISPATCH, dispatch, (f"b.w #{dispatch:#x}", "nop", "nop"), WORKER_DISPATCH),
        (WORKER_RELEASE, release, f"bl #{release:#x}", WORKER_RELEASE),
        (standby_site, standby, f"bl #{standby:#x}", standby_site),
    ))
    stock_sites = MOUSE_CPI_SITES | MOUSE_SENSOR_SPI_SITES | MOUSE_WARM_SITES
    stock_sites[0x0E07CD56] = MOUSE_POLICY_SITES[0x0E07CD56]
    for site, raw in stock_sites.items():
        assert original.get(site, len(raw)) == candidate.get(site, len(raw)) == raw

    layout = replay_layout()
    with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as built:
        built.uc.mem_write(policy["state"], b"\xff" * policy["state_bytes"])
        built.run(NATIVE_BSS_CLEAR, count=250000)
        assert built.uc.mem_read(policy["state"], policy["state_bytes"]) == bytes(policy["state_bytes"])
        factory, board = _PolicyReplay(stock), _PolicyReplay(built)
        recipe = (0, P.SENSOR_RECIPE)
        fps = (0, P.FPS)
        custom = (0, P.FPS_CUSTOM)

        def recipe_status(state, control, revision, mode=0):
            _assert_recipe(board, 0, control, state, revision, mode)

        def fps_status(wanted, requested, applied, pending):
            assert board.exchange(P.GET, custom)[6:18] == bytes(
                (*custom, requested, applied, pending, *wanted, 0, 0, 0, 0))

        assert built.run(MOUSE_HEAP_INIT) == 0
        recipe_status("stock", 0, 0)
        reserved = (1, 5, 6, 7, 5 << 3, 6 << 3, 7 << 3, 2 << 6)
        invalid = ((P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, e, 0)) for e in reserved)
        for command, payload in (*invalid, (P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, 0, 2)),
                                 (P.SET, (*recipe, 2, 0, 0)), (P.SET, (*recipe, 1, 0, 0, 0)),
                                 (P.GET, (*recipe, 0))):
            assert board.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        for op in (P.SENSOR_POLICY, P.SMOOTHING):
            assert board.exchange(P.GET, (0, op)) == factory.exchange(P.GET, (0, op))
        assert not board.pending_sensor()

        for mode, expected in pong_fps.STOCK_TIMING:
            sensor_mode, variant = divmod(mode, 16)
            for replay in (factory, board):
                replay.sensor.events.clear()
                replay.post_native_mode(sensor_mode, x=7000 if mode == 0x42 else 800)
                replay.consume_sensor()
                assert tuple(replay.sensor.registers[k] for k in pong_fps.TIMING_REGISTERS) == expected
                assert replay.sensor.page == 0
            assert board.sensor.events == factory.sensor.events, (sensor_mode, variant)
            recipe_status("stock", 0, 0)
            fps_status((0, 0, 0), 0, 0, 0)

        for replay in (factory, board):
            replay.post_native_mode(4)
            replay.consume_sensor()
        cpi_cases = ((7000, 800), (800, 7000), (6950, 6999), (30000, 50))
        for x, y in cpi_cases:
            for replay in (factory, board):
                replay.sensor.events.clear()
                replay.cpu.run(pong_cpi.NATIVE_REQUEST, x, y)
                replay.consume_sensor()
                assert replay.sensor.committed_resolution == encode_xy(x // 50 * 50, y // 50 * 50)
                assert not replay.cpu.u32(SENSOR_OWNED)
            assert board.sensor.events == factory.sensor.events

        # No field SPI occurs until the serialized worker dequeues the request.
        board.sensor.events.clear()
        board.exchange(P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, 0, 1))
        recipe_status("pending", 1, 1)
        assert not board.sensor.events and board.pending_sensor() == 1
        board.consume_sensor()
        assert board.sensor.fields() == pong_recipe.DOWNSHIFT_OVERRIDE
        recipe_status("verified", 1, 1, 0x42)
        rebuild_queues(built)
        recipe_status("verified", 1, 1, 0x42)

        for wanted in ((31, 4, 4), (61, 9, 2)):
            board.sensor.events.clear()
            board.exchange(P.SET, (*custom, *wanted))
            fps_status(wanted, P.CUSTOM_FPS_ID, 0, 1)
            assert not board.sensor.events and board.pending_sensor() == 1
            board.consume_sensor()
            overlay_spi = board.sensor.events
            assert [(page, register, value) for op, page, register, value, ok in overlay_spi
                    if op == "w" and register != 127 and ok] == [
                        (6, 0x53, wanted[1]), (6, 0x62, wanted[2]), (7, 0x42, wanted[0])]
            assert not any(event[0] == "r" for event in overlay_spi)
            fps_status(wanted, P.CUSTOM_FPS_ID, P.CUSTOM_FPS_ID, 0)
        board.sensor.events.clear()
        built.run(pong_cpi.NATIVE_REQUEST, 50, 800)
        board.consume_sensor()
        assert board.sensor.committed_resolution == encode_xy(50, 800)
        assert board.sensor.fields() == pong_recipe.DOWNSHIFT_OVERRIDE
        assert tuple(board.sensor.registers[k] for k in pong_fps.TIMING_REGISTERS) == wanted
        recipe_status("verified", 1, 1, 0x41)
        fps_status(wanted, P.CUSTOM_FPS_ID, P.CUSTOM_FPS_ID, 0)

        for event in (1, 10):
            built.uc.mem_write(0x2300D957, b"\xB7\0")
            built.stub(0x0E07CBB0, 0)
            board.sensor.events.clear()
            board.post_sensor_event(event)
            board.consume_sensor()
            assert not board.sensor.events and not board.pending_sensor()
            recipe_status("pending", 1, 1)
            fps_status(wanted, P.CUSTOM_FPS_ID, 0, 1)
            board.post_native_mode(4)
            board.consume_sensor()
            recipe_status("verified", 1, 1, 0x41)
            fps_status(wanted, P.CUSTOM_FPS_ID, P.CUSTOM_FPS_ID, 0)

        board.sensor.fault = lambda event: event[:3] == ("w", 6, 0x53)
        board.exchange(P.SET, (*custom, *wanted))
        board.consume_sensor()
        fps_status(wanted, P.CUSTOM_FPS_ID, 0, 1)
        assert board.sensor.page == 0 and not built.u32(SENSOR_OWNED)
        board.sensor.fault = None

        board.exchange(P.SET, (*fps, 0))
        board.exchange(P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, 0, 0))
        board.consume_sensor()
        board.consume_sensor()
        assert board.sensor.fields() == (5, 0x4F, 0, 0x4F, 0)
        assert tuple(board.sensor.registers[k] for k in pong_fps.TIMING_REGISTERS) == dict(pong_fps.STOCK_TIMING)[0x41]
        assert board.sensor.page == 0
        recipe_status("stock", 0, 2)
        fps_status(wanted, 0, 0, 0)

        generation = metadata["recipe"]["generation"]
        state = metadata["recipe"]["state"]
        built.put32(generation, 0xFFFFFFFF)
        built.uc.mem_write(state, bytes((1, 0, pong_recipe.PENDING)))
        built.uc.mem_write(MAILBOX, _packet(P.SET, (*recipe, P.SENSOR_RECIPE_VERSION, 0, 0)))
        built.put32(SENSOR_OWNED, 1)
        built.put32(SENSOR_BUSY, 1)
        assert built.preempt((metadata["recipe"]["finish"], (0x41, pong_recipe.MODE_RELOAD)),
                             (metadata["recipe"]["command"], (MAILBOX,)), MOUSE.WR)
        assert not built.reg("primask") and not built.reg("basepri")
        built.put32(SENSOR_OWNED, 0)
        built.put32(SENSOR_BUSY, 0)
        assert not built.u32(generation)
        recipe_status("pending", 0, 0)
        assert board.pending_sensor() == 1
        board.consume_sensor()
        recipe_status("stock", 0, 0)
        assert board.sensor.fields() == (5, 0x4F, 0, 0x4F, 0)

    _verify_healthy(candidate, original)
    for deep, entry in ((False, STANDBY_RETURN), (True, SHUTDOWN_RETURN)):
        traces = []
        for image in (original, candidate):
            with Arm(image, layout=layout) as cpu:
                replay = _SleepReplay(cpu)
                assert cpu.run(MOUSE_TIMER_START) == 1
                cpu.uc.mem_write(READY, b"\1")
                replay.sleep(deep=deep)
                assert replay.exits == [(entry, int(not deep))]
                assert not cpu.byte(policy["state"] + pong_recipe.SNAPSHOT_DIRTY)
                traces.append(replay.sensor.events)
        assert traces[0] == traces[1]

    optics = _verify_optics_overrides(candidate, original, metadata=metadata)
    optics["landing_sleep_restores"] = _verify_landing_sleep(candidate, original, metadata=metadata)
    return dict(result="PASS", native_recipes=len(pong_fps.STOCK_TIMING), native_cpi_cases=len(cpi_cases),
                native_spi_and_pm_sites=len(stock_sites), custom_recipes=2, fps_write_failure=True,
                generation_interleaves=1, interrupted_reloads=2, native_sleep_modes=2, native_warm_wake=True,
                supported=pong_recipe.CAPABILITIES, stock_default=True, fps_readback=False,
                recipe_readback=True, **optics)


def verify_policy(candidate, original, *, metadata):
    """Verify the two installed OP22 options on the exported Mouse image."""
    from superlamzu.platforms.emulation import Arm

    policy = metadata["policy"]
    dispatch, commit5, release, warm, rate_edge = (
        policy[k] for k in ("dispatch", "commit5", "release", "warm", "rate_edge"))
    commit_site = policy["commit_site"]
    _verify_hooks(candidate, original, _slz1_hooks(metadata) + (
        (WORKER_DISPATCH, dispatch, (f"b.w #{dispatch:#x}", "nop", "nop"), WORKER_DISPATCH),
        (commit_site, commit5, f"b.w #{commit5:#x}", commit_site),
        (WORKER_RELEASE, release, f"bl #{release:#x}", WORKER_RELEASE),
        (QUEUE_REBUILD_CALL, warm, f"bl #{warm:#x}", QUEUE_REBUILD_CALL),
        (ce.RATE_POINTER, rate_edge, f".word {rate_edge | 1:#x}", ce.RATE_POINTER),
    ))

    get = (0, P.SENSOR_POLICY)
    corrected = (0x45, 0x57, 2, 0x57, 2)

    def confirm(reply, command, requested, active, state, recipe):
        expected = bytes((0xA1, 0, 0, 8, P.GROUP, command, *get,
                          P.SENSOR_POLICY_VERSION, SUPPORT, requested, active, state, recipe))
        assert reply == expected.ljust(64, b"\0")

    layout = replay_layout()
    cases = ((1, 800, 800, 0x11), (2, 800, 800, 0x21), (3, 800, 800, 0x31),
             (4, 6999, 6999, 0x41), (4, 6999, 7000, 0x42), (5, 30000, 30000, 0x53))
    for mode, x, y, recipe in cases:
        with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
            factory, built = _PolicyReplay(stock), _PolicyReplay(patched)
            confirm(built.exchange(P.GET, get), P.GET, DEFAULT, 0, 1, 0)
            for board in (factory, built):
                board.post_native_mode(mode, x=x, y=y)
                assert board.pending_sensor() == 1
                board.consume_sensor()
                assert board.pending_sensor() == 0 and board.sensor.page == 0
            native = _native_recipe_prefix(factory, mode, metadata)
            assert built.sensor.events[:len(native)] == native
            assert built.sensor.fields() == corrected
            assert built.sensor.committed_thresholds == corrected[1:]
            confirm(built.exchange(P.GET, get), P.GET, DEFAULT, P.TUNE_FIX_AB, 2, recipe)
            built.sensor.events.clear()
            confirm(built.exchange(P.SET, (*get, SUPPORT, 0)), P.SET, 0, 0, 1, recipe)
            assert built.pending_sensor() == 1 and not built.sensor.events
            built.consume_sensor()
            assert built.sensor.fields() == factory.sensor.fields()
            assert built.sensor.committed_thresholds == factory.sensor.committed_thresholds
            assert built.sensor.page == 0
            confirm(built.exchange(P.GET, get), P.GET, 0, 0, 2, recipe)

    ce_cases = ((32, 4, 800, 0x41), (64, 4, 800, 0x41), (32, 4, 7000, 0x42),
                (64, 4, 7000, 0x42), (32, 5, 800, 0x53), (64, 5, 800, 0x53),
                (1, 4, 800, 0x41), (128, 4, 800, 0x41))
    ce_fields = tuple(row[:2] for row in ce.CE_ROWS)
    for rate, mode, x, recipe in ce_cases:
        with Arm(original, layout=layout) as stock, Arm(candidate, layout=layout) as patched:
            factory, built = _PolicyReplay(stock), _PolicyReplay(patched)
            ce_active = rate in (32, 64) and recipe == CE_RECIPE
            for board in (factory, built):
                board.set_native_rate(rate, alternate=rate == 64)
                board.post_native_mode(mode, x=x)
                board.consume_sensor()
            native = _native_recipe_prefix(factory, mode, metadata)
            assert built.sensor.events[:len(native)] == native
            writes = tuple(event[1:4] for event in built.sensor.events[len(native):]
                           if event[0] == "w" and event[1:3] in ce_fields)
            assert writes == (tuple((bank, reg, enabled) for bank, reg, _, enabled in ce.CE_ROWS)
                              if ce_active else ())
            active = SUPPORT if ce_active else P.TUNE_FIX_AB
            confirm(built.exchange(P.GET, get), P.GET, DEFAULT, active, 2, recipe)
            if ce_active:
                confirm(built.exchange(P.SET, (*get, P.TUNE_CE_LITE, 0)), P.SET,
                        P.TUNE_FIX_AB, 0, 1, recipe)
                built.consume_sensor()
                assert all(built.sensor.registers[field] == factory.sensor.registers[field] for field in ce_fields)
                confirm(built.exchange(P.GET, get), P.GET, P.TUNE_FIX_AB, P.TUNE_FIX_AB, 2, recipe)
                confirm(built.exchange(P.SET, (*get, P.TUNE_CE_LITE, P.TUNE_CE_LITE)), P.SET,
                        DEFAULT, 0, 1, recipe)
                built.consume_sensor()
                confirm(built.exchange(P.GET, get), P.GET, DEFAULT, SUPPORT, 2, recipe)

    bad = ((P.GET, (*get, 0)), (P.SET, (*get, 0, 0)),
           (P.SET, (*get, 2, 2)), (P.SET, (*get, P.TUNE_FIX_AB, P.TUNE_CE_LITE)))
    with Arm(candidate, layout=layout) as cpu:
        built = _PolicyReplay(cpu)
        for command, payload in bad:
            assert built.exchange(command, payload) == b"\xA2" + _packet(command, payload)[1:]
        assert not built.pending_sensor() and not built.sensor.events
        built.sensor.fault = lambda event: event == ("r", 0, 0x4F, 0x57)
        built.post_native_mode(1)
        built.consume_sensor()
        assert built.sensor.page == 0 and cpu.u32(SENSOR_OWNED) == 0
        confirm(built.exchange(P.GET, get), P.GET, DEFAULT, 0, 3, 0x11)
        blocked = False

        def unknown_page(event):
            nonlocal blocked
            if event == ("w", 5, 0x44, 0x45):
                blocked = True
            return blocked and event == ("w", 5, 0x7F, 0)

        built.sensor.fault = unknown_page
        built.post_native_mode(1)
        built.consume_sensor()
        assert built.sensor.page == 5 and cpu.u32(SENSOR_OWNED) == 1
        confirm(built.exchange(P.GET, get), P.GET, DEFAULT, 0, 3, 0x11)
        built.sensor.fault = None
        confirm(built.exchange(P.SET, (*get, SUPPORT, SUPPORT)), P.SET, SUPPORT, 0, 1, 0x11)
        built.consume_sensor()
        assert built.sensor.page == 0 and cpu.u32(SENSOR_OWNED) == 0
        confirm(built.exchange(P.GET, get), P.GET, DEFAULT, P.TUNE_FIX_AB, 2, 0x11)

        apply, finish = (policy[k] for k in ("apply", "finish"))
        publish = finish + candidate.get(finish, apply - finish).rindex(b"\xef\xf3\x10\x8c")
        cpu.put32(SENSOR_OWNED, 1)
        cpu.put32(SENSOR_BUSY, 1)
        cpu.setreg("basepri", 0x60)
        cpu.uc.mem_write(MAILBOX, _packet(P.SET, (*get, SUPPORT, 0)))
        assert cpu.preempt((apply, (0x11,)), (metadata["command"], ()), publish)
        assert cpu.reg("basepri") == 0x60 and cpu.reg("primask") == 0
        cpu.setreg("basepri", 0)
        cpu.put32(SENSOR_BUSY, 0)
        confirm(built.exchange(P.GET, get), P.GET, 0, 0, 1, 0x11)
        built.consume_sensor()
        confirm(built.exchange(P.GET, get), P.GET, 0, 0, 2, 0x11)
    with Arm(candidate, layout=layout) as cpu:
        built = _PolicyReplay(cpu)
        built.set_native_rate(32)
        built.post_native_mode(4)
        built.consume_sensor()
        confirm(built.exchange(P.GET, get), P.GET, DEFAULT, SUPPORT, 2, CE_RECIPE)
        command = metadata["command"]
        rate = built.native_rate_job(128)
        cpu.uc.mem_write(MAILBOX, b"\xA1" + _packet(P.GET, get)[1:])
        assert cpu.preempt(rate, (command, ()), 0x0E06E252)
        confirm(bytes(cpu.uc.mem_read(MAILBOX, 64)), P.GET, DEFAULT, 0, 1, CE_RECIPE)
        assert built.pending_sensor() == 1
        built.consume_sensor()
        confirm(built.exchange(P.GET, get), P.GET, DEFAULT, P.TUNE_FIX_AB, 2, CE_RECIPE)
    return dict(result="PASS", supported=SUPPORT, default=DEFAULT, recipe_cases=len(cases),
                ceilite_cases=len(ce_cases), payload_rejections=len(bad), spi_faults=2, interleaves=2)
