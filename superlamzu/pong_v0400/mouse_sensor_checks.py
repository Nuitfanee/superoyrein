"""Replay .04.00 Feature commands and native sensor, profile, and MRAM code."""

from itertools import product
from struct import pack

from unicorn import UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.config import pong_saved, pong_settings, protocol as P, saved_v10
from superlamzu.platforms.emulation import Arm
from superlamzu.platforms.thumb import call
from superlamzu.sensors import pong_fps
from superlamzu.targets import pong_zero_0400 as T

from . import mouse_sensor as N
from .mouse_checks import FeatureReplay, _packet


SENSOR_BUFFER, SPI_IN, SPI_OUT = 0x2302B000, 0x2302C000, 0x2302C010
SCRATCH = 0x2302D000
SPI_TRANSFER, SENSOR_RELEASED = 0x0E06B898, 0x0E07CFF8
PROFILE_RAM, FACTORY_PROFILES, PROFILE_SIZE = 0x230063D0, 0x0E085B90, 688
PROFILE_FLASH, SAVE_RECORD = 0x0E1A7000, 0x0E1A72B0
BACKEND_READ, BACKEND_WRITE = 0x0E081EC6, 0x0E081EEC
NATIVE_SAVE, NATIVE_RESET, BEFORE_RESET = 0x0E070BCC, 0x0E070C34, 0x0E070C74
DRIVER_ID, PAW3950, LOD_CHOICE = 0x23009BCC, 0x0E0866A0, 0x2300BBFD
SET_LOD, GET_LOD, LOD_REG = 0x08, 0x88, (0x18, 0x7A)
STOCK_LOD = {0x87: 0x00, 0x01: 0x85, 0x02: 0x8F}
LOD_SCHEDULE, CONFIG_INIT_SCHEDULE = 0x0E070D68, 0x0E070D2C
DELAYED_WORK, PROFILE_JOB, INIT_PROFILE_JOB = 0x0E07B5CC, 0x23007330, 0x0E06E7D8
NATIVE_ATTACH, QUEUE_RECOVERY = 0x0E0703C4, 0x0E07CC14
STANDBY, SHUTDOWN, RESUME = 0x0E07C9E4, 0x0E07C9C4, 0x0E0704F8
QUALITY_SET, QUALITY_SAMPLE, BURST = 0x0E, 0x0E07C79C, 0x2302C100
LANDING = ((0x0C, 0x4D), (0x18, 0x54), (0, 0x78), (0, 0x79))
RIPPLE, DEADZONE = (0x0D, 0x4F), (6, 0x6B)
DOWNSHIFT = ((5, 0x44), (0, 0x4F), (0, 0x4E), (0, 0x52), (0, 0x51))
RECIPE_FIELDS = (*LANDING, RIPPLE, DEADZONE, *DOWNSHIFT)
WANTED = dict(fps=P.CUSTOM_FPS_ID, custom=(45, 12, 3), landing=2, high_dpi=3, deadzone=1, downshift=1)
RESTORED = dict(fps=P.CUSTOM_FPS_ID, custom=(27, 4, 4), landing=4, high_dpi=4, deadzone=3)


class SensorWire:
    def __init__(self, cpu):
        self.events, self.registers = [], {}
        self.page = 0
        self.read_register = self.fault = None
        self.outside_worker = False
        cpu.put32(0x23008364, SPI_IN)
        cpu.put32(0x23008368, SPI_OUT)
        cpu.stub(SPI_TRANSFER, effect=self.transfer)
        cpu.stub(0x0E07DB88, 1)
        for entry in (0x0E07DB98, 0x0E07DB4A, 0x0E07DB32):
            cpu.stub(entry)

    def transfer(self, cpu):
        assert cpu.reg("r0") == SPI_OUT and cpu.reg("r2") == SPI_IN
        if not self.outside_worker:
            assert cpu.u32(N.SAMPLE_GATE) == 1 and cpu.reg("basepri") == 0x60
        count, wire = cpu.reg("r1"), cpu.byte(SPI_OUT)
        if count == 2:
            assert wire & 0x80
            reg, value = wire & 0x7F, cpu.byte(SPI_OUT + 1)
            if not self.accept("w", reg, value):
                return 0
            if reg == 0x7F:
                self.page = value
            elif (self.page, reg, value) == (0, 0x3A, 0x5A):
                self.registers.clear()
            else:
                self.registers[self.page, reg] = value
            return 1
        assert count == 1
        if self.read_register is None:
            self.read_register = wire
            return 1
        reg, self.read_register = self.read_register, None
        assert wire == 0
        default = {0x6C: 0x80, 0x15: 0xB7}.get(reg, 0) if self.page == 0 else 0
        value = self.page if reg == 0x7F else self.registers.get((self.page, reg), default)
        if not self.accept("r", reg, value):
            return 0
        cpu.uc.mem_write(SPI_IN, bytes((value,)))
        return 1

    def accept(self, operation, register, value):
        event = (operation, self.page, register, value)
        ok = self.fault is None or not self.fault(event)
        self.events.append((*event, ok))
        return ok

    def timing(self):
        return tuple(self.registers[field] for field in pong_fps.TIMING_REGISTERS)


class SensorReplay(FeatureReplay):
    def __init__(self, cpu):
        super().__init__(cpu)
        self.sensor, self.jobs = SensorWire(cpu), []
        cpu.stub(LOD_SCHEDULE, effect=self.schedule)
        cpu.uc.mem_write(N.QUEUE, pack("<9I", N.QUEUE, N.QUEUE, 12, 10, SENSOR_BUFFER,
                                      SENSOR_BUFFER + 120, SENSOR_BUFFER, SENSOR_BUFFER, 0))
        for entry in (0x0E07BD24, 0x0E082AE2, 0x0E08366C):
            cpu.stub(entry)

    def schedule(self, cpu):
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        self.jobs.append((cpu.reg("r0"), cpu.reg("r1")))

    def ready(self):
        self.cpu.uc.mem_write(DRIVER_ID, b"\3")
        self.cpu.put32(DRIVER_ID + 4, PAW3950)
        self.cpu.uc.mem_write(N.READY, b"\1")

    def pending(self):
        return self.cpu.u32(N.QUEUE + 32)

    def mode(self, mode, x=800, y=800):
        self.cpu.uc.mem_write(0x2300A820, pack("<HH", y, x))
        self.cpu.uc.mem_write(N.READY, b"\1")
        assert self.cpu.run(0x0E07C6E4, mode, 0, 0, 0) == 0

    def post(self, event, first=0, second=0):
        message = SENSOR_BUFFER + 0x100
        self.cpu.uc.mem_write(message, pack("<III", event, first, second))
        assert self.cpu.run(N.POST, message, 0, 0, 0) == 0

    def consume(self):
        assert self.pending()
        _until(self.cpu, N.WORKER, SENSOR_RELEASED)
        assert not self.cpu.reg("basepri") and not self.cpu.reg("primask")
        assert not self.cpu.u32(N.SAMPLE_GATE) and self.sensor.page == 0

    def drain(self):
        for _ in range(12):
            if not self.pending():
                return
            self.consume()
        raise AssertionError("native sensor queue did not drain")

    def sample_quality(self, *, sufficient):
        shutter = b"\x01\x90" if sufficient else b"\x00\x01"
        self.cpu.uc.mem_write(BURST, b"\x04\xb7\x00\x00\x00\x00\x10\x00\x00\x00" + shutter)
        self.cpu.run(QUALITY_SAMPLE, BURST, 12)


def _until(cpu, entry, stop):
    cpu.ends.add(stop)
    try:
        result = cpu.run(entry, count=150000)
        assert cpu.reg("pc") == stop
        return result
    finally:
        cpu.ends.remove(stop)


def _reply(board, command, request, payload, *, group=P.GROUP):
    expected = bytes((0xA1, 0, 0, len(payload), group, command, *payload)).ljust(64, b"\0")
    assert board.exchange(command, request, group=group) == expected, (command, request, payload)


def _reject(board, command, request, *, group=P.GROUP):
    assert board.exchange(command, request, group=group) == b"\xa2" + _packet(command, request, group=group)[1:]


def _writes(sensor):
    return [(page, reg, value) for op, page, reg, value, ok in sensor.events
            if op == "w" and reg != 0x7F and ok]


def _fps(board, command, wanted, *, active, pending, selector=P.FPS_CUSTOM):
    key = (0, selector)
    custom = selector == P.FPS_CUSTOM
    if command == P.SET:
        request = (*key, *(wanted if custom else (0,)))
    else:
        request = key
    setting = (P.CUSTOM_FPS_ID if wanted else 0) if custom else 0
    fields = (*key, setting, P.CUSTOM_FPS_ID if active else 0, pending)
    if custom:
        fields += (*(wanted or (0, 0, 0)), 0, 0, 0, 0)
    else:
        fields += (1,)
    _reply(board, command, request, fields)


def _verify_fps(candidate, original):
    for mode, expected in pong_fps.STOCK_TIMING:
        with Arm(original, layout=T.mouse_layout()) as stock, Arm(candidate, layout=T.mouse_layout()) as patched:
            native, board = SensorReplay(stock), SensorReplay(patched)
            assert patched.run(T.MOUSE_HEAP_INIT) == 0
            _fps(board, P.GET, (), active=False, pending=1)
            for replay in (native, board):
                replay.mode(mode >> 4, x=7000 if mode == 0x42 else 800)
                replay.consume()
            assert native.sensor.timing() == board.sensor.timing() == expected
            assert native.sensor.events == board.sensor.events
            _fps(board, P.GET, (), active=False, pending=0)
            custom = (31, 4, 4)
            board.sensor.events.clear()
            _fps(board, P.SET, custom, active=False, pending=1)
            assert board.pending() == 1 and not board.sensor.events
            board.consume()
            assert board.sensor.timing() == custom
            assert not any(event[0] == "r" for event in board.sensor.events)
            _fps(board, P.GET, custom, active=True, pending=0)
            _fps(board, P.SET, (), active=False, pending=1, selector=P.FPS)
            board.consume()
            assert board.sensor.timing() == expected
            _fps(board, P.GET, (), active=False, pending=0, selector=P.FPS)

    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        board = SensorReplay(cpu)
        assert cpu.run(T.MOUSE_HEAP_INIT) == 0
        invalid = ((P.GET, (0, P.FPS_CUSTOM, 0)), (P.SET, (0, P.FPS, 1)),
                   (P.SET, (0, P.FPS, 255)), (P.SET, (0, P.FPS_CUSTOM, 0, 4, 1)),
                   (P.SET, (0, P.FPS_CUSTOM, 20, 4, 0)), (P.SET, (0, P.FPS_CUSTOM, 20, 2, 4)))
        for command, request in invalid:
            _reject(board, command, request)
        assert not board.pending() and not board.sensor.events
        wanted = (61, 9, 2)
        board.mode(4)
        board.consume()
        fail_at = (6, 0x53)
        board.sensor.fault = lambda event: event == ("w", *fail_at, wanted[1])
        _fps(board, P.SET, wanted, active=False, pending=1)
        board.consume()
        _fps(board, P.GET, wanted, active=False, pending=1)
        assert any(event == ("w", *fail_at, wanted[1], False) for event in board.sensor.events)
        board.sensor.fault = None
        _fps(board, P.SET, wanted, active=False, pending=1)
        board.consume()
        _fps(board, P.GET, wanted, active=True, pending=0)
        assert board.sensor.timing() == wanted
        board.mode(4, x=7000)
        board.consume()
        _fps(board, P.GET, wanted, active=True, pending=0)
        assert board.sensor.timing() == wanted
        # In .04.00 the native CPI event queues a new mode recipe. It must
        # finish the CPI writes before that queued recipe reapplies timing.
        board.sensor.events.clear()
        assert cpu.run(0x0E07C6A8, 800, 800, 0, 0) == 0
        board.consume()
        assert board.pending() == 1 and cpu.byte(N.VARIANT) == 2
        assert _writes(board.sensor) == [(0, reg, value) for reg, value in zip(
            (0x48, 0x49, 0x4A, 0x4B, 0x47), (15, 0, 15, 0, 1), strict=True)]
        board.consume()
        assert cpu.byte(N.VARIANT) == 1 and board.sensor.timing() == wanted
        # A failed bootstrap or an already healthy event 1 has not committed
        # a new PAW mode; the status must stay pending until its next recipe.
        cpu.uc.mem_write(0x2300BBF7, b"\xB7\0")
        cpu.stub(0x0E07CDE0)
        for event in (1, 10):
            board.sensor.events.clear()
            board.post(event)
            board.consume()
            assert not board.pending() and not board.sensor.events
            _fps(board, P.GET, wanted, active=False, pending=1)
            board.mode(4)
            board.consume()
            _fps(board, P.GET, wanted, active=True, pending=0)
    return len(invalid)


def _effect(landing, high, dead):
    return landing | high << 3 | dead << 6


def _recipe_status(board, effect, control, state, revision, mode=0):
    key = (0, P.SENSOR_RECIPE)
    fields = (P.SENSOR_RECIPE_VERSION, 0x0F, effect, control, P.RECIPE_STATES.index(state),
              mode, *revision.to_bytes(4, "little"), 0)
    _reply(board, P.GET, key, (*key, *fields))


def _choose_recipe(board, landing, high, dead, down):
    request = (0, P.SENSOR_RECIPE, P.SENSOR_RECIPE_VERSION, _effect(landing, high, dead), down)
    response = board.exchange(P.SET, request)
    assert response[:10] == bytes((0xA1, 0, 0, 13, P.GROUP, P.SET, *request[:3], 0x0F))


def _recipe_values(landing, high, dead, down):
    levels = {2: (0x90, 0x90, 1, 0x9C), 3: (4, 4, 1, 0x9C), 4: (2, 2, 10, 16)}
    values = dict(zip(LANDING, levels.get(landing, ())))
    if high:
        values[RIPPLE] = (0, 0x80, 0x81, 0x82)[high - 1]
    if dead:
        values[DEADZONE] = 0 if dead == 1 else 0x3F
    if down:
        values.update(zip(DOWNSHIFT, (0x45, 0x57, 2, 0x57, 2), strict=True))
    return values


def _verify_recipe(candidate, original, metadata):
    with Arm(original, layout=T.mouse_layout()) as stock, Arm(candidate, layout=T.mouse_layout()) as patched:
        native, board = SensorReplay(stock), SensorReplay(patched)
        assert patched.run(T.MOUSE_HEAP_INIT) == 0
        for replay in (native, board):
            replay.sensor.registers.update({(0x18, 0x54): 0x27, RIPPLE: 0x80})
            replay.mode(1)
            replay.consume()
        assert native.sensor.events == board.sensor.events
        snapshot = metadata["recipe"]["landing_snapshot"]
        assert bytes(patched.uc.mem_read(snapshot, 4)) == bytes(4)
        previous, revision = {}, 0
        key = (0, P.SENSOR_RECIPE)
        invalid = ((0, 2, 0), (1, 1, 0), (1, 5 << 3, 0), (1, 2 << 6, 0), (1, 2, 2), (1, 2, 0, 0))
        for fields in invalid:
            _reject(board, P.SET, (*key, *fields))
        _reject(board, P.GET, (*key, 0))
        assert not board.pending()
        _recipe_status(board, 0, 0, "stock", 0)

        def check_fields(selected):
            for field in RECIPE_FIELDS:
                wanted = selected.get(field, native.sensor.registers[field])
                assert board.sensor.registers[field] == wanted, (field, wanted, board.sensor.registers[field])
            assert not board.pending()

        def select(options, mode):
            nonlocal previous, revision
            landing, high, dead, down = options
            effect, values = _effect(landing, high, dead), _recipe_values(*options)
            touched = previous.keys() | values.keys()
            board.sensor.events.clear()
            _choose_recipe(board, *options)
            revision += 1
            _recipe_status(board, effect, down, "pending" if touched else "stock", revision)
            assert board.pending() == 1 and not board.sensor.events
            board.consume()
            expected = [(*k, values.get(k, native.sensor.registers[k])) for k in RECIPE_FIELDS if k in touched]
            if {RIPPLE, *DOWNSHIFT} & touched:
                expected.append((0, 0x47, 1))
            assert _writes(board.sensor) == expected, (hex(mode), options, expected, _writes(board.sensor))
            check_fields(values)
            _recipe_status(board, effect, down, "verified" if values else "stock", revision, mode if values else 0)
            previous = values

        board.sensor.events.clear()
        board.sensor.fault = lambda event: event[:3] == ("r", 0x18, 0x54)
        _choose_recipe(board, 2, 0, 0, 0)
        board.consume()
        revision += 1
        _recipe_status(board, 2, 0, "failed", revision)
        assert not _writes(board.sensor)
        check_fields({})
        board.sensor.fault = None
        choices = tuple(product((0, 2, 3, 4), range(5), (0, 1, 3), (0, 1)))
        for options in choices:
            select(options, 0x11)
        assert bytes(patched.uc.mem_read(snapshot, 4)) == bytes(native.sensor.registers[k] for k in LANDING)

        def run_both(operation, *, same=False):
            for replay in (native, board):
                replay.sensor.events.clear()
                operation(replay)
                replay.drain()
            baseline = native.sensor.events
            assert (board.sensor.events if same else board.sensor.events[:len(baseline)]) == baseline
            check_fields(previous)

        for flag in (0x100, 0, 0x100):
            for replay in (native, board):
                replay.sensor.events.clear()
                replay.post(7, flag)
                replay.consume()
                assert replay.cpu.byte(N.RIPPLE) == bool(flag)
            assert not board.sensor.events
            assert _writes(native.sensor) == [(0x0D, 0x4F, 0x82 if flag else 0x80)]
            check_fields(previous)
        run_both(lambda replay: replay.post(9, 1))
        run_both(lambda replay: replay.post(9, 0), same=True)
        for mode in (0x41, 0x42, 0x53, 0x41, 0x21, 0x31):
            run_both(lambda replay: replay.mode(mode >> 4, x=7000 if mode == 0x42 else 800))
            _recipe_status(board, _effect(*choices[-1][:3]), 1, "verified", revision, mode)
            select((0, 0, 0, 0), mode)
            select(choices[-1], mode)
        select((0, 0, 0, 0), 0x31)
        return len(choices), len(invalid) + 1


def verify_sensor(candidate, original, *, metadata):
    if not __debug__:
        raise RuntimeError("PONG .04.00 sensor verification requires Python without -O")
    rejected = _verify_fps(candidate, original)
    choices, rejected_recipe = _verify_recipe(candidate, original, metadata)
    power_cases = _verify_standby(candidate, original, metadata)
    return dict(result="PASS", native_recipes=6, recipe_combinations=choices, rejections=rejected,
                recipe_rejections=rejected_recipe, native_ripple_and_rest=True, timing_fault=True,
                landing_snapshot_fault=True,
                delayed_cpi_mode=True, interrupted_reloads=2, power_descriptors=power_cases)


def _verify_standby(candidate, original, metadata):
    from superlamzu.sensors.pong_recipe import SNAPSHOT_DIRTY, SNAP_REST

    cases = ((STANDBY, 4), (SHUTDOWN, 5))
    for descriptor, mode in cases:
        with Arm(original, layout=T.mouse_layout()) as stock, Arm(candidate, layout=T.mouse_layout()) as patched:
            native, board = SensorReplay(stock), SensorReplay(patched)
            assert patched.run(T.MOUSE_HEAP_INIT) == 0
            snapshot_dirty = metadata["recipe"]["state"] + SNAPSHOT_DIRTY
            for replay in (native, board):
                replay.sensor.registers[(0x18, 0x54)] = 0x27
                replay.cpu.uc.mem_write(0x2300BBE4, b"\1")
                replay.cpu.stub(0x0E07B8E4)  # Suspend the PAW threads in the descriptor.
                replay.cpu.stub(0x0E07BB20)  # Resume those threads when ready.
                replay.cpu.stub(0x0E06C6F0)  # Watchdog.
                replay.mode(1)
                replay.consume()
            _choose_recipe(board, 4, 0, 0, 0)
            board.consume()
            for replay in (native, board):
                replay.sensor.events.clear()
                replay.sensor.outside_worker = True
                replay.cpu.run(descriptor, 0, 0)
                assert replay.cpu.run(RESUME, 3) == 1
                replay.sensor.outside_worker = False
                assert replay.cpu.byte(N.READY)
            assert board.sensor.events == native.sensor.events
            assert patched.byte(snapshot_dirty) == (SNAP_REST if descriptor == STANDBY else 0)
            for replay in (native, board):
                replay.mode(mode)
                replay.consume()
            _recipe_status(board, 4, 0, "verified", 1, 0x41 if mode == 4 else 0x53)
            _choose_recipe(board, 0, 0, 0, 0)
            board.consume()
            _recipe_status(board, 0, 0, "stock", 2)
            assert tuple(board.sensor.registers[field] for field in LANDING) == tuple(
                native.sensor.registers[field] for field in LANDING)
    return len(cases)


def _mram(cpu, record):
    pages = ((0x0E1A6000, 0x3000), (0x0E1DB000, 0x1000))
    for address, length in pages:
        cpu.uc.mem_map(address, length)
        cpu.uc.mem_write(address, b"\xff" * length)
    cpu.uc.mem_write(SAVE_RECORD, record)
    writes = []

    def written(_uc, _access, address, size, _value, _data):
        writes.append((address, address + size))

    for address, length in pages:
        cpu.add_hook(UC_HOOK_MEM_WRITE, written, begin=address, end=address + length - 1)
    return writes


def _boot(cpu, *, heap=True):
    cpu.stub(CONFIG_INIT_SCHEDULE)
    cpu.stub(LOD_SCHEDULE)
    if heap:
        assert cpu.run(T.MOUSE_HEAP_INIT) == 0
    result = _until(cpu, N.LOAD_SITE, N.LOAD_SITE + 4)
    assert cpu.reg("sp") == cpu.layout.stack and not cpu.reg("primask") and not cpu.reg("basepri")
    assert cpu.byte(PROFILE_RAM) == PROFILE_SIZE & 255
    return result


def _saved_reply(board, command, args, raw, valid=1):
    key = (0, P.SAVE_ADVANCED)
    _reply(board, command, (*key, *args), (*key, valid, *raw))


def _public_state(board, fields):
    fps = board.exchange(P.GET, (0, P.FPS_CUSTOM))
    assert fps[0] == 0xA1 and fps[8] == fields.get("fps", 0)
    assert fps[11:14] == bytes(fields.get("custom", (0, 0, 0)))
    recipe = board.exchange(P.GET, (0, P.SENSOR_RECIPE))
    effect = _effect(*(fields.get(k, 0) for k in ("landing", "high_dpi", "deadzone")))
    assert recipe[:10] == bytes((0xA1, 0, 0, 13, P.GROUP, P.GET, 0, P.SENSOR_RECIPE,
                                 P.SENSOR_RECIPE_VERSION, 0x0F))
    assert recipe[10:12] == bytes((effect, fields.get("downshift", 0))) and not recipe[18]


def _saved_interleave(candidate, metadata, valid):
    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        writes = _mram(cpu, valid)
        _boot(cpu)
        board = SensorReplay(cpu)
        key = (0, P.SAVE_ADVANCED)
        command = metadata["command"]
        # Interrupt the SLZ2 command after it captures intent, immediately
        # before the call to the MRAM commit. The native profile job runs then.
        compiled = candidate.get(command, metadata["cold"] - command)
        branch = assemble(call(metadata["commit"], target=T.MOUSE), command)
        at = command + compiled.index(branch)
        cpu.uc.mem_write(SCRATCH, _packet(P.SET, (*key, 1)))
        writes.clear()
        assert cpu.preempt((command, (SCRATCH,)), (NATIVE_SAVE, ()), at)
        assert cpu.reg("r0") == 19 and not cpu.reg("primask") and not cpu.reg("basepri")
        end = SAVE_RECORD + len(valid)
        assert {hi <= SAVE_RECORD for _, hi in writes} == {True, False}
        assert all(PROFILE_FLASH <= lo < hi <= end and not lo < SAVE_RECORD < hi for lo, hi in writes)
        assert bytes(cpu.uc.mem_read(SCRATCH + 9, len(valid))) == valid
        _saved_reply(board, P.GET, (), valid)


def _saved_effect_validation(candidate, metadata):
    cases = 0
    raw = bytearray(pong_saved.encode_record(**WANTED))
    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        for marker in (pong_saved.MARKER, pong_saved.LEGACY_FLAGS):
            raw[11] = marker
            for effect in range(256):
                raw[5] = effect
                raw[14:] = (sum(raw[:14]) + 0x5A5A).to_bytes(2, "little")
                try:
                    pong_saved.decode_record(raw)
                except ValueError:
                    expected = False
                else:
                    expected = True
                cpu.uc.mem_write(SCRATCH, bytes(raw))
                assert cpu.run(metadata["validate"], SCRATCH) == expected, (marker, effect)
                cases += 1
    return cases


def verify_saved(candidate, original, *, metadata):
    if not __debug__:
        raise RuntimeError("PONG .04.00 saved settings verification requires Python without -O")
    key = (0, P.SAVE_ADVANCED)
    assert metadata["storage_offset"] == pong_settings.STORAGE_OFFSET
    assert metadata["storage_bytes"] == pong_settings.RECORD_SIZE
    assert original.get(N.LOAD_SITE, 4) == N.PATCH_SITES[N.LOAD_SITE]
    assert candidate.get(N.LOAD_SITE, 4) == assemble(f"bl #{metadata['cold']:#x}", N.LOAD_SITE)
    empty = b"\xff" * pong_settings.RECORD_SIZE
    valid, changed = pong_saved.encode_record(**WANTED), pong_saved.encode_record(**RESTORED)
    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        writes = _mram(cpu, empty)
        board = SensorReplay(cpu)
        _saved_reply(board, P.GET, (), empty, valid=0)
        assert cpu.run(T.MOUSE_HEAP_INIT) == 0
        _fps(board, P.SET, WANTED["custom"], active=False, pending=1)
        _choose_recipe(board, 2, 3, 1, 1)
        _public_state(board, WANTED)
        _saved_reply(board, P.SET, (1,), valid)
        assert bytes(cpu.uc.mem_read(SAVE_RECORD, len(valid))) == valid
        _saved_reply(board, P.GET, (), valid)
        assert writes and all(SAVE_RECORD <= lo < hi <= SAVE_RECORD + len(valid) for lo, hi in writes)
        writes.clear()
        bad = ((), (0,), (1, 0), (2,), (2, *valid, 0), (2, *valid[:-1], valid[-1] ^ 1))
        for args in bad:
            _reject(board, P.SET, (*key, *args))
        assert not writes and bytes(cpu.uc.mem_read(SAVE_RECORD, len(valid))) == valid
        cpu.stub(BACKEND_WRITE, value=-5 & 0xFFFFFFFF)
        _reject(board, P.SET, (*key, 2, *changed))
        _saved_reply(board, P.GET, (), valid)

        def tear(arm):
            assert arm.reg("r1") == pong_settings.STORAGE_OFFSET and arm.reg("r3") == len(valid)
            assert not arm.reg("primask") and not arm.reg("basepri")
            arm.uc.mem_write(SAVE_RECORD, bytes(arm.uc.mem_read(arm.reg("r2"), 8)))

        cpu.stub(BACKEND_WRITE, effect=tear)
        _reject(board, P.SET, (*key, 2, *changed))
        _saved_reply(board, P.GET, (), changed[:8] + valid[8:], valid=0)
        cpu.stubs.pop(BACKEND_WRITE)
        _saved_reply(board, P.SET, (2, *changed), changed)
        _public_state(board, WANTED)  # Normal lifetime retains the selected settings.
        cpu.stub(BACKEND_READ, value=-5 & 0xFFFFFFFF)
        _reject(board, P.GET, key)
        _reject(board, P.SET, (*key, 2, *valid))
        cpu.stubs.pop(BACKEND_READ)
        _saved_reply(board, P.GET, (), valid)

    with Arm(original, layout=T.mouse_layout()) as cpu:
        _mram(cpu, valid)
        native_result = _boot(cpu)
        factory_profile = bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE))
    legacy = saved_v10.encode_record(fps=255, custom=WANTED["custom"], sync=True, motion_path=1)
    cases = ((valid, WANTED, 1, True), (changed, RESTORED, 1, True),
             (legacy, dict(fps=255, custom=WANTED["custom"]), 1, True),
             (empty, {}, 0, True), (valid[:-1] + bytes((valid[-1] ^ 1,)), {}, 0, True),
             (valid, {}, 1, False))
    for raw, expected, valid_flag, heap in cases:
        with Arm(candidate, layout=T.mouse_layout()) as cpu:
            writes = _mram(cpu, raw)
            assert _boot(cpu, heap=heap) == native_result
            assert bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE)) == factory_profile
            assert all(hi <= SAVE_RECORD or lo >= SAVE_RECORD + len(raw) for lo, hi in writes)
            board = SensorReplay(cpu)
            _saved_reply(board, P.GET, (), raw, valid=valid_flag)
            _public_state(board, expected)
            if not heap:
                _reject(board, P.SET, (*key, 1))
            board.mode(4)
            board.consume()
            assert board.sensor.timing() == expected.get("custom", (20, 3, 2))
            optical = _recipe_values(*(expected.get(k, 0) for k in ("landing", "high_dpi", "deadzone", "downshift")))
            assert all(board.sensor.registers[k] == value for k, value in optical.items())
            if raw == valid and heap:
                writes.clear()
                _until(cpu, NATIVE_RESET, BEFORE_RESET)
                assert writes and all(PROFILE_FLASH <= lo < hi <= SAVE_RECORD for lo, hi in writes)
                _saved_reply(board, P.GET, (), raw)
    _saved_interleave(candidate, metadata, valid)
    return dict(result="PASS", cold_records=len(cases), rejected_sets=len(bad), read_error=True,
                torn_write=True, native_profile_preserved=True, profile_write_interleave=True,
                effect_cases=_saved_effect_validation(candidate, metadata))


def _lod_set(board, profile, code):
    cpu = board.cpu
    active = cpu.byte(PROFILE_RAM + 4) + 1 == profile
    before = len(board.sensor.events), cpu.byte(LOD_CHOICE), len(board.jobs)
    _reply(board, SET_LOD, (profile, code), (profile, code), group=1)
    _reply(board, GET_LOD, (profile,), (profile, code), group=1)
    assert cpu.byte(PROFILE_RAM + (profile - 1) * 224 + 0x5E) == code
    assert (len(board.sensor.events), cpu.byte(LOD_CHOICE)) == before[:2]
    assert board.jobs[before[2]:] == [(8, 0)]
    assert board.pending() == active


def _lod_wire(board, value):
    _lod_effects(board, (value,), only=True)


def _lod_effects(board, values, *, only=False):
    events = board.sensor.events
    indices = [i for i, event in enumerate(events) if event[:3] == ("w", *LOD_REG)]
    assert [events[i][3] for i in indices] == list(values), (values, events)
    for i, value in zip(indices, values, strict=True):
        assert events[i - 1:i + 2] == [("w", 0, 0x7F, 0x18, True), ("w", *LOD_REG, value, True),
                                      ("w", 0x18, 0x7F, 0, True)]
    assert not only or len(events) == 3 * len(values)
    assert board.sensor.page == 0 and board.sensor.registers[LOD_REG] == values[-1]
    board.sensor.events.clear()


def _lod_quality(candidate, original):
    # The native result codes still activate the two different quality paths.
    # The next ordinary LOD request is remembered even while quality owns SPI.
    cases = ((1, 4, 0x8A, 0x8B), (2, 5, 0x8C, 0x8D))
    for quality, mode, raw, changed in cases:
        with Arm(candidate, layout=T.mouse_layout()) as cpu:
            board = SensorReplay(cpu)
            cpu.uc.mem_write(PROFILE_RAM, original.get(FACTORY_PROFILES, PROFILE_SIZE))
            board.ready()
            board.mode(mode)
            board.consume()
            board.sensor.events.clear()
            _lod_set(board, 1, raw)
            board.consume()
            _lod_wire(board, raw)
            _reply(board, QUALITY_SET, (quality,), (quality,), group=1)
            if quality == 1:
                # The .04.00 native burst callback posts event 13 after three samples.
                for _ in range(3):
                    board.sample_quality(sufficient=True)
                assert board.pending() == 1
            else:
                # Event 12 is normally generated by the idle worker timeout.
                assert not board.pending()
                board.post(12)
            board.drain()
            _lod_effects(board, (0x8F,))
            assert cpu.byte(LOD_CHOICE) == raw
            _lod_set(board, 1, changed)
            board.consume()
            _lod_effects(board, (changed, 0x8F))
            _reply(board, QUALITY_SET, (1,), (1,), group=1)
            board.sample_quality(sufficient=False)
            for _ in range(16):
                board.post(12)
                board.drain()
            _lod_effects(board, (changed,))
            assert cpu.byte(LOD_CHOICE) == changed
            _reply(board, GET_LOD, (1,), (1, changed), group=1)
    return len(cases)


def verify_lod(candidate, original, *, metadata):
    if not __debug__:
        raise RuntimeError("PONG .04.00 LOD verification requires Python without -O")
    bad = ((), (1,), (1, 0x88, 0), (0, 0x88), (4, 0x88))
    for image, accepted in ((original, tuple(STOCK_LOD)), (candidate, range(256))):
        with Arm(image, layout=T.mouse_layout()) as cpu:
            board = SensorReplay(cpu)
            cpu.uc.mem_write(PROFILE_RAM, original.get(FACTORY_PROFILES, PROFILE_SIZE))
            board.ready()
            for code in accepted:
                _lod_set(board, 1, code)
                board.consume()
                assert cpu.byte(LOD_CHOICE) == code
                _lod_wire(board, STOCK_LOD.get(code, code))
            for payload in (bad if image is candidate else ((1, 0x88), (1, 0x8A), (1, 0x8C), (1, 0xFF))):
                _reject(board, SET_LOD, payload, group=1)
            assert len(board.jobs) == len(accepted) and not board.pending() and not board.sensor.events

    codes, empty = (0x8A, 0x88, 0x8C), b"\xff" * pong_settings.RECORD_SIZE
    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        writes = _mram(cpu, empty)
        _boot(cpu)
        board = SensorReplay(cpu)
        board.ready()
        for profile, code in enumerate(codes, 1):
            _lod_set(board, profile, code)
            if profile == 1:
                board.consume()
                _lod_wire(board, code)

        scheduled = []

        def defer(arm):
            scheduled.append(tuple(arm.reg(f"r{i}") for i in range(4)))

        cpu.stub(DELAYED_WORK, effect=defer)
        _reply(board, 0x05, (2,), (2,), group=0)
        assert scheduled == [(0x23007280, PROFILE_JOB, 94, 0)]
        assert not board.pending() and not board.sensor.events
        # Isolate the board's power, rate, and lighting services during apply.
        for service in (0x0E06CFE0, 0x0E06DE8C, 0x0E06E0C8, 0x0E06B488):
            cpu.stub(service)
        cpu.run(INIT_PROFILE_JOB)
        callback = cpu.u32(PROFILE_JOB + 4)
        assert callback == 0x0E06E539
        cpu.run(callback & ~1, PROFILE_JOB)
        board.drain()
        _lod_effects(board, codes[1:2])
        assert cpu.byte(LOD_CHOICE) == codes[1] and cpu.byte(PROFILE_RAM + 4) == 1
        writes.clear()
        cpu.run(NATIVE_SAVE, count=150000)
        saved = bytes(cpu.uc.mem_read(PROFILE_FLASH, PROFILE_SIZE))
        assert writes and all(PROFILE_FLASH <= lo < hi <= PROFILE_FLASH + PROFILE_SIZE for lo, hi in writes)
        assert saved == bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE))

        board.mode(4)
        board.consume()
        board.sensor.events.clear()
        cpu.run(QUEUE_RECOVERY)
        assert board.pending() == 1 and not board.sensor.events
        board.consume()
        assert ("w", 0, 0x3A, 0x5A, True) in board.sensor.events and LOD_REG not in board.sensor.registers
        assert cpu.byte(LOD_CHOICE) == codes[1] and board.pending()
        board.drain()
        _lod_effects(board, codes[1:2])
    with Arm(candidate, layout=T.mouse_layout()) as cpu:
        _mram(cpu, empty)
        cpu.uc.mem_write(PROFILE_FLASH, saved)
        _boot(cpu)
        board = SensorReplay(cpu)
        assert bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE)) == saved
        for profile, code in enumerate(codes, 1):
            _reply(board, GET_LOD, (profile,), (profile, code), group=1)
        for service in (0x0E0700F8, 0x0E0703B4, 0x0E07DC2C, 0x0E06C6F0, 0x0E07BB20):
            cpu.stub(service)
        cpu.uc.mem_write(0x2300BBE4, b"\1")
        board.sensor.outside_worker = True
        assert cpu.run(NATIVE_ATTACH, 3, 0, 0, 0, count=150000) == 1
        board.sensor.outside_worker = False
        assert cpu.byte(N.READY) and cpu.byte(DRIVER_ID) == 3 and board.pending()
        board.drain()
        _lod_effects(board, codes[1:2])
        assert cpu.byte(LOD_CHOICE) == codes[1]
    return dict(result="PASS", wire_values=256, stock_presets=len(STOCK_LOD), rejected_sets=len(bad),
                cold_profiles=len(codes), warm_recovery=True, quality_restores=_lod_quality(candidate, original))
