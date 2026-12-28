"""Replay PONG LOD through the exported native Feature and PAW worker paths."""

from superlamzu.config.pong_settings_checks import PROFILE_FLASH, PROFILE_RAM, PROFILE_SIZE, _boot, _mram
from superlamzu.delivery.pong_motion import DRIVER_POINTER, PAW3950_DRIVER
from superlamzu.inputs.pong_debounce import ACTIVE_PROFILE, PROFILE_STRIDE
from superlamzu.platforms.emulation import Arm
from superlamzu.targets import pong_zero as T

from .pong_policy_checks import _PolicyReplay, _SensorReplay, _packet, replay_layout
from .pong_sensor_state import LOD_CHOICE, READY


SET_LOD, GET_LOD = 0x08, 0x88
LOD = (0x18, 0x7A)
STOCK = {0x87: 0x00, 0x01: 0x85, 0x02: 0x8F}
DRIVER_ID, FACTORY_PROFILES, NATIVE_ATTACH = 0x2300A964, 0x0E085810, 0x0E070290
SCHEDULE, SAVE_WORK, SAVE_INIT = 0x0E07B4AC, 0x23009300, 0x0E070A6C
PROFILE_WORK, PROFILE_INIT = 0x23009020, 0x0E06E7F4
QUEUE_RECOVERY = 0x0E07CA9C
QUALITY_SET, QUALITY_TICK, QUALITY_SAMPLE = 0x0E, 0x0E07C6EC, T.mouse_runtime(0x0E08AE20)
BURST_READ, BURST = 0x23001954, 0x2302C100


class _LodSensor(_SensorReplay):
    cold = False

    def check_lock(self, cpu):
        if self.cold:
            assert not cpu.byte(READY)
        else:
            super().check_lock(cpu)


class _LodReplay(_PolicyReplay):
    def __init__(self, cpu):
        super().__init__(cpu, sensor=_LodSensor)
        self.jobs = []
        cpu.stub(SCHEDULE, effect=self.schedule)
        cpu.uc.mem_map(0x53013000, 0x1000)  # Watchdog during profile apply and cold attach.
        # Board callbacks, scheduler, and sensor power/clock edges. The native
        # reset sequence, queue admission, worker, and SPI wrappers still run.
        for entry in (0x0E06BB24, 0x0E06DD18, 0x0E06DF54, 0x0E06BC40, 0x0E06BDFC,
                      0x0E07C408, 0x0E07C6DC, 0x0E07C730):
            cpu.stub(entry)

    def schedule(self, cpu):
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        self.jobs.append(tuple(cpu.reg(f"r{i}") for i in range(4)))
        return 1

    def fixture_profile(self, original):
        self.cpu.uc.mem_write(PROFILE_RAM, original.get(FACTORY_PROFILES, PROFILE_SIZE))
        self.ready()

    def ready(self):
        self.cpu.uc.mem_write(DRIVER_ID, b"\3")
        self.cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)
        self.cpu.uc.mem_write(READY, b"\1")

    def drain(self):
        for _ in range(12):
            if not self.pending_sensor():
                break
            self.consume_sensor()
        assert not self.pending_sensor()

    def finish_job(self, item, init):
        self.cpu.run(init)
        handler = self.cpu.u32(item + 4)
        assert handler & 1
        self.cpu.run(handler & ~1, item)

    def sample(self, *, sufficient):
        # Native motion-mode and quality decode consume SQUAL at byte 6 and
        # big-endian shutter at bytes 10–11. Only the burst DMA result is modeled.
        self.cpu.uc.mem_write(BURST, bytes((4, 0xB7, 0, 0, 0, 0, 0x10, 0, 0, 0,
                                          *(b"\x01\x90" if sufficient else b"\x00\x01"))))

        def read(cpu):
            assert (cpu.reg("r0"), cpu.reg("r1")) == (0x16, 12)
            return BURST

        self.cpu.stub(BURST_READ, effect=read)
        self.cpu.run(QUALITY_SAMPLE)


def _reply(cmd, profile, code):
    return bytes((0xA1, 0, 0, 2, 1, cmd, profile, code)).ljust(64, b"\0")


def _cell(profile):
    return PROFILE_RAM + PROFILE_STRIDE * (profile - 1) + 0x5E


def _set_and_read(board, profile, code):
    cpu = board.cpu
    active = cpu.byte(ACTIVE_PROFILE) + 1 == profile
    assert not board.pending_sensor()
    before = len(board.sensor.events), cpu.byte(LOD_CHOICE)
    jobs = len(board.jobs)
    assert board.exchange(SET_LOD, (profile, code), group=1) == _reply(SET_LOD, profile, code)
    assert board.exchange(GET_LOD, (profile,), group=1) == _reply(GET_LOD, profile, code)
    assert board.jobs[jobs:] == [(SAVE_WORK - 0xE0, SAVE_WORK, 18750, 0)]
    assert cpu.byte(_cell(profile)) == code
    assert board.pending_sensor() == int(active)
    assert (len(board.sensor.events), cpu.byte(LOD_CHOICE)) == before


def _transaction(value):
    return [("w", 0, 0x7F, LOD[0], True), ("w", *LOD, value, True), ("w", LOD[0], 0x7F, 0, True)]


def _check_lod(board, values):
    events = board.sensor.events
    indices = [i for i, event in enumerate(events) if event[:3] == ("w", *LOD)]
    assert [events[i][3] for i in indices] == list(values)
    for i, value in zip(indices, values, strict=True):
        assert events[i - 1:i + 2] == _transaction(value)
    assert board.sensor.page == 0
    assert board.sensor.registers[LOD] == values[-1]


def _verify_commands(candidate, original):
    rejected = ((), (1,), (1, 0x88, 0), (0, 0x88), (4, 0x88))
    with Arm(original, layout=replay_layout()) as cpu:
        board = _LodReplay(cpu)
        board.fixture_profile(original)
        for code, value in STOCK.items():
            _set_and_read(board, 1, code)
            board.consume_sensor()
            assert cpu.byte(LOD_CHOICE) == code and board.sensor.events == _transaction(value)
            board.sensor.events.clear()
        for code in (0x88, 0x8A, 0x8C, 0xFF):
            assert board.exchange(SET_LOD, (1, code), group=1)[0] == 0xA2
        assert len(board.jobs) == len(STOCK) and not board.pending_sensor() and not board.sensor.events
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = _LodReplay(cpu)
        board.fixture_profile(original)
        for code in range(256):
            _set_and_read(board, 1, code)
            board.consume_sensor()
            assert cpu.byte(LOD_CHOICE) == code
            assert board.sensor.events == _transaction(STOCK.get(code, code)), hex(code)
            board.sensor.events.clear()
        profiles = bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE))
        for payload in rejected:
            packet = _packet(SET_LOD, payload, group=1)
            assert board.exchange(SET_LOD, payload, group=1) == b"\xA2" + packet[1:]
        assert bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE)) == profiles
        assert cpu.byte(LOD_CHOICE) == 0xFF
        assert len(board.jobs) == 256 and not board.pending_sensor() and not board.sensor.events
    return len(rejected)


def _verify_profile_lifecycle(candidate, original):
    erased_record = b"\xff" * 16
    codes = (0x8A, 0x88, 0x8C)
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = _LodReplay(cpu)
        writes = _mram(cpu, erased_record)
        _boot(cpu)
        cpu.stubs.pop(0x0E070AEC)  # Only the cold-load fixture suppresses scheduling.
        board.ready()
        writes.clear()
        _set_and_read(board, 1, codes[0])
        board.consume_sensor()
        for number, code in enumerate(codes[1:], 2):
            _set_and_read(board, number, code)
        _check_lod(board, codes[:1])
        assert not writes
        assert board.exchange(0x05, (2,), group=0)[:7] == b"\xA1\x00\x00\x01\x00\x05\x02"
        assert board.jobs[-1][1] == PROFILE_WORK and not board.pending_sensor()
        board.sensor.events.clear()
        board.finish_job(PROFILE_WORK, PROFILE_INIT)
        assert board.pending_sensor()
        board.drain()
        _check_lod(board, codes[1:2])
        assert cpu.byte(LOD_CHOICE) == codes[1] and cpu.byte(ACTIVE_PROFILE) == 1

        board.finish_job(SAVE_WORK, SAVE_INIT)
        saved = bytes(cpu.uc.mem_read(PROFILE_FLASH, PROFILE_SIZE))
        assert writes and all(PROFILE_FLASH <= lo < hi <= PROFILE_FLASH + PROFILE_SIZE for lo, hi in writes)
        assert saved == bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE))

        board.sensor.events.clear()
        cpu.run(QUEUE_RECOVERY)
        assert board.pending_sensor() == 1 and not board.sensor.events
        board.consume_sensor()
        assert ("w", 0, 0x3A, 0x5A, True) in board.sensor.events and LOD not in board.sensor.registers
        assert board.pending_sensor() and cpu.byte(LOD_CHOICE) == codes[1]
        board.drain()
        _check_lod(board, codes[1:2])
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = _LodReplay(cpu)
        _mram(cpu, erased_record)
        cpu.uc.mem_write(PROFILE_FLASH, saved)
        _boot(cpu)
        assert bytes(cpu.uc.mem_read(PROFILE_RAM, PROFILE_SIZE)) == saved
        for number, code in enumerate(codes, 1):
            assert board.exchange(GET_LOD, (number,), group=1) == _reply(GET_LOD, number, code)
        board.sensor.cold = True
        assert cpu.run(NATIVE_ATTACH, 3) == 1
        board.sensor.cold = False
        assert cpu.byte(READY) and board.pending_sensor()
        board.drain()
        _check_lod(board, codes[1:2])
        assert cpu.byte(LOD_CHOICE) == codes[1]
    return len(codes)


def _verify_quality(candidate, original):
    # Mode 1 gets its temporary raise from motion samples (event 13).
    # Mode 2 enters quality override directly (event 12), with a separate
    # restore branch. Both resume the latest normal profile selection.
    cases = ((1, 4, 0x8A, 0x8B), (2, 5, 0x8C, 0x8D))
    for quality, recipe, raw, new in cases:
        with Arm(candidate, layout=replay_layout()) as cpu:
            board = _LodReplay(cpu)
            board.fixture_profile(original)
            board.post_native_mode(recipe)
            board.consume_sensor()
            _set_and_read(board, 1, raw)
            board.consume_sensor()
            board.sensor.events.clear()
            assert board.exchange(QUALITY_SET, (quality,), group=1)[0] == 0xA1
            assert board.pending_sensor() == 1
            board.drain()
            if quality == 1:
                for _ in range(3):
                    board.sample(sufficient=True)
                assert board.pending_sensor() == 1
                board.drain()
            _check_lod(board, (0x8F,))
            assert cpu.byte(LOD_CHOICE) == raw
            board.sensor.events.clear()
            _set_and_read(board, 1, new)
            board.consume_sensor()
            _check_lod(board, (new, 0x8F))
            board.sensor.events.clear()
            assert board.exchange(QUALITY_SET, (1,), group=1)[0] == 0xA1
            board.sample(sufficient=False)
            board.drain()
            for _ in range(16):
                cpu.run(QUALITY_TICK)
                board.drain()
            _check_lod(board, (new,))
            assert cpu.byte(LOD_CHOICE) == new
            assert board.exchange(GET_LOD, (1,), group=1) == _reply(GET_LOD, 1, new)
    return len(cases)


def verify(candidate, original, *, metadata):
    if not __debug__:
        raise RuntimeError("PONG LOD verification requires Python without -O")
    rejected = _verify_commands(candidate, original)
    profiles = _verify_profile_lifecycle(candidate, original)
    quality = _verify_quality(candidate, original)
    return dict(result="PASS", wire_values=256, stock_presets=len(STOCK), rejected_sets=rejected,
                cold_profiles=profiles, warm_recovery=True, quality_restores=quality,
                boundary="native USB profile configuration, deferred MRAM save, and PAW worker SPI")
