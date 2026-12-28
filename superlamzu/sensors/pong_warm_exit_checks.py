"""Run both native PONG power-down descriptors and the following warm wake."""
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

from superlamzu.delivery.pong_motion import DRIVER_POINTER, PAW3950_DRIVER
from superlamzu.platforms.emulation import Arm
from superlamzu.targets.pong_zero import MOUSE_PAW_THREAD, MOUSE_TIMER_READY, MOUSE_TIMER_START

from . import pong_cpi as cpi, pong_policy as policy
from .pong_warm_checks import (
    POWER_THREAD, RESTORE, SPI_ENABLED, SPI_IDLE, SPI_READ_ADDRESS_RETURN, SPI_READ_RETURN, SPI_STOP_TASK,
    SPI_WAIT_RETURN, SPI_WRITE_RETURN, SPIM, TIMER, WARM_WRITES, _WakeReplay,
)


POWER_EXIT, POWER_MODE = 0x0E06B98C, 0x2300C9B7
AFTER_SPI_STOP, TIMER_STOP_TASK = 0x0E06B9EC, 0x0E06C072
STANDBY_RETURN, SHUTDOWN_RETURN = 0x0E06B9FE, 0x0E06BA52
SUSPEND = 0x0E07B7C4
PAW_THREADS = (MOUSE_PAW_THREAD,)


class _SleepReplay(_WakeReplay):
    def __init__(self, cpu):
        super().__init__(cpu)
        self.sleep_order, self.exits = [], []
        # Scheduler and unrelated radio, rail and pin-mux service boundaries.
        for entry in (0x0E06E3E0, 0x0E06C16C, 0x0E07D83C, 0x0E0682E0, 0x0E06ABE0,
                      0x0E06ACA0, 0x0E0696B0, 0x0E069648, 0x0E06C7C0,
                      0x0E06C9B8, 0x0E06E530, 0x0E082DEC):
            cpu.stub(entry)
        cpu.stub(SUSPEND, effect=self._suspend)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._timer_stop, begin=TIMER + 4, end=TIMER + 4)
        for address in (STANDBY_RETURN, SHUTDOWN_RETURN):
            cpu.add_hook(UC_HOOK_CODE, self._exit, begin=address, end=address)

    def _timer_stop(self, _uc, _access, _address, size, value, _user):
        if self.cpu.reg("pc") != TIMER_STOP_TASK:
            return  # The native START entry also clears the counter here.
        assert size == 4 and value == 1 and self.cpu.reg("basepri") == 0x60 and not self.cpu.reg("primask")
        assert self.cpu.byte(MOUSE_TIMER_READY) == 0
        self.sleep_order.append("timer-stop")

    def _stopped(self, _uc, _access, _address, size, value, _user):
        super()._stopped(_uc, _access, _address, size, value, _user)
        if self.cpu.reg("pc") == SPI_STOP_TASK:
            assert not self.cpu.reg("primask")
            self.sleep_order.append("spi-stop")

    def _suspend(self, cpu):
        assert cpu.reg("r0") in PAW_THREADS
        assert not cpu.reg("basepri") and not cpu.reg("primask")
        self.sleep_order.append(cpu.reg("r0"))

    def _exit(self, _uc, address, *_):
        cpu = self.cpu
        assert cpu.u32(SPI_ENABLED) and cpu.u32(SPI_IDLE)
        assert not cpu.reg("basepri") and not cpu.reg("primask")
        self.sleep_order.append("descriptor-return")
        self.exits.append((address, cpu.byte(policy.READY)))

    def sleep(self, *, deep, old_worker=None):
        cpu = self.cpu
        order_mark, resumed_mark = len(self.sleep_order), len(self.resumed)
        assert cpu.byte(MOUSE_TIMER_READY) == 1
        cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)
        cpu.uc.mem_write(POWER_MODE, bytes((deep,)))
        try:
            self.thread_context(paw=False)
            cpu.setreg("basepri", 0)
            self.sensor.power_stack = True
            cpu.setreg("sp", cpu.layout.stack - 0x4000)
            cpu.setreg("lr", cpu.stop | 1)
            if old_worker is None:
                cpu.uc.emu_start(POWER_EXIT | 1, cpu.stop, count=150000)
                assert cpu.reg("pc") == cpu.stop
            else:
                cpu.ends.add(AFTER_SPI_STOP)
                try:
                    cpu.uc.emu_start(POWER_EXIT | 1, cpu.stop, count=150000)
                finally:
                    cpu.ends.remove(AFTER_SPI_STOP)
                assert cpu.reg("pc") == AFTER_SPI_STOP and not cpu.reg("primask") and not cpu.reg("basepri")
                assert cpu.byte(MOUSE_TIMER_READY) == 0
                assert self.sleep_order[order_mark:] == ["timer-stop", "spi-stop"]
                pending = cpi.PAGE_UNKNOWN | policy.WARM_PENDING
                assert self.flags == pending and not cpu.byte(policy.READY) and not cpu.byte(policy.WARM_STATUS)
                power = cpu.uc.context_save()
                self.sensor.power_stack = False
                events = len(self.sensor.events)
                wire = len(self.sync_starts), len(self.sync_stops)
                self.resume_worker(old_worker)
                observed = (self.flags, cpu.u32(policy.SENSOR_OWNED),
                            cpu.byte(policy.READY), cpu.byte(policy.WARM_STATUS), self.sensor.events[events:])
                assert observed == (pending, 1, 0, 0, []), observed
                assert self.pending_sensor() == 1
                events = len(self.sensor.events)
                self.resume_worker(cpu.uc.context_save(), dequeue=True)
                assert not self.pending_sensor()
                observed = (self.flags, cpu.u32(policy.SENSOR_OWNED),
                            cpu.byte(policy.READY), cpu.byte(policy.WARM_STATUS), self.sensor.events[events:])
                assert observed == (pending, 1, 0, 0, []), observed
                assert (len(self.sync_starts), len(self.sync_stops)) == wire
                self.sensor.power_stack = True
                self.thread_context(paw=False)
                cpu.uc.context_restore(power)
                cpu.uc.emu_start(AFTER_SPI_STOP | 1, cpu.stop, count=150000)
                assert cpu.reg("pc") == cpu.stop
        finally:
            self.sensor.power_stack = False
        assert not cpu.u32(DRIVER_POINTER) and not cpu.u32(SPI_ENABLED)
        assert cpu.byte(MOUSE_TIMER_READY) == 0
        assert not cpu.reg("basepri") and not cpu.reg("primask")
        assert self.sleep_order[order_mark:] == ["timer-stop", "spi-stop", *PAW_THREADS,
                                                 "descriptor-return", "spi-stop"]
        assert self.resumed[resumed_mark:] == [POWER_THREAD]


def _verify_stop_interleave(candidate, boundary, wire, *, deep):
    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _SleepReplay(cpu)
        replay.unknown_page()
        replay.sensor.fault = lambda event: event[:3] == ("w", 5, 0x7F)
        replay.sleep(deep=True)
        assert not cpu.byte(policy.READY)
        replay.sensor.fault = None
        replay.wake()
        pending = cpi.PAGE_UNKNOWN | policy.WARM_PENDING
        assert replay.flags == pending and replay.pending_sensor() == 1

        if boundary == SPI_WAIT_RETURN:
            replay.sensor.fault = lambda event: event == ("w", 0, 0x40, 0x92)
        older = replay.pause_worker(boundary, lambda: (
            cpu.byte(policy.SPI_WRITE_BUF) == wire[0] and
            (len(wire) == 1 or cpu.byte(policy.SPI_WRITE_BUF + 4) == wire[1]) and
            (boundary != SPI_WAIT_RETURN or replay.sensor.events[-1] == ("w", 0, 0x40, 0x92, False))))
        assert replay.flags == pending | policy.WARM_ACTIVE and not replay.pending_sensor()
        assert not cpu.u32(SPI_IDLE)  # The old SPI wrapper has yet to release the port.
        replay.post_sensor_event(7, 1)
        replay.sleep(deep=deep, old_worker=older)
        assert not cpu.byte(policy.READY) and replay.flags == pending

        replay.sensor.fault = None
        replay.sensor.registers[0, 0x15] = 0xBF
        replay.wake()
        assert replay.pending_sensor() == 1
        replay.consume_sensor()
        assert cpu.byte(policy.READY) and cpu.byte(policy.WARM_STATUS) == 0xBF and not replay.flags
        replay.poll(started=True)


def verify(candidate, original):
    layout = policy.replay_layout()
    for deep in (False, True):
        returns = SHUTDOWN_RETURN if deep else STANDBY_RETURN
        traces = []
        for image in (original, candidate):
            with Arm(image, layout=layout) as cpu:
                replay = _SleepReplay(cpu)
                assert cpu.run(MOUSE_TIMER_START) == 1
                cpu.uc.mem_write(policy.READY, b"\1")
                replay.sleep(deep=deep)
                assert replay.exits == [(returns, int(not deep))] and not replay.flags
                traces.append(replay.sensor.events)
        assert traces[0] == traces[1]
        if deep:
            assert traces[1] == [("w", 0, 0x3B, 0xB6, True)]
        else:
            assert traces[1][0] == ("r", 0, 0x40, 0x12, True)
            assert traces[1][1] == ("w", 0, 0x77, 0x4E, True)
            assert [event[2] for event in traces[1][-5:]] == [2, 3, 4, 5, 6]

        with Arm(candidate, layout=layout) as cpu:
            replay = _SleepReplay(cpu)
            replay.unknown_page()
            replay.sleep(deep=deep)
            assert replay.exits == [(returns, int(not deep))]
            assert replay.sensor.events == [("w", 5, 0x7F, 0, True), RESTORE[1], *traces[1]]
            assert replay.flags == cpi.PAGE_UNKNOWN and cpu.u32(policy.SENSOR_OWNED) == 1

        with Arm(candidate, layout=layout) as cpu:
            replay = _SleepReplay(cpu)
            replay.unknown_page()
            replay.sensor.fault = lambda event: event[:3] == ("w", 5, 0x7F)
            replay.sleep(deep=deep)
            assert replay.exits == [(returns, int(not deep))]
            assert replay.sensor.events == [("w", 5, 0x7F, 0, False)] * policy.BANK_RESTORE_ATTEMPTS
            assert replay.flags == cpi.PAGE_UNKNOWN and cpu.u32(policy.SENSOR_OWNED) == 1
            assert replay.sensor.page == 5 and not cpu.byte(policy.WARM_REST)

            replay.sensor.fault = None
            replay.sensor.events.clear()
            replay.wake(interleave=True)
            assert replay.probes == [3] and replay.attachments == [1]
            assert replay.resumed == [POWER_THREAD, *PAW_THREADS]
            assert cpu.byte(policy.READY) == int(not deep) and replay.pending_sensor() == 1
            assert replay.flags == cpi.PAGE_UNKNOWN | policy.WARM_PENDING
            replay.sensor.events.clear()
            replay.consume_sensor()
            assert replay.sensor.events == [*RESTORE, *WARM_WRITES]
            assert not replay.flags and cpu.byte(policy.READY) and not cpu.u32(policy.SENSOR_OWNED)
            replay.poll(started=True)

    stop_boundaries = ((SPI_WRITE_RETURN, b"\xc0\x92", False),
                       (SPI_WRITE_RETURN, b"\xff\0", False),
                       (SPI_READ_RETURN, b"\x15", True),
                       (SPI_READ_ADDRESS_RETURN, b"\x7f", False),
                       (SPI_WAIT_RETURN, b"\xc0\x92", True))
    for boundary, wire, deep in stop_boundaries:
        _verify_stop_interleave(candidate, boundary, wire, deep=deep)
    return dict(pm_exit_modes=2, pm_exit_faults=2, legacy_spi_order=True, pm_stop_interleaves=len(stop_boundaries))
