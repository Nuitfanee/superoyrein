"""Replay the native PONG PM probe and deferred warm PAW3950 attach."""
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.delivery.pong_motion import DRIVER_POINTER, EXCEPTION_END, IRQ_END, PAW3950_DRIVER
from superlamzu.platforms.emulation import Arm
from superlamzu.platforms.thumb import absolute_jump
from superlamzu.targets.pong_zero import (
    MOUSE_CURRENT_THREAD, MOUSE_HEAP_INIT, MOUSE_PAW_THREAD, MOUSE_SENSOR_SPI_SITES,
    MOUSE_REPORT_DIVIDER, MOUSE_TIMER, MOUSE_TIMER_READY, MOUSE_TIMER_START, mouse_runtime,
)

from . import pong_cpi as cpi, pong_policy as policy
from .pong_sensor_state import WARM_SHUTDOWN_RELEASE, WARM_STANDBY_RELEASE


POWER_WORKER, POWER_WAIT = 0x0E06B714, 0x0E06B88E
POWER_THREAD = 0x23008A20
PROBE_RETURN, ATTACH_RETURN = 0x0E06B804, 0x0E070436
THREAD_RESUME, THREADS_STARTED = 0x0E07BA00, 0x2300D944
WAKE_REQUEST, PM_BUSY = 0x23009FC0, 0x23009FB0
TIMER_IRQ, TIMER, SPIM = IRQ_END, MOUSE_TIMER, 0x5F9A5000
TIMER_EVENT, EXCEPTION_TIMER = TIMER + 0x140, EXCEPTION_END
SPI_WRITE_RETURN, SPI_READ_ADDRESS_RETURN, SPI_READ_RETURN = 0x0E06BEF2, 0x0E06BF6E, 0x0E06BF84
SPI_WAIT_RETURN, SPI_SIGNAL = mouse_runtime(0x0E087626), 0x23007854
SPI_ENABLED, SPI_IDLE = 0x23009FD0, 0x23009FD4
SPI_STOP_TASK = 0x0E06BDB4
GPIO0, WATCHDOG = 0x5F938000, 0x53013000
RESTORE = ("w", 0, 0x7F, 0, True), ("r", 0, 0x7F, 0, True)
WARM_WRITES = (("w", 0, 0x5B, 0x40, True), ("r", 0, 0x15, 0xB7, True),
               ("r", 0, 0x40, 0x12, True), ("w", 0, 0x40, 0x92, True))


class _WakeSPI(policy._SensorReplay):
    power_stack = False

    def check_lock(self, cpu):
        assert not cpu.u32(SPI_IDLE)
        if not self.power_stack:
            super().check_lock(cpu)


class _WakeReplay(policy._PolicyReplay):
    def __init__(self, cpu):
        super().__init__(cpu, sensor=_WakeSPI)
        self.resumed, self.probes, self.attachments, self.delays, self.bursts = [], [], [], [], []
        self.sync_starts, self.sync_stops = [], []
        self.stamp = 0
        for page in (GPIO0, WATCHDOG, TIMER, SPIM, 0xE000E000, 0x2FC0F000):
            cpu.uc.mem_map(page, 0x1000)
        cpu.put32(GPIO0 + 0xC, 0x100)  # No simultaneous GPIO wake.
        cpu.put32(0x23005784, SPIM)
        cpu.uc.mem_write(SPI_SIGNAL, SPI_SIGNAL.to_bytes(4, "little") * 2 + bytes(8))
        for entry in (policy.SPI_TRANSFER, policy.SPI_READY, 0x0E07D880, 0x0E07D868):
            cpu.stubs.pop(entry)
        self.enable(cpu)
        cpu.put32(DRIVER_POINTER, PAW3950_DRIVER)
        cpu.uc.mem_write(THREADS_STARTED, b"\1")
        self.sensor.registers.update({(0, 0): 0x53, (0, 2): 0x20, (0, 0x15): 0xB7, (0, 0x40): 0x12})
        # Clock, SPIM startup and unrelated power/radio restore services.
        # The PM worker, GPIO pulse, SPI wrappers and thread dispatch execute.
        for entry in (0x0E069340, 0x0E06E3F8, 0x0E06C768, 0x0E06AB94, 0x0E069794,
                      0x0E06E3C8, 0x0E06DD18, 0x0E06C180, 0x0E07D850, 0x0E06830C,
                      0x0E06C9C8, 0x0E06A7F4):
            cpu.stub(entry)
        cpu.stub(0x0E06BC40, effect=self.enable)
        cpu.stub(0x0E082234, effect=self._time)
        cpu.stub(0x0E082268)
        cpu.stub(THREAD_RESUME, effect=lambda c: self.resumed.append(c.reg("r0")))
        cpu.stub(0x0E0827C6, effect=lambda c: self.delays.append(c.reg("r0")) if c.reg("r0") == 1500 else None)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._start, begin=SPIM, end=SPIM)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._stopped, begin=SPIM + 4, end=SPIM + 4)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._cs, begin=GPIO0 + 4, end=GPIO0 + 4)
        for address, trace in ((PROBE_RETURN, self.probes), (ATTACH_RETURN, self.attachments)):
            cpu.add_hook(UC_HOOK_CODE, self._returned(trace), begin=address, end=address)

    def _returned(self, trace):
        def hook(*_):
            assert not self.cpu.reg("basepri") and not self.cpu.reg("primask")
            trace.append(self.cpu.reg("r0"))
        return hook

    def _start(self, _uc, _access, _address, size, value, _user):
        cpu = self.cpu
        assert size == 4 and value == 1
        tx, rx = cpu.u32(SPIM + 0x740), cpu.u32(SPIM + 0x708)
        send, receive = cpu.u32(SPIM + 0x73C), cpu.u32(SPIM + 0x704)
        if cpu.reg("ipsr") == EXCEPTION_TIMER:
            self.bursts.append((tx, rx))
            if tx:
                assert (tx, rx, cpu.byte(send)) == (1, 0, 0x16)
            else:
                assert rx in (6, 12)
                cpu.uc.mem_write(receive, b"\x20\xb7" + bytes(rx - 2))
            rc = 0
        else:
            self.sync_starts.append((tx, rx))
            rc = self.sensor.transfer_args(cpu, send if tx else 0, tx, receive if rx else 0, rx)
        if not rc:
            cpu.put32(SPIM + 0x108, 1)

    def _cs(self, _uc, _access, _address, size, value, _user):
        if size == 4 and value == 0x80:
            self.sensor.read_register = None

    def _stopped(self, _uc, _access, _address, size, value, _user):
        assert size == 4 and value == 1
        if self.cpu.reg("pc") != SPI_STOP_TASK:
            self.sync_stops.append(self.cpu.reg("pc"))
        self.cpu.put32(SPIM + 0x104, 1)

    def _time(self, _cpu):
        self.stamp += 128
        return self.stamp

    @staticmethod
    def enable(cpu):
        cpu.put32(SPI_ENABLED, 1)
        cpu.put32(SPI_IDLE, 1)

    def thread_context(self, *, paw):
        self.cpu.put32(MOUSE_CURRENT_THREAD, MOUSE_PAW_THREAD if paw else POWER_THREAD)

    @property
    def flags(self):
        return self.cpu.byte(policy.STATE + 6)

    def wake(self, *, interleave=False, taking_over=False):
        cpu = self.cpu
        self.thread_context(paw=False)
        cpu.put32(WAKE_REQUEST, 1)
        cpu.put32(PM_BUSY, 1)
        entry = POWER_WORKER
        cpu.setreg("sp", cpu.layout.stack - 0x8000)
        cpu.setreg("lr", cpu.stop | 1)
        if taking_over:
            cpu.setreg("basepri", 0)
        cpu.ends.add(POWER_WAIT)
        try:
            self.sensor.power_stack = True
            if interleave:
                stop = cpu.uc.hook_add(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(),
                                       begin=policy.POST, end=policy.POST)
                try:
                    cpu.uc.emu_start(entry | 1, cpu.stop, count=150000)
                finally:
                    cpu.uc.hook_del(stop)
                assert cpu.reg("pc") == policy.POST and cpu.u32(cpu.reg("r0")) == policy.WARM_EVENT
                assert self.flags & policy.WARM_PENDING and cpu.byte(MOUSE_TIMER_READY) == 1
                self.poll(started=False, interleave=True)
                entry = policy.POST
            cpu.uc.emu_start(entry | 1, cpu.stop, count=150000)
        finally:
            self.sensor.power_stack = False
            cpu.ends.remove(POWER_WAIT)
        assert cpu.reg("pc") == POWER_WAIT and not cpu.reg("primask") and not cpu.reg("basepri")
        assert not cpu.u32(WAKE_REQUEST) and not cpu.u32(PM_BUSY)
        assert cpu.byte(MOUSE_TIMER_READY) == 1 and cpu.u32(TIMER) == 1

    def poll(self, *, started, interleave=False):
        cpu = self.cpu
        before = len(self.bursts)
        saved = cpu.uc.context_save() if interleave else None
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        divisor = bytes(cpu.uc.mem_read(MOUSE_REPORT_DIVIDER, 2))
        cpu.uc.mem_write(MOUSE_REPORT_DIVIDER, b"\1\0")
        cpu.put32(TIMER_EVENT, 1)
        cpu.setreg("ipsr", EXCEPTION_TIMER)
        try:
            if interleave:
                cpu.setreg("sp", cpu.layout.stack - 0x4000)
                cpu.setreg("lr", cpu.stop | 1)
                cpu.uc.emu_start(TIMER_IRQ | 1, cpu.stop, count=20000)
            else:
                cpu.run(TIMER_IRQ)
            assert cpu.reg("pc") == cpu.stop and not cpu.u32(TIMER_EVENT)
        finally:
            if saved:
                cpu.uc.context_restore(saved)
            else:
                cpu.setreg("ipsr", 0)
            cpu.uc.mem_write(MOUSE_REPORT_DIVIDER, divisor)
        transfers = self.bursts[before:]
        assert transfers in ([(1, 0), (0, 6)], [(1, 0), (0, 12)]) if started else not transfers
        assert not cpu.u32(policy.SENSOR_BUSY)

    def pause_worker(self, boundary, accept=lambda: True):
        cpu = self.cpu
        self.thread_context(paw=True)

        def pause(uc, *_):
            if accept():
                uc.emu_stop()

        stop = cpu.uc.hook_add(UC_HOOK_CODE, pause, begin=boundary, end=boundary)
        cpu.ends.add(policy.SENSOR_RELEASED)
        try:
            cpu.setreg("sp", cpu.layout.stack)
            cpu.setreg("lr", cpu.stop | 1)
            cpu.uc.emu_start(policy.SENSOR_WORKER | 1, cpu.stop, count=150000)
        finally:
            cpu.ends.remove(policy.SENSOR_RELEASED)
            cpu.uc.hook_del(stop)
        observed = cpu.reg("pc"), cpu.reg("basepri"), cpu.reg("primask")
        assert observed == (boundary, 0, 0), (hex(boundary), observed)
        return cpu.uc.context_save()

    def resume_worker(self, context, *, dequeue=False):
        cpu = self.cpu
        self.thread_context(paw=True)
        cpu.uc.context_restore(context)
        if dequeue:
            cpu.uc.emu_start(policy.SENSOR_RELEASED | 1, cpu.stop, count=1)
            assert cpu.reg("pc") != policy.SENSOR_RELEASED
        cpu.ends.add(policy.SENSOR_RELEASED)
        try:
            cpu.uc.emu_start(cpu.reg("pc") | 1, cpu.stop, count=150000)
        finally:
            cpu.ends.remove(policy.SENSOR_RELEASED)
        assert cpu.reg("pc") == policy.SENSOR_RELEASED and not cpu.reg("basepri") and not cpu.reg("primask")

    def consume_sensor(self):
        self.thread_context(paw=True)
        super().consume_sensor()

    def unknown_page(self):
        # First let the native recipe finish; the injected fault applies to
        # the following SUPER overlay and its return-to-bank-zero attempts.
        armed = False

        def overlay_fault(event):
            nonlocal armed
            if event == ("w", 5, 0x44, 0x45):
                armed = True
            return armed and event in {("w", 5, 0x44, 0x45), ("w", 5, 0x7F, 0)}

        assert self.cpu.run(MOUSE_TIMER_START) == 1 and self.cpu.byte(MOUSE_TIMER_READY) == 1
        self.sensor.fault = overlay_fault
        self.post_native_mode(1)
        self.consume_sensor()
        assert self.flags == cpi.PAGE_UNKNOWN and self.sensor.page == 5
        assert self.cpu.u32(policy.SENSOR_OWNED) == 1
        self.sensor.fault = None
        self.sensor.events.clear()
        self.sensor.registers.update({(0, 0): 0x53, (0, 2): 0x20, (0, 0x15): 0xB7, (0, 0x40): 0x12,
                                      (5, 0): 0x53, (5, 2): 0x20})


def _verify_healthy(candidate, original):
    observed = []
    for image in (original, candidate):
        with Arm(image, layout=policy.replay_layout()) as cpu:
            replay = _WakeReplay(cpu)
            cpu.uc.mem_write(cpi.VARIANT, b"\x02\x04")
            replay.wake()
            assert replay.probes == [3] and replay.attachments == [1]
            assert replay.resumed == [MOUSE_PAW_THREAD] and replay.delays == [1500] * 3
            assert cpu.byte(policy.READY) and not cpu.byte(cpi.MODE) and not cpu.byte(cpi.VARIANT)
            assert not replay.pending_sensor() and not replay.flags
            observed.append(replay.sensor.events)
    assert observed[0] == observed[1] == [("r", 0, 0, 0x53, True), ("r", 0, 2, 0x20, True), *WARM_WRITES]


def _verify_failed_probe(candidate):
    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _WakeReplay(cpu)
        replay.unknown_page()
        replay.sensor.fault = lambda event: event[:3] == ("w", 5, 0x7F)
        replay.wake()
        assert replay.probes == [0] and not replay.attachments and not replay.resumed
        assert replay.sensor.events == [("w", 5, 0x7F, 0, False)] * 3
        assert replay.delays == [1500] * 3 and replay.flags == cpi.PAGE_UNKNOWN
        replay.poll(started=False)

        replay.sensor.fault = None
        replay.sensor.events.clear()
        replay.wake(interleave=True)  # A second real PM event, without resetting the firmware.
        assert replay.probes == [0, 3] and replay.attachments == [1]
        assert replay.resumed == [MOUSE_PAW_THREAD]
        assert replay.pending_sensor() == 1 and replay.flags == cpi.PAGE_UNKNOWN | policy.WARM_PENDING
        assert replay.sensor.events == [("w", 5, 0x7F, 0, True), RESTORE[1],
                                        ("r", 0, 0, 0x53, True), ("r", 0, 2, 0x20, True)]
        assert cpu.u32(policy.SENSOR_OWNED) == 1
        replay.poll(started=False)
        replay.sensor.events.clear()
        replay.consume_sensor()
        assert replay.sensor.events == [*RESTORE, *WARM_WRITES]
        assert not replay.pending_sensor() and not replay.flags and not cpu.u32(policy.SENSOR_OWNED)
        assert cpu.byte(policy.READY) and cpu.byte(policy.WARM_STATUS) == 0xB7
        replay.poll(started=True)


def _verify_queue(candidate, original):
    capacity = 10
    with Arm(original, layout=policy.replay_layout()) as cpu:
        replay = _WakeReplay(cpu)
        replay.post_sensor_event(policy.WARM_EVENT)
        replay.consume_sensor()
        assert not replay.sensor.events and not cpu.u32(policy.SENSOR_OWNED)

    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _WakeReplay(cpu)
        replay.unknown_page()
        for _ in range(capacity):
            replay.post_sensor_event(policy.EVENT)
        replay.wake()
        assert replay.pending_sensor() == capacity and replay.flags == policy.WARM_PENDING | cpi.PAGE_UNKNOWN
        replay.sensor.events.clear()
        replay.sensor.fault = lambda event: event == ("r", 0, 0x40, 0x12)
        replay.consume_sensor()
        assert replay.sensor.events == [*RESTORE, *WARM_WRITES[:2], ("r", 0, 0x40, 0x12, False)]
        assert replay.pending_sensor() == capacity - 1 and not cpu.byte(policy.WARM_STATUS)
        assert replay.flags == policy.WARM_PENDING | cpi.PAGE_UNKNOWN and cpu.u32(policy.SENSOR_OWNED)
        replay.poll(started=False)

        replay.sensor.fault = None
        replay.sensor.events.clear()
        replay.post_native_mode(3)
        replay.consume_sensor()
        assert replay.sensor.events == [*RESTORE, *WARM_WRITES]
        assert not replay.flags and not cpu.u32(policy.SENSOR_OWNED)
        while replay.pending_sensor():
            replay.consume_sensor()
        assert cpu.byte(cpi.MODE) == 3 and cpu.byte(policy.STATE + 3) == 0x31


def _verify_superseded_warm(candidate):
    from .pong_warm_exit_checks import _SleepReplay

    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _SleepReplay(cpu)
        replay.unknown_page()
        replay.wake()
        pending = cpi.PAGE_UNKNOWN | policy.WARM_PENDING
        older = replay.pause_worker(SPI_WRITE_RETURN, lambda: (
            cpu.byte(policy.SPI_WRITE_BUF) == 0xC0 and cpu.byte(policy.SPI_WRITE_BUF + 4) == 0x92))
        assert replay.flags == pending | policy.WARM_ACTIVE and not replay.pending_sensor()
        assert not cpu.byte(policy.WARM_STATUS)

        replay.sleep(deep=True)
        replay.sensor.registers[0, 0x15] = 0xBF
        replay.wake(taking_over=True)
        assert replay.flags == pending and replay.pending_sensor() == 1
        replay.resume_worker(older)
        assert replay.flags == pending and not cpu.byte(policy.WARM_STATUS)
        assert cpu.u32(policy.SENSOR_OWNED) and replay.pending_sensor() == 1
        replay.poll(started=False)

        replay.consume_sensor()
        assert not replay.flags and cpu.byte(policy.WARM_STATUS) == 0xBF
        assert not replay.pending_sensor() and not cpu.u32(policy.SENSOR_OWNED)
        replay.poll(started=True)


def _verify_cpi(candidate, *, metadata):
    from .pong_cpi_checks import _applied, _post

    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _WakeReplay(cpu)
        assert cpu.run(MOUSE_HEAP_INIT) == 0
        state = cpu.run(metadata["cpi"]["ensure"])
        assert state
        cpu.uc.mem_write(policy.READY, b"\1")
        _post(cpu, 800, 1200)
        replay.consume_sensor()
        _applied(cpu, state, (800, 1200))

        replay.unknown_page()
        wanted = (5000, 7000)
        replay.sensor.fault = lambda event: event[:3] == ("w", 5, 0x7F)
        _post(cpu, *wanted)
        replay.consume_sensor()
        assert replay.flags == cpi.PAGE_UNKNOWN | cpi.CPI_BLOCKED
        assert cpu.u32(state + cpi.APPLIED_XY) == (1200 << 16) | 800
        replay.poll(started=False)

        replay.sensor.fault = lambda event: event[:3] == ("w", 0, 0x48)
        replay.wake()
        assert replay.flags == cpi.PAGE_UNKNOWN | cpi.CPI_BLOCKED | policy.WARM_PENDING
        replay.sensor.events.clear()
        replay.consume_sensor()
        assert replay.sensor.events[:6] == [*RESTORE, *WARM_WRITES]
        assert any(event[:3] == ("w", 0, 0x48) and not event[4] for event in replay.sensor.events)
        assert replay.flags == cpi.CPI_BLOCKED and cpu.byte(policy.WARM_STATUS) == 0xB7
        assert cpu.u32(state + cpi.APPLIED_XY) == (1200 << 16) | 800
        replay.poll(started=False)

        replay.sensor.fault = None
        replay.post_sensor_event(7, 1)
        replay.consume_sensor()
        _applied(cpu, state, wanted)
        assert not replay.flags and cpu.u32(cpi.REQUEST_Y) == (wanted[0] << 16) | wanted[1]
        replay.poll(started=True)

    worker = metadata["cpi"]
    # This MRS follows the CPI commit and precedes the event's warm generation check.
    event, following = worker["event"], metadata["policy"]["commit5"]
    late_boundary = event + candidate.get(event, following - event).index(b"\xef\xf3\x10\x8c")
    for boundary, after_optical in ((worker["precommit"], False), (late_boundary, True)):
        _verify_cpi_interleave(candidate, worker, boundary, after_optical=after_optical)


def _verify_cpi_interleave(candidate, worker, boundary, *, after_optical):
    from .pong_cpi_checks import _applied, _post
    from .pong_warm_exit_checks import _SleepReplay

    with Arm(candidate, layout=policy.replay_layout()) as cpu:
        replay = _SleepReplay(cpu)
        assert cpu.run(MOUSE_HEAP_INIT) == 0
        state = cpu.run(worker["ensure"])
        assert state
        cpu.uc.mem_write(policy.READY, b"\1")
        prior, wanted = (800, 1200), (1800, 5500)
        _post(cpu, *prior)
        replay.consume_sensor()
        _applied(cpu, state, prior)
        previous = cpu.u32(state + cpi.APPLIED_XY)

        replay.unknown_page()
        _post(cpu, *wanted)
        older = replay.pause_worker(boundary)
        assert cpu.reg("r0") == cpi.VERIFIED and replay.flags == cpi.PAGE_UNKNOWN
        history = (wanted[0] | wanted[1] << 16) if after_optical else previous
        assert cpu.u32(state + cpi.APPLIED_XY) == history
        replay.sleep(deep=True)
        replay.wake(taking_over=True)
        replay.resume_worker(older)
        assert replay.flags == cpi.PAGE_UNKNOWN | cpi.CPI_BLOCKED | policy.WARM_PENDING
        assert cpu.u32(state + cpi.APPLIED_XY) == history and cpu.byte(state + cpi.STATUS) == cpi.UNVERIFIED
        assert replay.pending_sensor() == 1 and cpu.u32(policy.SENSOR_OWNED)
        replay.poll(started=False)

        replay.consume_sensor()
        _applied(cpu, state, wanted)
        replay.poll(started=True)


def verify(candidate, original, *, metadata):
    """Verify the opt-in warm recovery from exported sparse APP images."""
    from . import pong_warm_exit_checks

    if not __debug__:
        raise RuntimeError("PONG warm recovery verification requires Python without -O")
    spec = metadata["policy"]["warm_recovery"]
    if spec["event"] != policy.WARM_EVENT:
        raise ValueError("PONG warm recovery event metadata changed")
    hooks = ((policy.WARM_PROBE, "probe", "b.w"), (policy.WARM_ATTACH, "attach", "bl"),
             (policy.WARM_SUSPEND, "suspend", "b.w"), (policy.WARM_SHUTDOWN, "shutdown", "b.w"),
             (WARM_SHUTDOWN_RELEASE, "release", "b.w"), (WARM_STANDBY_RELEASE, "release", "bl"),
             (policy.WARM_STOP, "stop", "bl"))
    for name in ("bank0", "apply", *(name for _, name, _ in hooks)):
        entry = spec[name]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError(f"PONG warm recovery entry outside the APP tail: {name}")
    for site, name, branch in hooks:
        entry = spec[name]
        expected = assemble(f"{branch} #{entry:#x}", site)
        if (original.get(site, len(expected)) != policy.WARM_SITES[site]
                or candidate.get(site, len(expected)) != expected):
            raise ValueError(f"PONG warm recovery hook changed at {site:#x}")
    for site, before in MOUSE_SENSOR_SPI_SITES.items():
        entry = spec["spi"][hex(site)]
        if entry & 1 or not original.end <= entry < candidate.end or entry not in candidate.mem:
            raise ValueError(f"PONG register SPI guard outside the APP tail at {site:#x}")
        if site >= 0x0E087616:
            expected = absolute_jump(entry, mouse_runtime(site), len(before))
        else:
            branch = "bl" if site in (0x0E06BEDE, 0x0E06BEEE, 0x0E06BF6A, 0x0E06BF80) else "b.w"
            expected = assemble((f"{branch} #{entry:#x}", *(("nop",) if len(before) == 6 else ())), site)
        if original.get(site, len(before)) != before or candidate.get(site, len(before)) != expected:
            raise ValueError(f"PONG register SPI hook changed at {site:#x}")
    _verify_healthy(candidate, original)
    _verify_failed_probe(candidate)
    _verify_queue(candidate, original)
    _verify_superseded_warm(candidate)
    if "cpi" in metadata:
        _verify_cpi(candidate, metadata=metadata)
    exits = pong_warm_exit_checks.verify(candidate, original)
    return dict(result="PASS", transport="native-warm", extra_page_attempts=policy.BANK_RESTORE_ATTEMPTS,
                native_retry=True, queue_full=True, cpi_gate="cpi" in metadata,
                irq_interleaves=1 + exits["pm_exit_faults"],
                worker_interleaves=1 + 2 * ("cpi" in metadata) + exits["pm_stop_interleaves"], **exits)
