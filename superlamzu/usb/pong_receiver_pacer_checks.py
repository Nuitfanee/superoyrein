"""Drive real PONG .04.11 RF, DWC2 and TIMER130 handlers on one event timeline."""

from itertools import pairwise
from struct import unpack

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

from superlamzu.inputs.button_resync_checks import _atomics
from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_mouse_rf_checks as rf
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio.pong_live_delta import _QueueReplay
from superlamzu.radio.pong_receiver_staging_checks import _run_egu
from superlamzu.sensors.pong_policy import replay_layout

from . import pong_receiver_pacer as pacer
from .pong_receiver_delivery_checks import _CLASS, _CLASS_LOOP, _CTX
from .pong_receiver_rate import RF_RATE, USB_DIVIDER, USB_RATE
from .pong_receiver_rate_checks import _RateReplay


TIMER, SOURCE, DPPI = pacer.TIMER, pacer.SOURCE, pacer.DPPIC
_VECTOR = 0x230006C8
_CC3 = TIMER + 0x54C


class _Clock:
    """Model register side effects. IRQ times follow compare writes, not USB IN."""

    def __init__(self, receiver):
        self.b = receiver
        a = self.a = receiver.cpu
        self.now = self.origin = 0
        self.ticks, self.timeouts, self.enables = [], [], []
        # Link just the enumerated high-speed mouse class into the native
        # configuration list. Event 5 now reaches the actual SOF callback.
        a.uc.mem_write(_CTX + 112, b"\x23")
        a.uc.mem_write(_CTX + 52, b"\x02")
        a.uc.mem_write(_CTX + 60, b"\x01")
        a.put32(_CTX + 96, 0x230034F8)
        a.put32(0x230034F8 + 12, 0x23004EA0)
        assert a.u32(0x23004EA0 + 4) == _CLASS
        assert a.run(0x0E0BEC30, _CTX) == 0x230034F8
        _atomics(a, [(0x0E0B1AE8, 0x0E0B1B04)])
        a.add_hook(UC_HOOK_MEM_WRITE, self._write, begin=DPPI, end=SOURCE + 0xFFF)
        for site, log in ((pacer.FREE_RUN, self.timeouts), (pacer.TIMER_CONFIG, self.enables),
                          (0x0E0C3C88, self.ticks)):
            pc = native.receiver_runtime(site)
            a.add_hook(UC_HOOK_CODE, lambda *_, log=log: log.append(self.now), begin=pc, end=pc)
        a.run(0x0E0B1AD4)
        assert a.u32(_VECTOR) == native.receiver_runtime(0x0E0C37BC) | 1
        assert a.u32(TIMER + 0x510) == 4 and a.u32(TIMER + 0x540) == 125
        assert a.u32(TIMER + 0x300) == 1 << 16 and a.u32(TIMER) == 1
        receiver.event(5)
        assert a.byte(pacer.SOF_ACTIVE) == 1 and self.enables == [0]

    def _write(self, _uc, _access, address, _size, value, _data):
        if address == TIMER + 12 and value:
            self.origin = self.now
        for reg in (TIMER + 0x300, DPPI + 0x500):
            if address == reg + 4:
                self.a.put32(reg, self.a.u32(reg) | value)
            elif address == reg + 8:
                self.a.put32(reg, self.a.u32(reg) & ~value)

    def edge(self, present):
        a = self.a
        if not present or not a.u32(DPPI + 0x500) & 16 or a.u32(SOURCE + 0x1D4) != pacer.ROUTE:
            return
        if a.u32(TIMER + 0xCC) == pacer.ROUTE:
            assert not a.u32(TIMER + 0x8C)
            a.put32(_CC3, self.now - self.origin)
        if a.u32(TIMER + 0x8C) == pacer.ROUTE:
            self.origin = self.now

    def sof(self, frame):
        self.a.put32(pacer.DSTS, (frame & 0x3FFF) << 8)
        self.b.irq(8)
        self.b._iteration(0x0E0B6A20, _CLASS_LOOP)
        assert not self.a.reg("primask") and not self.a.reg("basepri")

    def advance(self, until, service=None):
        a = self.a
        while True:
            enabled = a.u32(TIMER + 0x300) >> 16
            due = [(self.origin + a.u32(TIMER + 0x540 + 4*i), i)
                   for i in (0, 1) if enabled & (1 << i)]
            t, channel = min((v for v in due if v[0] > self.now), default=(until + 1, None))
            if t > until:
                self.now = until
                return
            self.now = t
            event = TIMER + 0x140 + 4*channel
            a.put32(event, 1)
            if a.u32(TIMER + 0x200) & (1 << channel):
                self.origin = t
            a.setreg("ipsr", 434)
            try:
                a.run(a.u32(_VECTOR) & ~1)
            finally:
                a.setreg("ipsr", 0)
            assert not a.u32(event) and not a.reg("primask") and not a.reg("basepri")
            if service:
                service()


def _traffic(mouse, receiver, rate, *, missing=False, recover=None):
    """Supply numbered Q2 samples. Let the native mouse choose frame sizes."""
    period, count = 16000 // rate, 72
    with Arm(mouse, layout=replay_layout()) as m, _RateReplay(receiver) as b:
        q = _QueueReplay(m)
        rf.prepare(m)
        rf.rate(m, rate)
        b.reconnect(rate)
        b.dispatch_link()
        b.consume_control()
        a = b.cpu
        m.uc.mem_write(rf.TX_PID, bytes([a.byte(native.RX_PID)]))
        m.uc.mem_write(rf.REVERSE_PID, bytes([a.byte(native.TX_SEQ)]))
        clock = _Clock(b)
        slot = int.from_bytes(m.uc.mem_read(q.SLOT_US, 2), "little")
        stop = (count + 8) * period
        end = stop + (58 if missing and recover is None else 10) * period
        events = sorted(
            [(t, "sample") for t in range(40, count * period, period)]
            + [(t, "radio") for t in range(slot - 10, stop, slot)]
            + [(t, "edge") for t in range(0, end, 125)]
            + [(t, "sof") for t in range(8, end, 125)]
            + [(t, "in") for t in range(55, end, 125)]
        )
        sent, received, stamps = [], [], []
        sample = peak = 0
        request = None

        def service():
            nonlocal request
            b.work()
            if not request and b.request:
                request = b.arm()

        for t, kind in events:
            clock.advance(t, service)
            if kind == "sample":
                sample += 1
                assert q.send(sample, -sample) == 1
            elif kind == "radio":
                frame = q.wire(8)
                if m.byte(q.RF_STATE) == 4:
                    rf.tx_end(m)
                    ack = b.rx.receive_irq(frame)
                    _run_egu(a)
                    rf.receive(m, ack)
                    assert m.byte(q.RF_STATE) == 8
                    if frame[2] == 2 and frame[0] in (7, 11):
                        sent.extend(unpack("<hh", frame[j:j+4]) for j in range(4, len(frame), 4))
                    head, tail, _, _ = b.header()
                    peak = max(peak, (head - tail) % 25)
                m.put32(rf.TIMER + 0x14C, 1)
                m.run(q.TX_IRQ, count=30000)
            elif kind == "edge":
                clock.edge(not missing or (recover is not None and t >= recover))
            elif kind == "sof":
                clock.sof(t // 125)
            elif request:
                received.append(unpack("<BbhhH", b.complete(request))[2:4])
                stamps.append(t)
                request = None
            service()
        assert sent == [(i, -i) for i in range(1, count + 1)]
        assert not b.request and b.header()[0] == b.header()[1]
        assert a.byte(RF_RATE) == a.byte(USB_RATE) == rate and a.byte(USB_DIVIDER) == 128 // rate
        half = missing and len(clock.timeouts) > 1 and rate != 128
        gaps = {y - x for x, y in pairwise(stamps[10:])}
        assert gaps == {period * (2 if half else 1)}, (rate, gaps)
        if half:
            assert peak == 24 and len(received) < count
        else:
            assert received == sent and peak <= (1 if rate == 128 else 2)
        if recover is not None:
            assert clock.enables == [0]  # The pacer is still in an active movement cycle.
        return stamps, dict(interval_us=gaps.pop(), queue_peak=peak, delivered=len(received),
                            timeouts=len(clock.timeouts), sync_starts=len(clock.enables))


def _recovery(candidate):
    with _RateReplay(candidate) as b:
        a, clock = b.cpu, _Clock(b)
        frame = 0x3FE0
        t = 250

        def step(*, pulse=True, delay=0, increment=1):
            nonlocal frame, t
            clock.advance(t + delay)
            clock.edge(pulse)
            clock.advance(t + 12)
            frame += increment
            clock.sof(frame)
            t += 125

        step(pulse=False)
        assert clock.timeouts == [200] and a.u32(TIMER + 0xCC) == pacer.ROUTE
        # Missing pulses, stale DSTS, nonadjacent microframes and a phase
        # excursion must each break a streak that is one hit short.
        for disturbance in (dict(pulse=False), dict(increment=0), dict(increment=2), dict(delay=6)):
            for _ in range(pacer.STABLE_FRAMES - 1):
                step()
            step(**disturbance)
            assert clock.enables == [0] and not a.u32(TIMER + 0x8C)
            assert a.u32(TIMER + 0x540) == 125 and a.u32(TIMER + 0x200) == 1
        frame = 0x3FFB
        for _ in range(pacer.STABLE_FRAMES - 1):
            step()
            assert not a.byte(pacer.SOF_ACTIVE)
        step()
        assert len(clock.enables) == 2 and a.byte(pacer.SOF_ACTIVE)
        assert not a.u32(pacer.PROBE) and not a.u32(_CC3) and not a.u32(TIMER + 0xCC)
        assert a.u32(TIMER + 0x8C) == pacer.ROUTE and a.u32(TIMER + 0x540) == 75
        for _ in range(10):
            step()
        assert clock.timeouts == [200] and {y-x for x, y in pairwise(clock.ticks[-8:])} == {125}
        for _ in range(10):
            step(pulse=False)
        assert len(clock.timeouts) == 2 and len(clock.enables) == 2

    for transition in ("suspend", "reset", "reconfigure", "detach"):
        with _RateReplay(candidate) as b:
            a, clock = b.cpu, _Clock(b)
            clock.advance(258)
            clock.sof(2)
            assert a.u32(TIMER + 0xCC) == pacer.ROUTE
            if transition == "suspend":
                b.suspend()
            elif transition == "reset":
                b.irq(0x1000)
                b.bus_irq(0x2000)
            elif transition == "detach":
                b.event(1)
            else:
                b.event(5)
            assert not a.u32(pacer.PROBE) and not a.u32(_CC3) and not a.u32(TIMER + 0xCC)
            if transition != "reconfigure":
                assert not a.u32(DPPI + 0x500) & 16 and not a.u32(SOURCE + 0x1D4)
            if transition == "suspend":
                b.resume()
            elif transition == "reset":
                b.event(5)
            if transition != "detach":
                assert a.byte(pacer.SOF_ACTIVE) and a.u32(TIMER + 0x8C) == pacer.ROUTE

    with _RateReplay(candidate) as b:
        a, clock = b.cpu, _Clock(b)
        clock.advance(258)
        a.put32(_CC3, 0x1234)
        clock.sof(2)
        assert a.u32(_CC3) == 0x1234 and not a.u32(TIMER + 0xCC) and not a.u32(pacer.PROBE)
        assert a.u32(TIMER + 0x540) == 125


def verify(candidate, original, mouse, factory_mouse):
    _recovery(candidate)
    rows = []
    for rate in (16, 32, 64, 128):
        before, _ = _traffic(factory_mouse, original, rate)
        after, healthy = _traffic(mouse, candidate, rate)
        assert before == after and not healthy["timeouts"]
        _, fault = _traffic(factory_mouse, original, rate, missing=True)
        _, fixed = _traffic(mouse, candidate, rate, missing=True)
        assert fault["timeouts"] > 1 and fixed["timeouts"] == 1 and fixed["sync_starts"] == 1
        rows.append(dict(rate_hz=rate * 1000 // 16, normal=healthy, factory_missing=fault,
                         fallback=fixed))
    _traffic(mouse, candidate, 64, missing=True, recover=6000)
    return dict(cases=rows, matched_normal_completion=True, samples_per_rate=72,
                fresh_capture_relock=True, motion_deferred=True, bus_lifecycle=True)
