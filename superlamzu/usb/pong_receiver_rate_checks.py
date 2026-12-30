"""Replay RF reconnect across USB suspend and resume on PONG CPURAD .04.11."""

from collections import deque
from dataclasses import replace
from itertools import pairwise
from struct import pack

from unicorn import UC_HOOK_CODE

from superlamzu.builds.hexfile import Image
from superlamzu.inputs.button_resync_checks import _atomics
from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_mouse_rf_checks as mouse_rf
from superlamzu.radio import pong_receiver_native as n
from superlamzu.radio import pong_receiver_staging_checks as rf
from superlamzu.radio.pong_live_delta import _QueueReplay
from superlamzu.sensors.pong_policy import replay_layout as mouse_layout
from superlamzu.targets.pong_zero import MOUSE, MOUSE_TIMER, MOUSE_TRANSPORT

from .pong_receiver_delivery_checks import Delivery, _CLASS_LOOP, _CTX, _hid, ram
from .pong_receiver_rate import _HANDOFF, _PENDING


_RF_RATE, _USB_RATE, _DIVIDER = 0x23008633, 0x23003AAD, 0x23003AAC
_MOUSE_RF_COUNTER, _MOUSE_RF_INTERVAL = 0x2300CFEE, 0x2300CFEF
_APP_CONTROL_READY, _APP_CONTROL_BUSY, _APP_CONTROL_QUEUE = 0x230081F7, 0x23006278, 0x23004C24
_CLASS_FLAGS = (0x230035C6, 0x23003622, 0x2300367E)
_CLASS_NOTIFY_POOL, _CLASS_NOTIFY_WORK = 0x23004B90, 0x23003310
_LINK_WORK = 0x230056A0
_SUSPEND, _RESUME = 1 << 11, 1 << 31
_TIMER130_COMPARE0 = 0x5F9A2140
_SET_RATE = ram(0x0E0C3AE0)
# Native codes for 500, 1000, 2000, 4000 and 8000 Hz.
_UPSHIFTS = ((2, 16), (16, 32), (32, 64), (64, 128))


class _RateReplay(Delivery):
    def __init__(self, image):
        super().__init__(image)
        a = self.cpu
        self.link_work = deque()
        self.rate_updates = []
        if image.get(0x0E0B3C50, 6) == bytes.fromhex("0f4bd3e8af4f"):
            _atomics(a, ((0x0E0B3C50, 0x0E0B3C56),))
        _atomics(a, ((0x0E0B3CA6, 0x0E0B3CAC), (0x0E0B3C08, 0x0E0B3C0E)))
        a.add_hook(UC_HOOK_CODE, self._record_rate, begin=_SET_RATE, end=_SET_RATE)

        # Run the stock callback registration and copy the RF configuration.
        config = 0x230062A8
        stop = 0x0E0B3DBE
        a.ends.add(stop)
        try:
            a.run(0x0E0B3D9A, config)
            assert a.reg("pc") == stop
        finally:
            a.ends.remove(stop)
        rf._init_egu(a)
        a.run(0x0E0B43BC)
        # Execute the EGU ISR and the callback registered in the queued work
        # item; the fixture supplies scheduling, not the rate or link state.
        a.stub(ram(0x0E0C61D4), effect=self._schedule_link)

        # Delivery provides the enumerated HID endpoint. Initialize the USB
        # notification slab free list and register the original app callback;
        # IRQ, class queue, work dispatcher and app callback then run natively.
        a.run(0x0E0BF2E4, _CTX, a.u32(0x0E0B2ECC))
        slab = _CLASS_NOTIFY_POOL
        buf, count, size = (a.u32(slab + off) for off in (8, 16, 20))
        assert (count, size) == (8, 16)
        for i in range(count):
            a.put32(buf + i * size, buf + (i + 1) * size if i + 1 < count else 0)
        a.put32(slab + 12, buf)
        # The native configure path enables its app control ring. Delay
        # vendor endpoint I/O when turning that worker below, so this replay
        # observes native dequeuing and rate application without another USB EP.
        a.uc.mem_write(_APP_CONTROL_READY, b"\1")
        a.stub(0x0E0C232C)
        a.stub(0x0E0BC5F0)

    def _record_rate(self, *_):
        self.rate_updates.append(self.cpu.reg("r0"))

    def _schedule_link(self, a):
        assert a.reg("ipsr") == 53 and a.reg("r1") == _LINK_WORK
        self.link_work.append(a.reg("r1"))
        return 1

    def _radio_end(self):
        a = self.cpu
        a.put32(rf.RADIO + 0x218, 1)
        a.put32(rf.RADIO + 0xE0C, 1)
        a.put32(rf.RADIO + 0xE10, a.byte(rf.RX_PIPE))
        a.setreg("ipsr", 60)
        try:
            a.run(a.u32(rf.RX_VECTOR) & ~1, count=30000)
        finally:
            a.setreg("ipsr", 0)
        assert not a.u32(rf.RADIO + 0x218) and not a.reg("primask") and not a.reg("basepri")

    def reconnect(self, rate):
        a = self.cpu
        state = n.RADIO_STATE
        # Enter the native search receive window and supply its DMA payload.
        # The radio IRQ validates DA, negotiates rate and emits AD. The A8
        # uplink completes the link and triggers the rate notification work.
        a.uc.mem_write(state + 4, b"\0")
        a.uc.mem_write(state + 8, b"\0")
        a.uc.mem_write(state + 0x189, b"\1")
        a.uc.mem_write(state + 0x89, bytes((3, 0xDA, rate, 0)))
        assert not self.link_work
        self._radio_end()
        assert a.byte(_RF_RATE) == rate and a.byte(state + 0x189) == 3
        assert a.byte(state + 10) == 0xAD
        self._radio_end()  # AD transmit completion.
        assert a.byte(state + 0x189) == 8 and not a.byte(state + 4)
        seq = a.byte(n.RX_PID) | a.byte(n.TX_SEQ) << 1
        assert self.rx.receive_irq(bytes((2, seq, 0xA8)))[2] == 0xA8
        assert a.byte(state + 4) == 1 and a.u32(rf.EGU + 4) == 1
        a.put32(rf.EGU + 4, 0)
        a.put32(rf.EGU + 0x104, 1)
        a.setreg("ipsr", 53)
        try:
            a.run(a.u32(rf.EGU_VECTOR) & ~1)
        finally:
            a.setreg("ipsr", 0)
        assert not a.u32(rf.EGU + 0x104) and list(self.link_work) == [_LINK_WORK]

    def dispatch_link(self):
        a = self.cpu
        work = self.link_work.popleft()
        a.run(a.u32(work + 4) & ~1, work)

    def bus_irq(self, bits, *, before_application=None, before_publish=None, preempt_at=None):
        self.irq(bits)
        self._iteration(0x0E0B6A20, _CLASS_LOOP)
        if before_application is not None:
            before_application()
        a = self.cpu
        entry = a.u32(_CLASS_NOTIFY_WORK + 4) & ~1
        if before_publish is None:
            a.run(entry, _CLASS_NOTIFY_WORK)
            return
        # Stop at an unmasked instruction boundary before USB is published.
        # A predicate lets a regression examine the first eligible boundary.
        continuation = ram(0x0E0C36BC) if preempt_at is None else None
        hook = None
        if preempt_at is None:
            a.ends.add(continuation)
        else:
            def at_boundary(uc, address, *_):
                nonlocal continuation
                if preempt_at():
                    continuation = address
                    a.ends.add(address)
                    uc.emu_stop()

            hook = a.uc.hook_add(UC_HOOK_CODE, at_boundary)
        try:
            a.run(entry, _CLASS_NOTIFY_WORK)
            assert continuation is not None and a.reg("pc") == continuation
            assert not a.reg("primask") and not a.reg("basepri")
        finally:
            a.ends.discard(continuation)
            if hook is not None:
                a.uc.hook_del(hook)
        context, layout = a.uc.context_save(), a.layout
        try:
            a.layout = replace(layout, stack=layout.stack - 0x8000)
            before_publish()
        finally:
            a.layout = layout
            a.uc.context_restore(context)
        a.uc.emu_start(continuation | 1, a.stop, count=20000)
        assert a.reg("pc") == a.stop

    @property
    def pending_control(self):
        return self.cpu.u32(_APP_CONTROL_QUEUE + 32)

    def consume_control(self):
        a = self.cpu
        count = self.pending_control
        assert count
        busy = a.u32(_APP_CONTROL_BUSY)
        a.put32(_APP_CONTROL_BUSY, 1)
        try:
            self._iteration(ram(0x0E0C40A0), ram(0x0E0C40AC))
        finally:
            a.put32(_APP_CONTROL_BUSY, busy)
        assert self.pending_control == count - 1

    def suspend(self):
        self.bus_irq(_SUSPEND)
        assert self.cpu.byte(n.USB_APP_STATE) == 3 and self.cpu.u32(n.USB_BLOCKED) == 1

    def resume(self, *, classes=True, before_application=None, before_publish=None, preempt_at=None):
        a = self.cpu
        flags = tuple(a.byte(address) for address in _CLASS_FLAGS)
        assert any(flags)
        # Exercise the second app resume branch after class flags change while
        # suspended. Restore host enumeration in the model before motion.
        if not classes:
            for address in _CLASS_FLAGS:
                a.uc.mem_write(address, b"\0")
        self.bus_irq(_RESUME, before_application=before_application, before_publish=before_publish,
                     preempt_at=preempt_at)
        if not classes:
            for address, value in zip(_CLASS_FLAGS, flags):
                a.uc.mem_write(address, bytes((value,)))
        assert a.byte(n.USB_APP_STATE) == 2 and not a.u32(n.USB_BLOCKED)

    def motion_frame(self, samples):
        a = self.cpu
        seq = a.byte(n.RX_PID) | a.byte(n.TX_SEQ) << 1
        buttons, wheel = (1, 0x60) if samples[0] == 3 else (int(samples[0] < 7), 0)
        frame = bytes((3 + 4 * len(samples), seq, 2, buttons | wheel))
        frame += b"".join(pack("<hh", i, -2 * i) for i in samples)
        assert self.rx.receive_irq(frame)[2] == 0xA8
        rf._run_egu(a)
        return [_hid(buttons, i, -2 * i, int(wheel != 0 and i == samples[0])) for i in samples]

    def pace_tick(self):
        a = self.cpu
        a.put32(_TIMER130_COMPARE0, 1)
        a.run(ram(0x0E0C37BC))
        assert not a.u32(_TIMER130_COMPARE0)


def _traffic(b, interval, *, paired_samples=False, host_interval=125):
    # Drive the 125 us timer and the independent host IN grid without
    # advancing time from a queue helper. Use 1 ms host INs for full speed.
    per_frame = 2 if paired_samples else 1
    rf_times = [2 * interval + 40 + i * interval * per_frame for i in range(60)]
    end = rf_times[-1] + 60 * interval
    events = sorted(
        [(t, "rx") for t in rf_times]
        + [(t, "compare") for t in range(72, end, 125)]
        + [(t, "in") for t in range(20, end, host_interval)]
    )
    sent, received, stamps = [], [], []
    peak = 0
    request = None
    for t, event in events:
        if event == "rx":
            sent.extend(b.motion_frame(range(len(sent) + 1, len(sent) + 1 + per_frame)))
            head, tail, _, _ = b.header()
            peak = max(peak, (head - tail) % 25)
        elif event == "compare":
            b.pace_tick()
        elif request is not None:
            received.append(b.complete(request))
            stamps.append(t)
            request = None
        b.work()
        if request is None and b.request:
            request = b.arm()
    assert request is None and b.header()[0] == b.header()[1]
    steady = [t for t in stamps if rf_times[25] < t < rf_times[-1]]
    assert len(steady) > 8
    return set(t - before for before, t in pairwise(steady)), peak, sent, received


def _during_suspend(image, old, target, *, classes, corrected, paired_samples=False):
    with _RateReplay(image) as b:
        a = b.cpu
        b.reconnect(old)
        b.dispatch_link()
        while b.pending_control:
            b.consume_control()
        assert a.byte(_USB_RATE) == old
        b.suspend()
        b.reconnect(target)
        b.dispatch_link()
        assert a.byte(_USB_RATE) == old
        b.resume(classes=classes)
        expected = target if corrected else old
        assert a.byte(_USB_RATE) == expected
        divisor = max(8 // (expected >> 4), 1) if expected >= 16 else 8 * expected
        assert a.byte(_DIVIDER) == divisor
        while b.pending_control:
            b.consume_control()
            assert a.byte(_USB_RATE) == expected
        interval = 16000 // target
        gaps, peak, sent, received = _traffic(b, interval, paired_samples=paired_samples)
        assert gaps == {interval if corrected else 2 * interval}, (target, classes, gaps)
        if corrected:
            assert sent == received and peak <= (2 if paired_samples else 1)
        else:
            assert peak == 24 and len(received) < len(sent)
            positions = [sent.index(row) for row in received]
            assert positions == sorted(set(positions))
        return dict(gap_us=next(iter(gaps)), queue_peak=peak, samples=len(received))


def _other_orderings(candidate):
    for classes in (True, False):
        for timing in ("before_suspend", "during_suspend", "callback_before_publish",
                       "callback_after_resume", "after_resume"):
            with _RateReplay(candidate) as b:
                a = b.cpu
                b.reconnect(64)
                b.dispatch_link()
                while b.pending_control:
                    b.consume_control()
                if timing == "before_suspend":
                    b.reconnect(32)
                    b.dispatch_link()
                b.suspend()
                if timing in ("during_suspend", "callback_before_publish", "callback_after_resume"):
                    b.reconnect(32)
                if timing == "during_suspend":
                    b.dispatch_link()

                def callback_before_publish():
                    assert a.byte(n.USB_APP_STATE) == 3 and not a.u32(n.USB_BLOCKED)
                    assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)
                    b.dispatch_link()
                    assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (32, 4)

                b.resume(classes=classes, before_publish=(
                    callback_before_publish if timing == "callback_before_publish" else None))
                expected = 64 if timing in ("callback_after_resume", "after_resume") else 32
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (expected, 8 // (expected >> 4))
                if timing == "after_resume":
                    b.reconnect(32)
                if timing in ("callback_after_resume", "after_resume"):
                    b.dispatch_link()
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (32, 4)
                count = len(b.rate_updates)
                b.bus_irq(_RESUME)
                assert len(b.rate_updates) == count and a.byte(_USB_RATE) == 32
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.suspend()
            b.reconnect(32)
            b.dispatch_link()
            count = len(b.rate_updates)
            b.resume(classes=classes)
            assert len(b.rate_updates) == count and a.byte(_USB_RATE) == 32
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.suspend()
            b.reconnect(64)
            b.dispatch_link()
            # Link is lost again before USB becomes ready.
            a.uc.mem_write(n.RADIO_STATE + 4, b"\0")
            count = len(b.rate_updates)
            b.resume(classes=classes)
            assert len(b.rate_updates) == count and a.byte(_USB_RATE) == 32


def _queued_control(candidate):
    for classes in (True, False):
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            assert b.pending_control == 1
            b.suspend()
            b.reconnect(64)
            b.dispatch_link()
            b.resume(classes=classes)
            assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)
            count = len(b.rate_updates)
            while b.pending_control:
                b.consume_control()
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)
            assert len(b.rate_updates) == count

    with _RateReplay(candidate) as b:
        a = b.cpu
        b.reconnect(32)
        b.dispatch_link()
        b.consume_control()

        def disconnect_notification():
            a.uc.mem_write(n.RADIO_STATE + 4, b"\0")
            a.run(0x0E0B3E3C)  # Native work dispatches the registered loss callback.
            assert b.pending_control

        disconnect_notification()
        b.reconnect(64)
        b.dispatch_link()
        assert b.pending_control == 2
        b.consume_control()  # Loss notification is from the previous link.
        assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)
        b.consume_control()

        scratch = 0x2301D030
        a.uc.mem_write(scratch, b"\x08\x10")
        a.run(ram(0x0E0C38B4), 4, scratch, 2)  # Other native rate control, not a link snapshot.
        b.consume_control()
        assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8)

        disconnect_notification()
        b.consume_control()
        assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (8, 1)


def _send_rate_control(mouse, b, *, old, requested):
    # The Mouse rate-change worker reports the selected profile rate before
    # the next DA handshake. Send the native Q4 fragments over the live link.
    a = b.cpu
    with Arm(mouse, layout=mouse_layout()) as cpu:
        tx = _QueueReplay(cpu)
        mouse_rf.prepare(cpu)
        mouse_rf.rate(cpu, old)
        for timer in (MOUSE_TIMER, 0x5F9B2000):
            cpu.uc.mem_map(timer, 0x1000)
        cpu.uc.mem_write(MOUSE_TRANSPORT, b"\1\0")  # wireless mode, USB inactive
        cpu.uc.mem_write(0x230080C4, b"\0")  # active profile index
        cpu.uc.mem_write(0x23008118, bytes((requested,)))  # profile 0 rate
        cpu.uc.mem_write(mouse_rf.TX_PID, bytes((a.byte(n.RX_PID),)))
        cpu.uc.mem_write(mouse_rf.REVERSE_PID, bytes((a.byte(n.TX_SEQ),)))
        cpu.run(0x0E06E230)  # native deferred profile rate-change worker
        assert cpu.byte(mouse_rf.RATE_SELECTION) == requested
        for payload in (bytes((0x14, 8, requested, 0, 0, 0)), b"\x2c\0\0\0"):
            cpu.run(mouse_rf.PICKER)
            cpu.uc.mem_write(_MOUSE_RF_COUNTER, bytes((cpu.byte(_MOUSE_RF_INTERVAL) - 1,)))
            frame = tx.wire(8)
            assert frame[2:] == payload
            mouse_rf.tx_end(cpu)
            ack = b.rx.receive_irq(frame)
            rf._run_egu(a)
            mouse_rf.receive(cpu, ack)
            assert cpu.byte(tx.RF_STATE) == 8


def _explicit_rate_without_reconnect(candidate, original, mouse):
    for receiver in (original, candidate):
        for classes in (True, False):
            for during in (False, True):
                with _RateReplay(receiver) as b:
                    a = b.cpu
                    b.reconnect(32)
                    b.dispatch_link()
                    b.consume_control()
                    assert a.byte(_RF_RATE) == a.byte(_USB_RATE) == 32
                    if during:
                        b.suspend()
                    _send_rate_control(mouse, b, old=32, requested=16)
                    assert b.pending_control == 1
                    b.consume_control()
                    assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8)
                    if not during:
                        b.suspend()
                    count = len(b.rate_updates)
                    b.resume(classes=classes)
                    assert not b.pending_control and not b.link_work
                    assert a.byte(_RF_RATE) == 32
                    assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8)
                    assert len(b.rate_updates) == count


def _explicit_rate_ordering(candidate, original, mouse):
    # Without a USB pause, factory applies the last admitted control: the
    # async RF callback posts type 6 on the same FIFO as Mouse type 8.
    # Deferred handoff must recover that order across the suspend boundary.
    for receiver, suspend in ((original, False), (candidate, False), (candidate, True)):
        for classes in ((True, False) if suspend else (True,)):
            for control_first in (False, True):
                for early in (False, True):
                    with _RateReplay(receiver) as b:
                        a = b.cpu
                        b.reconnect(32)
                        b.dispatch_link()
                        b.consume_control()
                        if suspend:
                            b.suspend()
                        if control_first:
                            _send_rate_control(mouse, b, old=32, requested=16)
                            if early:
                                b.consume_control()
                        b.reconnect(64)
                        b.dispatch_link()
                        if not control_first:
                            if early:
                                while b.pending_control:
                                    b.consume_control()
                            _send_rate_control(mouse, b, old=64, requested=16)
                            if early:
                                b.consume_control()
                        if suspend:
                            b.resume(classes=classes)
                        while b.pending_control:
                            b.consume_control()
                        expected = (64, 2) if control_first else (16, 8)
                        assert a.byte(_RF_RATE) == 64
                        assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == expected, (
                            suspend, classes, control_first, early, b.rate_updates)


def _full_control_queue(candidate, mouse):
    for classes in (True, False):
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.consume_control()
            b.suspend()
            # Fill the native message queue with earlier accepted type 8s.
            # The original link notification has no room after resume, so
            # draining old controls must not undo the direct rate update.
            depth = a.u32(_APP_CONTROL_QUEUE + 12)
            assert depth == 20
            for queued in range(1, depth + 1):
                _send_rate_control(mouse, b, old=32, requested=16)
                assert b.pending_control == queued
            b.reconnect(64)
            b.dispatch_link()
            b.resume(classes=classes)
            assert b.pending_control == depth
            while b.pending_control:
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)
                b.consume_control()
            assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)


def _preempt_recovered_rate(candidate, mouse):
    # USB notify work runs below the native control worker. Return from EGU
    # can immediately schedule that worker once the rate commit is unmasked.
    for classes in (True, False):
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.consume_control()
            b.suspend()
            b.reconnect(64)
            b.dispatch_link()

            def later_rate_control():
                assert a.byte(n.USB_APP_STATE) == 3 and not a.u32(n.USB_BLOCKED)
                state_before_preemption.append((a.byte(_USB_RATE), a.byte(_DIVIDER)))
                _send_rate_control(mouse, b, old=64, requested=16)
                b.consume_control()
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8)

            # At the first instruction after the missed event was consumed
            # and interrupts can schedule work, the rate must be committed.
            assert a.byte(_HANDOFF + _PENDING) == 64

            def handoff_unmasked():
                return (not a.reg("primask") and not a.reg("basepri")
                        and not a.byte(_HANDOFF + _PENDING))

            state_before_preemption = []
            b.resume(classes=classes, before_publish=later_rate_control, preempt_at=handoff_unmasked)
            while b.pending_control:
                b.consume_control()
            assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8), b.rate_updates
            assert state_before_preemption == [(64, 2)]


def _native_configure(candidate, original, mouse):
    for receiver in (original, candidate):
        for reset in (False, True):
            with _RateReplay(receiver) as b:
                a = b.cpu
                b.reconnect(32)
                b.dispatch_link()
                b.consume_control()
                if reset:
                    b.suspend()
                    b.reconnect(64)
                    b.dispatch_link()
                    _send_rate_control(mouse, b, old=64, requested=16)
                else:
                    _send_rate_control(mouse, b, old=32, requested=16)
                    for address in _CLASS_FLAGS:
                        a.uc.mem_write(address, b"\0")
                    b.bus_irq(_SUSPEND)
                    assert a.byte(n.USB_APP_STATE) == 3 and not a.u32(n.USB_BLOCKED)
                b.consume_control()
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (16, 8)
                if reset:
                    b.irq(0x1000)
                    b.bus_irq(0x2000)
                    b.event(5)
                else:
                    b.bus_irq(_RESUME)
                assert a.byte(n.USB_APP_STATE) == 2 and not a.u32(n.USB_BLOCKED)
                while b.pending_control:
                    b.consume_control()
                assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == ((64, 2) if reset else (32, 4))


def _in_flight(candidate):
    for classes in (True, False):
        for armed, rate, early in ((False, 64, True), (True, 64, True), (False, 32, False)):
            with _RateReplay(candidate) as b:
                b.reconnect(32)
                b.dispatch_link()
                while b.pending_control:
                    b.consume_control()
                first = _hid(1, 1, 2)
                b.feed(1, 1, 2)
                request = b.arm() if armed else b.request
                assert request
                second, = b.motion_frame([2])
                held = b.header()
                b.suspend()
                b.reconnect(rate)
                if early:
                    b.dispatch_link()
                b.resume(classes=classes)
                if not early:
                    b.dispatch_link()
                assert b.request == request and b.header() == held
                if not armed:
                    # The class request owns the shared EP81 buffer before
                    # the driver has copied its contents to the hardware FIFO.
                    b.work()
                    assert b.arm() == request
                assert b.complete(request) == first, "USB resume overwrote the queued EP81 payload"
                assert b.complete() == second and b.header()[0] == b.header()[1]


def _class_completion_pending(image):
    for classes in (True, False):
        with _RateReplay(image) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.consume_control()
            b.feed(1, 1, 2)
            request = b.arm()
            assert pack("<II", *b.words) == _hid(1, 1, 2)
            second, = b.motion_frame([2])
            third, = b.motion_frame([3])
            b.suspend()
            b.reconnect(64)
            b.dispatch_link()

            def finish_on_bus():
                # Wake has reached the class worker. The host can finish the
                # old report before app resume or its class completion runs.
                b.irq_complete(request)
                assert not b.request and a.u32(_CTX + 32) == request

            b.resume(classes=classes, before_application=finish_on_bus)
            b.work()
            b.dispatch(request)
            for _ in range(4):
                b.pace_tick()
                b.work()
            # An old completion must not free the shared buffer of a new
            # request before the driver writes that request to the FIFO.
            assert b.complete() == second, "old HID completion released the next EP81 payload"
            assert b.complete() == third and b.header()[0] == b.header()[1]


def _fast_handoff(candidate):
    for classes in (True, False):
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(64)
            b.dispatch_link()
            b.consume_control()
            expected, = b.motion_frame([1])
            b.suspend()
            b.work()
            assert not b.wake_pending and not b.request
            b.reconnect(128)
            b.dispatch_link()

            def consume_early_wake():
                assert a.byte(n.USB_APP_STATE) == 3 and not a.u32(n.USB_BLOCKED)
                assert a.byte(_USB_RATE) == 128 and b.wake_pending
                b.work()
                assert not b.wake_pending and not b.request and b.header()[0] != b.header()[1]

            b.resume(classes=classes, before_publish=consume_early_wake)
            # The 8K path must recover the signal without more RF or timer ticks.
            assert b.wake_pending
            b.work()
            assert b.request and b.complete() == expected and b.header()[0] == b.header()[1]

        for canceled in (False, True):
            with _RateReplay(candidate) as b:
                b.reconnect(128)
                b.dispatch_link()
                b.consume_control()
                first, = b.motion_frame([1])
                b.work()
                request = b.arm()
                second, = b.motion_frame([2])
                held = b.header()
                b.suspend()
                b.reconnect(64)
                b.dispatch_link()
                b.resume(classes=classes)
                assert b.request == request and b.header() == held
                if canceled:
                    b.cancel(request)
                    b.dispatch(request)
                    assert b.header() == held   # No host delivery to retire the 8K head.
                else:
                    assert b.complete(request) == first
                for _ in range(2):
                    b.pace_tick()
                    b.work()
                assert b.request
                if canceled:
                    assert b.complete() == first
                assert b.complete() == second and b.header()[0] == b.header()[1]

        for outcome in ("cancel_suspended", "cancel_resumed", "refused"):
            with _RateReplay(candidate) as b:
                b.reconnect(128)
                b.dispatch_link()
                b.consume_control()
                first, = b.motion_frame([1])
                b.work()
                request = b.request if outcome == "refused" else b.arm()
                second, = b.motion_frame([2])
                held = b.header()
                b.suspend()
                b.reconnect(128)
                b.dispatch_link()
                if outcome != "cancel_suspended":
                    b.resume(classes=classes)
                if outcome == "refused":
                    b.arm(ok=False)
                else:
                    b.cancel(request)
                b.dispatch(request)
                assert not b.request and b.header() == held
                if outcome == "cancel_suspended":
                    assert not b.wake_pending
                    b.resume(classes=classes)
                if outcome == "refused":
                    # Do not spin when the endpoint refused instead of canceling.
                    assert not b.wake_pending
                    third, = b.motion_frame([3])
                assert b.wake_pending
                b.work()
                assert b.request and b.complete() == first and b.complete() == second
                if outcome == "refused":
                    assert b.complete() == third
                assert b.header()[0] == b.header()[1]


def _reset_and_speed(candidate):
    with _RateReplay(candidate) as b:
        a = b.cpu
        b.reconnect(32)
        b.dispatch_link()
        b.suspend()
        b.reconnect(64)
        b.dispatch_link()
        b.irq(0x1000)  # USB reset interrupt.
        b.bus_irq(0x2000)  # Enumeration done, reports app state 1.
        assert a.byte(n.USB_APP_STATE) == 1 and a.byte(_USB_RATE) == 32
        b.event(5)  # SET_CONFIGURATION finished.
        assert a.byte(n.USB_APP_STATE) == 2 and not a.u32(n.USB_BLOCKED)
        assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (64, 2)

    for target, divisor, interval in ((2, 16, 2000), (16, 8, 1000)):
        with _RateReplay(candidate) as b:
            a = b.cpu
            b.reconnect(32)
            b.dispatch_link()
            b.suspend()
            b.reconnect(target)
            b.dispatch_link()
            b.resume()
            assert (a.byte(_USB_RATE), a.byte(_DIVIDER)) == (target, divisor)
            gaps, peak, sent, received = _traffic(b, interval, host_interval=1000)
            assert gaps == {interval} and peak <= 1 and sent == received


def _in_flight_watchdog(candidate):
    for classes in (True, False):
        for posted in (False, True):
            with _RateReplay(candidate) as b:
                b.reconnect(128)
                b.dispatch_link()
                b.consume_control()
                first, = b.motion_frame([1])
                b.work()
                request = b.request
                assert request
                if posted:
                    assert b.arm() == request
                second, = b.motion_frame([2])
                held = b.header()
                b.suspend()
                b.reconnect(64)
                b.dispatch_link()
                b.resume(classes=classes)
                if posted:
                    b.irq_complete(request)
                    assert not b.request and b.cpu.u32(_CTX + 32) == request
                # More TIMER130 ticks than the stock BUSY timeout. The old
                # request still owns the Q1 head and report buffer.
                for _ in range(32):
                    b.pace_tick()
                    b.work()
                assert b.header() == held
                if posted:
                    assert not b.request and pack("<II", *b.words) == first
                    b.dispatch(request)
                else:
                    assert b.arm() == request and b.complete(request) == first
                assert b.complete() == second and b.header()[0] == b.header()[1]


def verify(candidate, original):
    """Compare the original failure and exported fix at the EP81 boundary."""
    if not __debug__:
        raise RuntimeError("PONG rate handoff verification requires Python without -O")
    cases = {}
    for classes in (True, False):
        scenarios = []
        for old, target in _UPSHIFTS:
            pairs = target == 64
            scenarios.append(dict(
                rate_hz=target * 1000 // 16,
                factory=_during_suspend(original, old, target, classes=classes, corrected=False,
                                        paired_samples=pairs),
                synchronized=_during_suspend(candidate, old, target, classes=classes, corrected=True,
                                             paired_samples=pairs),
            ))
        cases["active_class" if classes else "class_flags_cleared"] = scenarios
    _other_orderings(candidate)
    _queued_control(candidate)
    mouse = Image(MOUSE.stock)
    _explicit_rate_without_reconnect(candidate, original, mouse)
    _explicit_rate_ordering(candidate, original, mouse)
    _full_control_queue(candidate, mouse)
    _preempt_recovered_rate(candidate, mouse)
    _native_configure(candidate, original, mouse)
    _in_flight(candidate)
    _class_completion_pending(original)
    _class_completion_pending(candidate)
    _fast_handoff(candidate)
    _in_flight_watchdog(candidate)
    _reset_and_speed(candidate)
    return dict(result="PASS", usb_host_grids_us=[125, 1000], genuine_radio_rate_write=True,
                resume_branches=cases, lower_rate=True, unchanged_rate=True,
                duplicate_resume=True, disconnected=True, late_reconnect=True,
                stale_control_fenced=True, explicit_rate_preserved=True, control_order_preserved=True,
                full_control_queue=True, preempted_rate_control=True, native_configuration_sync=True,
                in_flight_completion=True, class_completion_pending=True,
                lost_fast_wake_recovered=True, fast_delivery_cancellation=True,
                fast_refusal_waits_for_activity=True, in_flight_watchdog=True, reset_reconfigure=True,
                low_rate_fallback_hz=500)
