"""Replay CPURAD RF input, native HID request allocation and DWC2 EP81."""

from collections import deque
from contextlib import contextmanager
from struct import pack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

from superlamzu.builds.common import assemble
from superlamzu.inputs.button_resync_checks import _atomics
from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_receiver_native as native
from superlamzu.radio import pong_receiver_staging_checks as rf
from superlamzu.targets.pong_zero import RECEIVER_STAGING_SITES, RECEIVER_USB_RATE_SITES

from . import pong_receiver_delivery as d

ram = native.receiver_runtime
_MMIO, _CTL, _FIFO = 0x2F700000, 0x2F700920, 0x2F702000
_DRIVER, _STATE, _CTX, _CLASS = d.USB_DRIVER, 0x23003974, d.USB_CONTEXT, d.CLASS
_EP, _POOL = 0x23006E9C, 0x23004D4C
_USB_BUFFER, _BUSY, _APP_USB_STATE = d.BUFFER, d.BUSY, d.APP_USB_STATE
_CLASS_MSGQ, _RATE = 0x23004C74, 0x23003AAD
_DWC_LOOP, _CLASS_LOOP, _WORKER_LOOP = 0x0E0C0A1A, 0x0E0B6A2A, ram(0x0E0C39FC)
_DWC_IRQ, _DEVICE = 0x0E0B7A28, 0x0E0C2A48


def _hid(buttons, x, y, wheel=0):
    return pack("<BbhhH", buttons, wheel, x, y, 0)


class Delivery:
    def __init__(self, image, *, cpu=None, rx=None):
        self._owns_cpu = cpu is None
        self.cpu = a = Arm(image, layout=native.replay_layout()) if cpu is None else cpu
        self.words, self.acks, self.posted = [], [], deque()
        self.events = {}
        self._w1c = {}
        if rx is None:
            a.run(native.COLD_CLEAR, count=250000)
            a.run(0x0E0BB060)
            rx = rf.ReceiverReplay(a)
        self.rx = rx
        for page in (_MMIO, _MMIO + 0x1000, _FIFO, 0x5F086000, 0x5F9A1000, 0x5F9A2000,
                     0x5F9A3000, 0x5F99C000, 0xE000E000):
            if not any(start <= page <= end for start, end, _ in a.uc.mem_regions()):
                a.uc.mem_map(page, 0x1000)
        _atomics(a, (
            (ram(0x0E0C3992), ram(0x0E0C39A2)),
            (ram(0x0E0C4634), ram(0x0E0C463C)), (ram(0x0E0C4660), ram(0x0E0C4668)),
            (ram(0x0E0C4698), ram(0x0E0C46A4)),
            (0x0E0B1CDE, 0x0E0B1CEE), (0x0E0B1D24, 0x0E0B1D34),
            (0x0E0B2C8E, 0x0E0B2CA8), (0x0E0B2CAE, 0x0E0B2CB2),
            (0x0E0BCC20, 0x0E0BCC30), (0x0E0BF47A, 0x0E0BF47E),
            (0x0E0BF522, 0x0E0BF526), (0x0E0BFEAA, 0x0E0BFEBC),
            (0x0E0C001A, 0x0E0C0024), (0x0E0BFA32, 0x0E0BFA82),
        ))
        # Plug in the stock descriptors and seed the endpoint as enumerated.
        # The queue, class allocator, completion worker and FIFO are native.
        assert a.u32(0x2300356C) == _DEVICE and a.u32(a.u32(_DEVICE + 4) + 12) == _POOL
        assert a.run(0x0E0BF5A4, _DEVICE, 0x0E0C3399, 91, 0x0E0C2D40) == 0
        a.run(0x0E0B6E78, _DEVICE)
        a.put32(_CLASS + 4, _CTX)
        a.put32(a.u32(_DEVICE + 16) + 16, 1)
        a.uc.mem_write(d.CLASS_READY, b"\1")
        a.uc.mem_write(_CTX + 112, b"\3")
        a.uc.mem_write(_APP_USB_STATE, b"\2")
        assert a.u32(_CTX + 24) == _DRIVER and a.u32(_DRIVER + 16) == _STATE
        assert a.u32(a.u32(_DRIVER + 8) + 4) == 0x0E0C00C7
        a.put32(_STATE + 0xA0, 3)
        a.put32(_STATE + 0x98, 0x0E0B69D9)
        a.put32(_STATE + 0x9C, _CTX)
        a.put32(_STATE + 17 * 4, _EP)
        a.run(0x0E0C1DC6, _EP)
        a.uc.mem_write(_EP + 24, bytes((0x81, 3, 8, 0)))
        self.ready(True)
        self.ep_data = a.u32(_STATE + 0xAC)
        a.put32(self.ep_data + 0x2AC, 0x7FFFF)
        a.put32(self.ep_data + 0x2B0, 0x3FF)
        for service in (0x0E0BB29C, 0x0E0BB38C, 0x0E0BBDB0, 0x0E0BFFBE):
            a.stub(service)
        a.stub(0x0E0BFFD0, effect=self._wake)
        a.stub(0x0E0BFEA2, effect=self._clear)
        a.stub(0x0E0C243A, effect=lambda c: self.events.get(c.reg("r0"), 0))
        a.stub(native.WAKE, effect=self._sem_give)
        a.stub(native.WAIT, effect=self._sem_take)
        a.add_hook(UC_HOOK_MEM_WRITE, self._write, begin=_MMIO, end=_FIFO + 4)
        a.add_hook(UC_HOOK_CODE, self._track, begin=0x0E0B69D8, end=0x0E0B69D8)
        a.run(ram(0x0E0C3AE0), a.byte(0x23008633) or 128)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self._owns_cpu:
            self.cpu.close()

    @property
    def wake_pending(self):
        return self.cpu.u32(d.USB_WAKE + 8)

    @property
    def request(self):
        return self.cpu.u32(_EP)

    def _sem_give(self, cpu):
        if cpu.reg("r0") == d.USB_WAKE:
            cpu.put32(d.USB_WAKE + 8, 1)

    def _sem_take(self, cpu):
        if cpu.reg("r0") == d.USB_WAKE:
            previous = self.wake_pending
            cpu.put32(d.USB_WAKE + 8, 0)
            return 0 if previous else -11

    def _write(self, _uc, _access, address, _size, value, _data):
        if address == _FIFO:
            self.words.append(value)
        elif address in (_MMIO + 0x14, _CTL + 8):
            self._w1c[address] = self.cpu.u32(address) & ~value
            if address == _CTL + 8 and value & 1:
                self.acks.append(value)
                self._w1c[_MMIO + 0x818] = 0
                self._w1c[_MMIO + 0x14] = self.cpu.u32(_MMIO + 0x14) & ~(1 << 18)

    def _clear_irq(self, *_):
        for address, value in self._w1c.items():
            self.cpu.put32(address, value)
        self._w1c.clear()

    def _track(self, *_):
        a = self.cpu
        assert (a.reg("r0"), a.u32(a.reg("r1") + 8)) == (_DRIVER, _DRIVER)
        event = a.reg("r1")
        if a.byte(event) == 6:
            self.posted.append(a.u32(event + 4))

    def _wake(self, a):
        event, bits = a.reg("r0"), a.reg("r1")
        self.events[event] = self.events.get(event, 0) | bits

    def _clear(self, a):
        event = a.reg("r0")
        previous = self.events.get(event, 0)
        self.events[event] = previous & ~a.reg("r1")
        return previous

    def _iteration(self, entry, loop, *args):
        a = self.cpu
        visited = 0

        def stop(_uc, pc, *_):
            nonlocal visited
            visited += 1
            if visited == 1:
                a.ends.add(loop)

        hook = a.uc.hook_add(UC_HOOK_CODE, stop, begin=loop, end=loop)
        try:
            a.run(entry, *args, count=30000)
            assert a.reg("pc") == loop
        finally:
            a.ends.discard(loop)
            a.uc.hook_del(hook)

    def ready(self, state):
        self.cpu.uc.mem_write(_EP + 20, bytes((int(state),)))

    @contextmanager
    def _interrupt(self, bits):
        a = self.cpu
        ipsr = a.reg("ipsr")
        self._w1c.clear()
        a.put32(_MMIO + 0x14, bits)
        a.put32(_MMIO + 0x18, bits)
        hook = a.uc.hook_add(UC_HOOK_CODE, self._clear_irq)
        vector = a.uc.hook_add(UC_HOOK_CODE, lambda *_: a.setreg("ipsr", 150), begin=_DWC_IRQ, end=_DWC_IRQ)
        try:
            yield
        finally:
            a.uc.hook_del(vector)
            a.uc.hook_del(hook)
            self._clear_irq()
            a.setreg("ipsr", ipsr)
        assert not a.u32(_MMIO + 0x14)

    def irq(self, bits):
        with self._interrupt(bits):
            self.cpu.run(_DWC_IRQ, _DRIVER)

    def sof(self, count=1):
        for _ in range(count):
            self.irq(8)
        self._drain_sof_notifications()

    def _drain_sof_notifications(self):
        a = self.cpu
        scratch = 0x2301D010
        while a.u32(_CLASS_MSGQ + 32) and not a.u32(_CTX + 32):
            assert a.run(0x0E0BB1D4, _CLASS_MSGQ, scratch, 0, 0) == 0
            assert a.byte(scratch) == 5

    def stage(self, buttons, x, y, wheel=0):
        self.rx.receive_irq(pack("<BBBBhh", 7, self.cpu.byte(native.RX_PID) |
                                 (self.cpu.byte(native.TX_SEQ) << 1), 2, buttons | wheel, x, y))

    def decode(self):
        return self.rx.decode()

    def motion(self, *values):
        self.stage(*values)
        assert self.decode() == 1

    def pump(self):
        a = self.cpu
        # Model the native timer callback and, when signalled, one actual
        # worker turn. A bounded pace wait advances the stock counter.
        if not self.request and self.header()[0] != self.header()[1] and not self.wake_pending:
            a.run(ram(0x0E0C3C88))
        self.work()

    def work(self):
        if self.wake_pending:
            self._iteration(ram(0x0E0C39F4), _WORKER_LOOP)

    def feed(self, *values):
        self.motion(*values)
        self.pump()

    def record(self, index):
        return bytes(self.cpu.uc.mem_read(d.MOTION_RING + 25 * index + 6, 8))

    def callback(self, *values):
        address = 0x2301D030
        self.cpu.uc.mem_write(address, _hid(*values))
        self.cpu.run(ram(0x0E0C3F44), address)

    def header(self):
        return tuple(self.cpu.uc.mem_read(d.MOTION_RING, 4))

    def driver_work(self, event):
        assert self.events.get(self.ep_data + 0x90) == event
        self._iteration(0x0E0C0A14, _DWC_LOOP, _DRIVER)
        assert not self.events.get(self.ep_data + 0x90)

    def arm(self, *, ok=True, buffer=_USB_BUFFER):
        a = self.cpu
        for _ in range(9):
            if self.request:
                break
            self.pump()
        self.words.clear()
        request = self.request
        assert request and a.byte(request + 24) == 0x81 and a.u32(request + 26) == _CLASS
        assert a.u32(request + 12) == buffer == a.u32(request + 20)
        a.put32(_CTL, 0x8000 if ok else 0)
        a.put32(_CTL + 24, 8)
        self.driver_work(2)
        if ok:
            assert self.request == request and a.u32(_CTL) & (1 << 31) and len(self.words) == 2
        else:
            assert not self.request and not self.words
        return request

    def irq_complete(self, request):
        a = self.cpu
        a.put32(_MMIO + 0x810, 1)
        a.put32(_MMIO + 0x814, 1)
        a.put32(_MMIO + 0x818, 2)
        a.put32(_CTL + 8, 1)
        a.put32(_CTL + 16, 0)
        self.irq(1 << 18)
        assert self.acks[-1:] == [1] and self.request == request, (
            self.acks[-3:], hex(self.request), hex(request), hex(a.u32(_MMIO + 0x818)))
        assert a.u32(request + 12) == a.u32(request + 20) + 8 and a.u32(request + 16) == 8 << 16
        self.driver_work(8)

    def dispatch(self, request):
        a = self.cpu
        assert self.posted.popleft() == request == a.u32(_CTX + 32)
        self._iteration(0x0E0B6A20, _CLASS_LOOP)
        assert not a.u32(_CTX + 32) and not a.byte(request + 8)

    def cancel(self, request):
        a = self.cpu
        assert request == self.request
        a.uc.mem_write(self.ep_data + 874, b"\x10")
        try:
            assert a.run(0x0E0C09E6, _DRIVER, _EP) == 0
        finally:
            a.uc.mem_write(self.ep_data + 874, b"\0")
        assert a.u32(request + 30) == 0xFFFFFF8F and not self.request

    def event(self, kind):
        a = self.cpu
        address = 0x2301D020
        a.put32(address, kind)
        a.run(a.u32(d.BUS_EVENT) & ~1, _CTX, address)

    def complete(self, request=None):
        if request is None:
            request = self.arm()
        wire = pack("<II", *self.words)
        self.irq_complete(request)
        self.dispatch(request)
        return wire


def verify_rf_epoch(candidate):
    with Delivery(candidate) as b:
        a = b.cpu
        a.put32(d.RF_EPOCH, 0xFFFFFFFF)
        b.stage(31, 72, 112)
        assert a.preempt((ram(native.RX_DECODER), ()), (native.RADIO_INIT, ()), ram(0x0E0C47B4))
        assert not a.u32(d.RF_EPOCH) and b.header()[:2] == (0, 0)
        b.feed(3, 75, 100)
        assert b.complete() == _hid(3, 75, 100)


def _backlog(image, *, patched, rate):
    with Delivery(image) as b:
        b.cpu.run(ram(0x0E0C3AE0), rate)
        b.feed(3, 1, -2)
        request = b.arm()
        b.feed(3, 2, -4)
        b.feed(3, 3, -6)
        expected = [_hid(3, 5, -10)] if patched else [_hid(3, 2, -4), _hid(3, 3, -6)]
        assert b.header() == (1 + len(expected), int(not patched and rate != 128), 25, 25)
        assert b.record(0) == _hid(3, 1, -2)
        b.irq_complete(request)
        if patched:
            assert b.header()[1] == 0 and b.cpu.u32(d.OWNER) == request
        b.dispatch(request)
        assert pack("<II", *b.words) == _hid(3, 1, -2) and b.header()[1] >= 1
        assert [b.complete() for _ in expected] == expected
        assert b.header()[0] == b.header()[1] and not b.cpu.u32(_BUSY)
        return len(expected)


def _barriers(image):
    cases = (
        ((2, 2, 4), (0, 3, 6)),                # release
        ((1, 2, 4), (1, 3, 6)),                # press at the tail
        ((2, 2, 4), (2, 3, 6, 0x60)),          # incoming wheel
        ((2, 2, 4, 0x40), (2, 3, 6)),          # tail wheel
        ((2, 2, 4), (2, 3, 5)),                # direction changes
        ((2, 2, 4), (2, -3, -6)),              # reversal
        ((2, 32000, -32000), (2, 800, -800)),  # signed overflow
        ((2, 0, 0), (2, 3, 6)),                # zero delta
    )

    def report(keys, x, y, wheel=0):
        return _hid(keys, x, y, {0: 0, 0x40: -1, 0x60: 1}[wheel])

    for tail, incoming in cases:
        with Delivery(image) as b:
            head = (2, 1, 2)
            b.feed(*head)
            request = b.arm()
            for row in (tail, incoming):
                b.feed(*row)
            assert b.header() == (3, 0, 25, 25)
            assert [b.complete(request), b.complete(), b.complete()] == [report(*row) for row in (head, tail, incoming)]
    return len(cases)


def _wrap(image):
    with Delivery(image) as b:
        for _ in range(23):
            b.feed(0, 1, -2)
            assert b.complete() == _hid(0, 1, -2)
        b.feed(0, 1, 2)
        request = b.arm()
        for i in range(22):
            b.callback(1 + i % 2, 1, 2)
        b.callback(2, -5, -10)
        assert b.header() == (22, 23, 25, 25)
        b.callback(2, -2, -4)
        assert b.header() == (22, 23, 25, 25) and b.record(21) == _hid(2, -7, -14)
        b.callback(0, -7, -14)
        assert b.header() == (22, 23, 25, 25) and b.record(21) == _hid(2, -7, -14)
        assert b.complete(request) == _hid(0, 1, 2) and b.header()[:2] == (22, 24)


def _interleaved(image, merge):
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    commit = next(ins.address for ins in cs.disasm(image.get(merge, 200), merge) if ins.mnemonic == "cpsid")
    with Delivery(image) as b:
        b.feed(0, 1, -2)
        request = b.arm()
        b.feed(0, 2, -4)
        b.irq_complete(request)
        a = b.cpu
        assert b.posted.popleft() == request == a.u32(_CTX + 32)
        # Unlink in the native class worker, then interleave the actual
        # EP81 callback at the merge's unmasked pre-commit instruction.
        dispatch = 0x0E0B6AC4
        a.ends.add(dispatch)
        try:
            a.run(0x0E0B6A20, count=30000)
            assert a.reg("pc") == dispatch
            assert (a.reg("r0"), a.reg("r1"), a.reg("r2")) == (_CTX, request, 0)
        finally:
            a.ends.remove(dispatch)
        address = 0x2301D030
        a.uc.mem_write(address, _hid(0, 3, -6))
        a.setreg("basepri", 0x80)
        assert a.preempt((ram(d.MOTION_PUT_SITE), (address,)), (0x0E0BEE86, (_CTX, request, 0)), commit)
        assert a.reg("basepri") == 0x80 and not a.reg("primask")
        a.setreg("basepri", 0)
        expected = [_hid(0, 2, -4), _hid(0, 3, -6)]
        assert list(map(b.record, (1, 2))) == expected and b.header()[:2] == (3, 1)
        assert [b.complete(), b.complete()] == expected


def _late_refusal(image, *, patched):
    with Delivery(image) as b:
        a = b.cpu
        b.feed(0, 2, -4)
        before = b.header()
        request = b.arm(ok=False)
        assert a.u32(request + 30) == 0xFFFFFF91 and b.header() == before
        b.dispatch(request)
        if not patched:
            assert b.header()[1] != before[1]
            return
        assert b.header() == before and not a.u32(d.OWNER) and b.wake_pending == 1
        b.work()
        request = b.arm(ok=False)
        b.dispatch(request)
        assert b.header() == before and not b.wake_pending
        b.sof(d.RETRY_SOFS - 1)
        assert not b.wake_pending and not b.request
        b.sof()
        assert b.wake_pending
        b.work()
        assert b.complete() == _hid(0, 2, -4)


def _resume(image, *, patched):
    with Delivery(image) as b:
        a = b.cpu
        b.ready(False)
        b.feed(1, 3, 7)
        b.feed(2, 4, 9)
        assert b.header()[:2] == (2, 0) and not b.request
        b.event(3)
        assert a.byte(d.APP_USB_STATE) == 3 and not a.u32(d.OWNER)
        b.ready(True)
        b.event(2)
        assert a.byte(d.APP_USB_STATE) == 2 and b.wake_pending == int(patched)
        if not patched:
            return 0
        b.event(2)
        b.work()
        assert b.request
        assert [b.complete(), b.complete()] == [_hid(1, 3, 7), _hid(2, 4, 9)]
        assert b.header()[:2] == (2, 2)
        return 2


def verify_factory_reports(candidate, original):
    """Keep Q5 OTA separate from the native type-2 RF and EP81 paths."""
    sites = d.PATCH_SITES | {
        native.RX_EGU_DECODE_CB: RECEIVER_STAGING_SITES[native.RX_EGU_DECODE_CB],
    }
    native.guard(original, sites, "factory report")
    unchanged = {site: raw for site, raw in sites.items() if site not in RECEIVER_USB_RATE_SITES}
    native.guard(candidate, unchanged, "factory report")
    for image in (original, candidate):
        rf._pending(image)
        rf._wire_irq(image)
        rf._full(image, patched=False)
        rf._remote_wake(image, patched=False)
    _late_refusal(original, patched=False)
    assert _resume(original, patched=False) == 0
    # The managed USB handoff owns the candidate's suspend, resume and
    # completion behavior, including its resume wake, under R-USB-RATE.
    for image in (original, candidate):
        for rate in (64, 128):
            assert _backlog(image, patched=False, rate=rate) == 2
    return dict(result="PASS", unchanged_sites=len(unchanged), native_rf_pid=True, native_remote_wake=True,
                native_late_refusal=True, rates_hz=[4000, 8000], separate_tail_reports=2)


def _suspend_owner(image):
    with Delivery(image) as b:
        a = b.cpu
        b.feed(0, 1, -2)
        request = b.arm()
        b.stage(2, 4, 9)
        b.event(3)
        assert a.byte(d.APP_USB_STATE) == 3 and a.u32(d.OWNER) == b.request == request
        assert b.decode() == 1  # RF was admitted before suspend.
        assert b.header()[:2] == (2, 0) and a.u32(d.BUSY) == 1
        for _ in range(2):
            b.event(2)
        for _ in range(30):
            a.run(ram(0x0E0C3C88))  # Native 24-tick busy watchdog cannot clear the owner.
        assert not b.wake_pending and a.u32(d.OWNER) == b.request == request and a.u32(d.BUSY) == 1
        assert b.complete(request) == _hid(0, 1, -2)
        assert b.complete() == _hid(2, 4, 9) and b.header()[:2] == (2, 2)


def _reset_wake(image, *, resume=False):
    with Delivery(image) as b:
        a = b.cpu
        a.put32(d.EPOCH, 0xFFFFFFFF)
        b.ready(False)
        b.feed(1, 11, -10)
        held = b.header()
        if resume:
            b.event(3)
        b.ready(True)
        if resume:
            b.event(2)
        else:
            b.sof(d.RETRY_SOFS)
        assert b.wake_pending and a.u32(d.WAKE_EPOCH) == 0xFFFFFFFF
        b.irq(0x1000)
        assert not a.u32(d.EPOCH)
        b.work()
        assert b.header() == held and not a.u32(d.OWNER) and not b.request
        b.sof(d.RETRY_SOFS - 1)
        assert not b.wake_pending
        b.sof()
        assert b.wake_pending and not a.u32(d.WAKE_EPOCH)
        b.work()
        assert b.request and a.u32(d.OWNER) == b.request


def _reset_completion(image):
    with Delivery(image) as b:
        a = b.cpu
        b.feed(1, 11, -10)
        request = b.arm()
        b.irq_complete(request)
        b.irq(0x1000)
        b.dispatch(request)
        assert b.header()[:2] == (1, 0) and not a.u32(d.OWNER)
        assert a.u32(d.EPOCH) == 1 and a.byte(d.RETRY) == d.RETRY_SOFS


def _reset_submission(image, pump):
    for boundary in (ram(d.NATIVE_SUBMIT), d.ENQUEUE):
        with Delivery(image) as b:
            a = b.cpu
            b.ready(False)
            report = (1, 11, -10)
            b.feed(*report)
            held = b.header()
            assert held == (1, 0, 25, 25) and not b.request and not b.wake_pending
            a.put32(d.EPOCH, 0xFFFFFFFF)
            b.ready(True)

            calls, linked, states = [], [], []

            def enqueue(*_):
                calls.append(a.reg("r1"))

            def link(_uc, _kind, address, _size, value, _data):
                if value:
                    linked.append(address)

            def snapshot():
                states.append(tuple(a.u32(addr) for addr in (d.EPOCH, d.OWN_EPOCH, d.OWNER, d.BUSY)))

            def frozen_claim(*_):
                snapshot()

            def competing_pump(*_):
                if a.reg("ipsr") == 150:
                    # The IRQ has returned; run the competing worker turn
                    # before resuming the suspended submitter's registers.
                    a.setreg("ipsr", 0)
                    snapshot()

            # Observe the request before the preemption PC so stopping and
            # resuming that instruction is not counted as two submissions.
            a.add_hook(UC_HOOK_CODE, enqueue, begin=d.ENQUEUE - 4, end=d.ENQUEUE - 4)
            a.add_hook(UC_HOOK_CODE, frozen_claim, begin=_DWC_IRQ, end=_DWC_IRQ)
            a.add_hook(UC_HOOK_CODE, competing_pump, begin=pump, end=pump)
            second, result = 0x2301D040, 0x2301D080
            a.uc.mem_write(second, assemble((
                "push {r3,lr}", f"ldr r3,={_DWC_IRQ | 1:#x}", "blx r3",
                "movs r0,#0", f"ldr r3,={pump | 1:#x}", "blx r3",
                f"ldr r3,={result:#x}", "str r0,[r3]", "pop {r3,pc}", ".ltorg",
            ), second))
            watch = a.uc.hook_add(UC_HOOK_MEM_WRITE, link, begin=_EP, end=_EP + 7)
            try:
                with b._interrupt(0x1000):
                    assert a.preempt((pump, (0,)), (second, (_DRIVER,)), boundary)
            finally:
                a.uc.hook_del(watch)

            assert states == [(0xFFFFFFFF, 0xFFFFFFFF, 1, 1), (0, 0xFFFFFFFF, 1, 1)]
            assert a.u32(result) == a.reg("r0") == 255 and not a.reg("primask") and not a.reg("basepri")
            assert len(calls) == 1 and not a.byte(calls[0] + 8)  # Native allocator reclaimed the failed request.
            assert not linked and not b.request and not a.u32(_EP + 4)
            assert not b.events.get(b.ep_data + 0x90) and not b.posted and not b.words
            assert b.header() == held and b.record(0) == _hid(*report)
            assert not a.u32(d.OWNER) and not a.u32(d.BUSY) and a.byte(d.RETRY) == d.RETRY_SOFS

            b.sof(d.RETRY_SOFS - 1)
            assert not b.wake_pending and not b.request
            b.sof()
            assert b.wake_pending and not a.u32(d.WAKE_EPOCH)
            b.work()
            assert b.request and a.u32(d.OWNER) == a.u32(_EP + 4) == b.request and not a.u32(d.OWN_EPOCH)
            assert len(calls) == 2
            assert b.complete() == _hid(*report) and b.header() == (1, 1, 25, 25)
            b.sof(d.RETRY_SOFS)
            b.work()
            assert len(calls) == 2 and len(b.acks) == 1 and not b.request and not a.u32(d.OWNER)


def _cancel(image):
    with Delivery(image) as b:
        b.feed(1, 11, -10)
        request = b.arm()
        b.cancel(request)
        b.dispatch(request)
        assert b.header()[:2] == (1, 0) and not b.wake_pending
        b.sof(d.RETRY_SOFS)
        b.work()
        assert b.complete() == _hid(1, 11, -10)


def _foreign(image):
    with Delivery(image) as b:
        a = b.cpu
        buffer = 0x2301D030
        a.uc.mem_write(buffer, _hid(0, 7, -14))
        assert a.run(0x0E0BF59E, _DEVICE, 8, buffer) == 0
        foreign = b.arm(buffer=buffer)
        assert not a.u32(d.OWNER)
        b.irq_complete(foreign)
        b.feed(2, 11, -22)
        request = a.u32(d.OWNER)
        assert request == b.request and request != foreign
        b.dispatch(foreign)
        assert a.u32(d.OWNER) == request and b.header()[:2] == (1, 0)
        assert b.complete() == _hid(2, 11, -22)


def _verify_storage(image):
    with Arm(image, layout=native.replay_layout()) as a:
        rx = rf.ReceiverReplay(a)
        scratch = 0x2301D030
        addresses = (d.WAKE_EPOCH, d.CURSOR, d.RF_EPOCH, d.OWN_EPOCH, d.EPOCH, d.OWNER)
        for i, address in enumerate(addresses):
            a.put32(address, 0xA5A6A7A8 + i)
        for slot in range(25):
            rx.usb_put((1, 3, -7))
            rx.usb_pop((1, 3, -7))
            assert a.byte(d.MOTION_RING) == (slot + 1) % 25
        a.uc.mem_write(scratch, _hid(2, 7, -9))
        for slot in range(25):
            assert a.run(ram(0x0E0C3F9C), 2, scratch, 8) == 1
            assert a.byte(d.MOTION_RING + 4 + 25 * slot) == 16
            assert a.run(ram(0x0E0C447C), 1) == 1
        a.run(native.USB_RING_INIT, 1)
        assert [a.u32(address) for address in addresses] == [0xA5A6A7A8 + i for i in range(6)]


def verify(candidate, original, *, metadata):
    """Replay guarded output independently of the Builder's mutable image."""
    if not __debug__:
        raise RuntimeError("PONG receiver delivery verification requires Python without -O")
    entries = {"entry", "stamp", "merge", "worker", "ready", "pump", "fast", "enqueue", "complete",
               "suspend", "configure", "notify", "reset", "sof", "wake", "watchdog"}
    dimensions = {"site", "ring", "queued_minimum", "oldest_immutable", "retry_sofs"}
    if set(metadata) != entries | dimensions:
        raise ValueError("PONG receiver delivery metadata differs")
    if (metadata["site"], metadata["ring"], metadata["queued_minimum"],
        metadata["oldest_immutable"], metadata["retry_sofs"]) != (
        d.MOTION_PUT_SITE, d.MOTION_RING, 2, True, d.RETRY_SOFS
    ) or any(not original.end <= metadata[key] < candidate.end for key in entries):
        raise ValueError("PONG receiver delivery metadata layout differs")
    d.native_guards(original)
    for address, raw in d.hook_bytes(metadata).items():
        if candidate.get(address, len(raw)) != raw:
            raise ValueError(f"PONG receiver delivery output hook differs at {address:#x}")
    stock_tail, candidate_tail = (
        _backlog(image, patched=patched, rate=128) for image, patched in ((original, False), (candidate, True))
    )
    assert _backlog(original, patched=False, rate=64) == stock_tail
    assert _backlog(candidate, patched=True, rate=64) == candidate_tail
    _late_refusal(original, patched=False)
    _late_refusal(candidate, patched=True)
    stock_resume = _resume(original, patched=False)
    candidate_resume = _resume(candidate, patched=True)
    barriers = _barriers(candidate)
    _wrap(candidate)
    _interleaved(candidate, metadata["merge"])
    _suspend_owner(candidate)
    _reset_wake(candidate)
    _reset_wake(candidate, resume=True)
    _reset_completion(candidate)
    _reset_submission(candidate, metadata["pump"])
    _cancel(candidate)
    _foreign(candidate)
    _verify_storage(original)
    _verify_storage(candidate)
    return dict(result="PASS", unready_preserves_head=True, native_ep81_request_identity=True,
                stock_tail_reports=stock_tail, coalesced_tail_reports=candidate_tail, barriers=barriers,
                full_ring_wrap=True, preempt_before_commit=True, late_refusal_retry=True,
                resume_wake=dict(stock_reports=stock_resume, candidate_reports=candidate_resume, sofs=0),
                late_refusal_immediate=True, wake_epoch_fenced=True, sof_retry_epoch_fenced=True,
                native_cancel_retry=True, suspend_retains_owner=True, busy_clear_claim_locked=True,
                reset_fences_completion=True, reset_fences_submission=True, reset_fences_claim=True,
                foreign_ep81_ignored=True, cadence_modes=["4k", "8k"],
                compact_state_words=6)
