"""Matched .04.00 RF, EGU and EP81 replay using stock/candidate Thumb code."""

from collections import deque
from struct import pack

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

from superlamzu.inputs.button_resync_checks import _atomics
from superlamzu.platforms.emulation import Arm
from superlamzu.targets import pong_zero_0400 as T
from superlamzu.targets.pong_zero_0400 import receiver_runtime as ram

_MMIO, _CTL, _FIFO = 0x2F700000, 0x2F700920, 0x2F702000
_EGU, _NVIC = 0x53025000, 0xE000E000
_DRIVER, _STATE, _CTX, _CLASS = 0x0E0C2C00, 0x23002C84, 0x23004064, 0x23002C14
_EP, _POOL = 0x23006EFC, 0x23003FD4
_USB_BUFFER, _BUSY = 0x23005470, 0x230063D4
_ACTIVE, _RF_RING = 0x23007737, 0x23006654
_APP_USB_STATE, _RX_MSGQ, _RX_DECODER = 0x23007733, 0x23003EBC, 0x2300649C
_MOTION_RING = 0x23005978
_RADIO, _RADIO_STATE = 0x5302C000, 0x230064A8
_RX_PID, _AIR = 0x230079F2, 0x230065F1


def _hid(buttons, x, y, wheel=0):
    return pack("<BbhhH", buttons, wheel, x, y, 0)


def _irq(cpu, irq):
    cpu.setreg("ipsr", irq + 16)
    try:
        cpu.run(cpu.u32(0x23000000 + 4 * (irq + 16)) & ~1, count=30000)
    finally:
        cpu.setreg("ipsr", 0)


class _Receiver:
    def __init__(self, image):
        self.cpu = a = Arm(image, layout=T.receiver_layout())
        self.words, self.acks, self.posted = [], [], deque()
        self.events = {}
        _atomics(a, (
            (ram(0x0E0C3944), ram(0x0E0C398C)),
            (ram(0x0E0C3ADC), ram(0x0E0C3AF8)),
            (ram(0x0E0C3B04), ram(0x0E0C3B0C)),
            (ram(0x0E0C3CC0), ram(0x0E0C3D02)),
            (0x0E0B1BE0, 0x0E0B1C10), (0x0E0B1C20, 0x0E0B1C3E),
            (0x0E0B1C70, 0x0E0B1C94), (0x0E0B2A54, 0x0E0B2A72), (0x0E0BCAF6, 0x0E0BCB06),
            (0x0E0BF59E, 0x0E0BF5D8), (0x0E0C06B8, 0x0E0C07D4),
            (0x0E0BE46C, 0x0E0BE492), (0x0E0BF37E, 0x0E0BF41A),
            (0x0E0BF41A, 0x0E0BF4AE), (0x0E0BE240, 0x0E0BE2E0),
            (0x0E0BFDB6, 0x0E0BFDCA), (0x0E0BFF46, 0x0E0BFF64),
            (0x0E0C10C8, 0x0E0C1130),
        ))
        a.uc.mem_map(0x53020000, 0x10000)
        a.uc.mem_map(_NVIC, 0x1000)
        a.uc.mem_map(_MMIO, 0x4000)
        a.uc.mem_map(0x5F086000, 0x1000)
        a.uc.mem_map(0x5F9A3000, 0x1000)
        a.uc.mem_map(0x5F99C000, 0x1000)
        a.run(0x0E0BCB0A)  # Native USB rings.
        a.uc.mem_write(_RF_RING, bytes((0, 1, 0, 0, 25, 25)))
        a.run(0x0E0B3E3C)  # Native EGU37 registration.
        assert a.u32(0x230072F8) == ram(0x0E0C3EA4) | 1
        a.put32(_RX_DECODER, image.u32(0x0E0B3ABC))
        assert a.u32(_RX_DECODER) == ram(0x0E0C3D0C) | 1
        a.put32(_RADIO_STATE, 1)
        a.uc.mem_write(_RADIO_STATE + 4, b"\x01")
        a.uc.mem_write(_ACTIVE, b"\x01")
        a.uc.mem_write(_APP_USB_STATE, b"\x02")
        a.stub(0x0E0BB6D0)  # Application wake/scheduler notification.

        # Seed only enumerated USB state; use the factory driver and HID tables.
        device = a.u32(0x230028EC)
        assert device == 0x0E0C2BE0 and a.u32(a.u32(device + 4) + 12) == _POOL
        assert a.run(0x0E0BF4B4, device, image.u32(0x0E0B2BE4), 91, image.u32(0x0E0B2BE0)) == 0
        a.put32(_CLASS + 4, _CTX)
        a.put32(a.u32(device + 16) + 16, 1)
        a.uc.mem_write(_CTX + 112, b"\x03")
        assert a.u32(_CTX + 24) == _DRIVER and a.u32(_DRIVER + 16) == _STATE
        assert a.u32(a.u32(_DRIVER + 8) + 4) == 0x0E0C0001
        a.put32(_STATE + 0xA0, 3)
        a.put32(_STATE + 0x98, 0x0E0B6581)
        a.put32(_STATE + 0x9C, _CTX)
        a.add_hook(UC_HOOK_CODE, self._post, begin=0x0E0B6580, end=0x0E0B6580)
        a.put32(_STATE + 17 * 4, _EP)
        a.run(0x0E0C1F14, _EP)
        a.uc.mem_write(_EP + 24, bytes((0x81, 3, 8, 0)))
        self.ready(True)
        self.ep_data = a.u32(_STATE + 0xAC)
        a.put32(self.ep_data + 0x2AC, 0x7FFFF)
        a.put32(self.ep_data + 0x2B0, 0x3FF)
        for service in (0x0E0BB0C4, 0x0E0BB1B4, 0x0E0BBC88, 0x0E0BFEF8):
            a.stub(service)
        a.stub(0x0E0BFF0A, effect=self._wake)
        a.stub(0x0E0BFDB2, effect=self._clear)
        a.stub(0x0E0C2584, effect=lambda cpu: self.events.get(cpu.reg("r0"), 0))
        a.add_hook(UC_HOOK_MEM_WRITE, self._write, begin=_CTL, end=_FIFO)
        a.add_hook(UC_HOOK_CODE, self._w1c, begin=0x0E0B78DA, end=0x0E0B78DA)
        a.add_hook(UC_HOOK_CODE, self._w1c, begin=0x0E0B773E, end=0x0E0B773E)
        a.add_hook(UC_HOOK_CODE, self._w1c, begin=0x0E0B768C, end=0x0E0B768C)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cpu.close()

    def _write(self, _uc, _access, address, _size, value, _data):
        if address == _FIFO:
            self.words.append(value)
        elif address == _CTL + 8:
            self.acks.append(value)

    def _w1c(self, _uc, pc, *_):
        a = self.cpu
        if pc == 0x0E0B78DA and a.reg("r5") == 1:
            a.put32(_CTL + 8, 0)
            a.put32(_MMIO + 0x818, 0)
        if pc == 0x0E0B773E:
            a.put32(_MMIO + 0x14, 0)
        elif pc == 0x0E0B768C:
            a.put32(_MMIO + 0x14, a.u32(_MMIO + 0x14) & ~0x1000)

    def _post(self, *_):
        a = self.cpu
        event = a.reg("r1")
        assert a.reg("r0") == _DRIVER == a.u32(event + 8)
        if a.byte(event) == 6:
            self.posted.append(a.u32(event + 4))

    def _wake(self, a):
        event, bits = a.reg("r0"), a.reg("r1")
        assert event in (self.ep_data + 0x90, self.ep_data + 0x9C)
        self.events[event] = self.events.get(event, 0) | bits

    def _clear(self, a):
        event = a.reg("r0")
        assert event in (self.ep_data + 0x90, self.ep_data + 0x9C)
        previous = self.events.get(event, 0)
        self.events[event] = previous & ~a.reg("r1")
        return previous

    def _iteration(self, entry, stop, after, *args):
        a = self.cpu
        handle = a.uc.hook_add(UC_HOOK_CODE, lambda *_: a.ends.add(stop), begin=after, end=after)
        try:
            a.run(entry, *args, count=12000)
            assert a.reg("pc") == stop
        finally:
            a.ends.discard(stop)
            a.uc.hook_del(handle)

    def ready(self, state):
        self.cpu.uc.mem_write(_EP + 20, bytes((int(state),)))

    def irq(self, bits):
        a = self.cpu
        a.put32(_MMIO + 0x14, bits)
        a.put32(_MMIO + 0x18, bits)
        a.setreg("ipsr", 150)
        try:
            a.run(0x0E0B75D0, _DRIVER)
        finally:
            a.setreg("ipsr", 0)
        assert not a.u32(_MMIO + 0x14)

    def receive(self, frame, rate, *, crc=True):
        a = self.cpu
        old_pid = a.byte(_RX_PID)
        a.uc.mem_write(0x230079FA, bytes((rate,)))
        a.uc.mem_write(_RADIO_STATE + 0x189, b"\x06")
        a.uc.mem_write(_AIR, frame)
        a.put32(_RADIO + 0x218, 1)
        a.put32(_RADIO + 0xE0C, int(crc))
        a.put32(_RADIO + 0xE10, a.byte(0x230079F4))
        a.put32(0x53028554, 20)
        a.uc.mem_write(0x2300768A, b"\0\0")
        a.uc.mem_write(0x2300769C, pack("<HH", 250, 125))
        _irq(a, 44)
        if not crc:
            assert a.byte(_RX_PID) == old_pid and not a.u32(_EGU)
            return None, False
        assert a.byte(_RADIO_STATE + 0x189) == 4
        ack = bytes(a.uc.mem_read(_AIR, a.byte(_AIR) + 1))
        pending = bool(a.u32(_EGU))
        assert pending == (old_pid != a.byte(_RX_PID))
        if pending:
            a.put32(_EGU, 0)
            a.put32(_EGU + 0x100, 1)
        return ack, pending

    def decode(self):
        a = self.cpu
        _irq(a, 37)
        assert not a.u32(_EGU + 0x100)
        assert a.u32(_RX_MSGQ + 32) == 1

    def pump(self):
        # Resume the native USB report thread for one queued message and pump.
        self._iteration(ram(0x0E0C3A98), ram(0x0E0C3AA0), ram(0x0E0C3AB0))

    def header(self):
        return tuple(self.cpu.uc.mem_read(_MOTION_RING, 6))

    def driver_work(self, event):
        assert self.events.get(self.ep_data + 0x90) == event
        self._iteration(0x0E0C094E, 0x0E0C0954, 0x0E0C0980, _DRIVER)
        assert not self.events.get(self.ep_data + 0x90)

    def arm(self, *, ok=True, buffer=_USB_BUFFER):
        a = self.cpu
        self.words.clear()
        request = a.u32(_EP)
        assert request and a.byte(request + 24) == 0x81 and a.u32(request + 26) == _CLASS
        assert a.u32(request + 12) == buffer == a.u32(request + 20)
        a.put32(_CTL, 0x8000 if ok else 0)
        a.put32(_CTL + 24, 8)
        self.driver_work(2)
        if ok:
            assert a.u32(_EP) == request and a.u32(_CTL) & (1 << 31)
            assert len(self.words) == 2
        else:
            assert not a.u32(_EP) and not self.words
        return request

    def irq_complete(self, request):
        a = self.cpu
        a.put32(_MMIO + 0x810, 1)
        a.put32(_MMIO + 0x818, 2)
        a.put32(_CTL + 8, 1)
        a.put32(_CTL + 16, 0)
        self.irq(1 << 18)
        assert self.acks[-1:] == [1] and a.u32(_EP) == request
        assert a.u32(request + 12) == a.u32(request + 20) + 8 and a.u32(request + 16) == 8 << 16
        self.driver_work(8)

    def dispatch(self, request):
        a = self.cpu
        assert self.posted.popleft() == request == a.u32(_CTX + 32)
        self._iteration(0x0E0B65C8, 0x0E0B65D2, 0x0E0B65E2)
        assert not a.u32(_CTX + 32)
        assert a.u32(_POOL) == request and a.byte(request + 8) == 0

    def complete(self, request=None):
        if request is None:
            request = self.arm()
        wire = pack("<II", *self.words)
        self.irq_complete(request)
        self.dispatch(request)
        return wire


_MOUSE_STATE, _MOUSE_DMA, _MOUSE_PID = 0x2300B256, 0x2300B216, 0x2300B0C6
_MOUSE_TIMER = 0x53028000
_SAMPLES = tuple((n, -2 * n) for n in range(1, 25))


def _replay(mouse, receiver, rate, fault):
    period = 16000 // rate
    with Arm(mouse, layout=T.mouse_layout()) as m, _Receiver(receiver) as r:
        for kind in range(3):
            m.run(0x0E072200, kind)
        m.uc.mem_map(0x53020000, 0x10000)
        m.uc.mem_write(0x2300B0D0, b"\1\1\1")
        m.uc.mem_write(_MOUSE_STATE, b"\x08")
        m.uc.mem_write(0x2300B25C, bytes((rate,)))
        m.run(0x0E0885CC)
        grid = int.from_bytes(m.uc.mem_read(0x2300A814, 2), "little")
        divider = m.byte(0x2300B25F)
        assert grid * divider == period and divider == (1 if rate == 128 else 2)
        scratch = 0x2302C000
        sample, slot, index, transmissions = 20, grid - 10, 0, 0
        result = []
        while index < len(_SAMPLES) or len(result) < len(_SAMPLES):
            assert slot < (len(_SAMPLES) + 12) * period
            if index < len(_SAMPLES) and sample <= slot:
                m.uc.mem_write(scratch, bytes(4) + pack("<hh", *_SAMPLES[index]))
                assert m.run(0x23002980, 9, scratch) == 1
                index += 1
                sample += period
                continue
            m.put32(_MOUSE_TIMER + 0x158, 1)
            _irq(m, 40)
            if m.byte(_MOUSE_STATE) == 4:
                frame = bytes(m.uc.mem_read(_MOUSE_DMA, m.byte(_MOUSE_DMA) + 1))
                assert len(frame) == 8 and frame[2] == 2
                transmissions += 1
                m.put32(_RADIO + 0x21C, 1)
                _irq(m, 44)
                assert m.byte(_MOUSE_STATE) == 6
                ack, admitted = r.receive(frame, rate, crc=fault != "uplink" or transmissions != 7)
                if ack is not None and (fault != "ack" or transmissions != 7):
                    m.uc.mem_write(_MOUSE_DMA, ack)
                    m.put32(_RADIO + 0x21C, 1)
                    m.put32(_RADIO + 0xE0C, 1)
                    m.put32(_RADIO + 0xE10, m.byte(0x2300B0C9))
                    _irq(m, 44)
                    assert m.byte(_MOUSE_STATE) == 8 and ack[1] & 1 == m.byte(_MOUSE_PID)
                if admitted:
                    r.decode()
                    r.pump()
                    result.append((slot, r.complete()))
            m.put32(_MOUSE_TIMER + 0x14C, 1)
            _irq(m, 40)
            slot += grid
        assert not r.cpu.u32(_EP) and r.header()[2] == r.header()[3]
        assert [data for _, data in result] == [_hid(0, *xy) for xy in _SAMPLES]
        assert transmissions == len(_SAMPLES) + int(fault is not None)
        return result


def verify(mouse, receiver, stock_mouse, stock_receiver):
    rows = []
    for rate in (16, 32, 64, 128):
        hz = rate * 1000 // 16
        for fault in (None, "uplink", "ack"):
            before = _replay(stock_mouse, stock_receiver, rate, fault)
            after = _replay(mouse, receiver, rate, fault)
            assert before == after, (hz, fault)
            gaps = [right[0] - left[0] for left, right in zip(after, after[1:])]
            assert fault is not None or set(gaps) == {1_000_000 // hz}
            rows.append(dict(rate_hz=hz, fault=fault, relative_reports=len(after),
                             min_slot_gap_us=min(gaps), max_slot_gap_us=max(gaps)))
    return dict(result="PASS", rates=[1000, 2000, 4000, 8000], cases=rows,
                coverage="native motion publication, radio IRQ/EGU, DWC2 EP81",
                boundaries=["established link", "scripted RF and host completion events"])
