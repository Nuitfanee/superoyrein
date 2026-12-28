"""Replay the .11 native IRQ, receive ring and motion-to-USB callback."""

from struct import pack

from unicorn import UC_HOOK_CODE

from superlamzu.builds.common import assemble
from superlamzu.inputs.button_resync_checks import _atomics
from superlamzu.platforms.emulation import Arm

from . import pong_receiver_native as native, pong_receiver_staging as stage

ram = native.receiver_runtime
EGU, TX_QUEUE_PENDING = native.RX_EGU_TASK, 0x230084C1
RADIO, TIMER, DPPI = 0x5302C000, 0x53028000, 0x53022000
RX_VECTOR, NATIVE_RX_VECTOR = 0x230000F0, 0x23002ED1
EGU_VECTOR, EGU_EVENT = 0x230000D4, EGU + 0x100
RX_PIPE, MEASURED, PERIOD = 0x2300862E, 0x230074F6, 0x2300750A
RX_DMA = native.RADIO_STATE + 0x109
USB_PUT, USB_PEEK, USB_POP = map(ram, (0x0E0C436C, 0x0E0C4400, 0x0E0C447C))
SCRATCH = 0x23018000


class ReceiverReplay:
    def __init__(self, cpu):
        self.cpu = cpu
        native.replay_atomics(cpu, receive=True)
        for page in (EGU, RADIO, TIMER, DPPI):
            if not any(start <= page <= end for start, end, _ in cpu.uc.mem_regions()):
                cpu.uc.mem_map(page, 0x1000)
        cpu.stub(native.WAKE)
        cpu.put32(native.RADIO_STATE, 1)
        cpu.uc.mem_write(native.RADIO_STATE + 4, b"\1")
        cpu.run(native.USB_RING_INIT, 1)
        cpu.run(native.RADIO_INIT)
        cpu.uc.mem_write(RX_PIPE, b"\2")
        cpu.uc.mem_write(PERIOD, pack("<H", 250))

    def _rx_registers(self, special):
        cpu = self.cpu
        for reg, value in (("r4", native.RADIO_STATE), ("r5", int(special)), ("r8", native.RX_PID)):
            cpu.setreg(reg, value)
        cpu.setreg("ipsr", 56)

    def receive(self, frame, *, special=False):
        cpu = self.cpu
        assert len(frame) == frame[0] + 1 and len(frame) <= 12
        cpu.uc.mem_write(RX_DMA, frame)
        cpu.put32(EGU, 0)
        end = ram(native.RX_IRQ_END)
        cpu.ends.add(end)
        self._rx_registers(special)
        try:
            cpu.run(ram(native.RX_GATE))
            assert cpu.reg("pc") == end
        finally:
            cpu.setreg("ipsr", 0)
            cpu.ends.remove(end)
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        length = cpu.byte(native.ACK_DMA)
        return bytes(cpu.uc.mem_read(native.ACK_DMA, length + 1))

    def receive_irq(self, frame, *, crc=True, pipe=None):
        cpu = self.cpu
        assert len(frame) == frame[0] + 1 and len(frame) <= 12
        irq = cpu.u32(RX_VECTOR)
        assert irq == NATIVE_RX_VECTOR or cpu.image.base <= (irq & ~1) < cpu.image.end
        # Native swaps roles on the same hardware DMA and copies the RX
        # bytes to its separate ingress buffer before building a reply.
        cpu.uc.mem_write(native.ACK_DMA, frame)
        cpu.uc.mem_write(native.RADIO_STATE + 0x189, b"\6")
        cpu.uc.mem_write(MEASURED, b"\0\0")
        cpu.put32(TIMER + 0x554, 0)
        cpu.put32(EGU, 0)
        cpu.put32(RADIO + 0x218, 1)
        cpu.put32(RADIO + 0xE0C, int(crc))
        cpu.put32(RADIO + 0xE10, cpu.byte(RX_PIPE) if pipe is None else pipe)
        cpu.setreg("ipsr", 60)
        try:
            cpu.run(irq & ~1, count=30000)
        finally:
            cpu.setreg("ipsr", 0)
        assert not cpu.u32(RADIO + 0x218)
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        length = cpu.byte(native.ACK_DMA)
        return bytes(cpu.uc.mem_read(native.ACK_DMA, length + 1))

    def motion(self, pid, report, *, confirm=0):
        self.receive(pack("<BBBBhh", 7, pid | (confirm << 1), 2, *report))
        return self.cpu.u32(EGU) == 1

    def decode(self):
        return self.cpu.run(ram(native.RX_DECODER))

    def usb_put(self, report):
        self.cpu.uc.mem_write(SCRATCH, _report(report))
        assert self.cpu.run(USB_PUT, 1, SCRATCH, 8) == 1

    def usb_pop(self, want):
        cpu = self.cpu
        assert cpu.run(USB_PEEK, 1, SCRATCH, 10) == 1
        assert cpu.byte(SCRATCH) == 8
        assert bytes(cpu.uc.mem_read(SCRATCH + 2, 8)) == _report(want)
        assert cpu.run(USB_POP, 1) == 1


def _report(report):
    keys, x, y = report
    return pack("<BBhhH", keys, 0, x, y, 0)


def _pending(image):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        first, second = (1, 7, -5), (3, 11, -8)
        assert board.motion(0, first) and cpu.byte(native.RX_PID) == 1
        assert not board.motion(0, first) and cpu.byte(native.RX_PID) == 1
        assert board.motion(1, second) and not cpu.byte(native.RX_PID)
        assert board.decode() == board.decode() == 1 and board.decode() != 1
        board.usb_pop(first)
        board.usb_pop(second)


def _wire_irq(image):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        report = (1, -7, 9)
        payload = pack("<BBBBhh", 7, 0, 2, *report)
        board.receive_irq(payload, crc=False)
        assert not cpu.u32(EGU) and not cpu.byte(native.RX_PID)
        board.receive_irq(payload, pipe=6)
        assert not cpu.u32(EGU) and not cpu.byte(native.RX_PID)
        ack = board.receive_irq(payload)
        assert ack[:3] == b"\x02\x01\xa8" and cpu.u32(EGU) == 1
        assert board.decode() == 1
        board.usb_pop(report)


def _init_egu(cpu):
    config = 0x230062A8
    for entry, stop, args in (
        (0x0E0B3DB2, 0x0E0B3DB6, (config,)),
        (0x0E0B430A, 0x0E0B4322, ()),
    ):
        cpu.setreg("r4", config)
        cpu.ends.add(stop)
        try:
            cpu.run(entry, *args)
            assert cpu.reg("pc") == stop
        finally:
            cpu.ends.remove(stop)
    acquire = ram(0x0E0C4DA6)
    assert bytes(cpu.uc.mem_read(acquire, 4)) == bytes.fromhex("d3e88f3f")
    cpu.uc.mem_write(acquire, assemble("ldrb.w r3,[r3]", acquire))
    _atomics(cpu, [(0x0E0B1D56, 0x0E0B1D62)])


def _run_egu(cpu):
    # Model TASKS_TRIGGER[0] latching EVENTS_TRIGGERED[0].
    assert cpu.u32(EGU) == 1
    cpu.put32(EGU, 0)
    cpu.put32(EGU_EVENT, 1)
    entry = cpu.u32(EGU_VECTOR)
    assert entry == ram(0x0E0C4D78) | 1
    cpu.setreg("ipsr", 53)
    try:
        cpu.run(entry & ~1)
    finally:
        cpu.setreg("ipsr", 0)
    assert not cpu.u32(EGU_EVENT) and not cpu.reg("primask") and not cpu.reg("basepri")


def _remote_wake(image, *, patched):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        _init_egu(cpu)
        queued = []

        def queue_work(a):
            assert a.reg("ipsr") == 53 and not a.reg("primask")
            assert (a.reg("r0"), a.reg("r1"), a.reg("r2"), a.reg("r3")) == (0x23005000, 0x230050E0, 0, 0)
            queued.append(a.u32(native.USB_WAKE_LATCH))

        cpu.stub(0x0E0BB834, effect=queue_work)
        report = (1, -7, 9)
        payload = pack("<BBBBhh", 7, 0, 2, *report)

        def usb_state(state):
            cpu.put32(native.USB_BLOCKED, int(state != 2))
            cpu.uc.mem_write(native.USB_APP_STATE, bytes((state,)))

        usb_state(3)
        if not patched:
            board.receive_irq(payload)
            assert not queued
            _run_egu(cpu)
            assert queued == [1]
            return

        def rx_position():
            return bytes(cpu.uc.mem_read(native.RX_RING, 2)), cpu.byte(native.RX_PID)

        start = rx_position()
        for frame, crc, pipe in (
            (payload, False, None), (payload, True, 6), (payload[:1] + b"\1" + payload[2:], True, None),
            (b"\x04\x00\x02\x00\x00", True, None),
        ):
            board.receive_irq(frame, crc=crc, pipe=pipe)
            assert not cpu.u32(EGU) and rx_position() == start and not cpu.byte(stage.WAITING_PID)

        usb_state(1)
        board.receive_irq(payload)
        assert not cpu.u32(EGU) and rx_position() == start and cpu.byte(stage.WAITING_PID) == stage.WAITING
        usb_state(3)

        for frame in (b"\x03" + payload[1:4], payload, b"\x0b" + payload[1:] + pack("<hh", 13, -17)):
            queued.clear()
            cpu.put32(native.USB_WAKE_LATCH, 0)
            board.receive_irq(frame)
            assert rx_position() == start and cpu.byte(stage.WAITING_PID) == (stage.WAITING | stage.WAKE_PENDING)
            _run_egu(cpu)
            # The next over-the-air retry keeps the original work item pending.
            board.receive_irq(frame)
            assert not cpu.u32(EGU) and queued == [1]
            assert rx_position() == start and cpu.byte(stage.WAITING_PID) == stage.WAITING

        queued.clear()
        cpu.put32(native.USB_WAKE_LATCH, 0)
        board.receive_irq(payload)
        usb_state(2)
        _run_egu(cpu)
        assert not queued and rx_position() == start
        board.receive_irq(payload)
        _run_egu(cpu)
        assert not queued and cpu.byte(native.RX_PID) == 1 and not cpu.byte(stage.WAITING_PID)
        board.usb_pop(report)
        assert bytes(cpu.uc.mem_read(native.USB_MOTION_RING, 2)) == b"\1\1"

        usb_state(3)
        board.receive_irq(payload[:1] + b"\1" + payload[2:])
        cpu.run(native.RADIO_INIT)
        _run_egu(cpu)
        assert not queued and not cpu.byte(stage.WAITING_PID)


def _full(image, *, patched):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        for i in range(24):
            board.usb_put((1, i, 0))
        cpu.uc.mem_write(SCRATCH, b"\x04abcd")
        assert cpu.run(native.RADIO_ENQUEUE, 5, SCRATCH) == 1
        cpu.run(ram(native.ACK_BUILD), native.ACK_DMA)
        assert cpu.byte(TX_QUEUE_PENDING) == 1
        new = (3, 13, -9)
        assert board.motion(0, new, confirm=1) != patched
        assert cpu.byte(native.RX_PID) == int(not patched)
        assert cpu.byte(native.TX_SEQ) == cpu.byte(native.RADIO_QUEUE1 + 1) == 1
        for i in range(4):
            board.usb_pop((1, i, 0))
        if patched:
            assert cpu.byte(stage.WAITING_PID) == 1 and board.motion(0, new)
            assert not cpu.byte(stage.WAITING_PID) and not board.motion(0, new)
        assert board.decode() == 1
        for i in range(4, 24):
            board.usb_pop((1, i, 0))
        board.usb_pop(new)


def _preempt_decode(image):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        first, second = (1, 7, -5), (1, 11, -8)
        assert board.motion(0, first)
        cpu.put32(EGU, 0)
        cpu.uc.mem_write(RX_DMA, pack("<BBBBhh", 7, 1, 2, *second))
        gate = ram(native.RX_GATE)
        end = ram(native.RX_IRQ_END)

        def registers(*_):
            board._rx_registers(False)

        def finish(uc, *_):
            cpu.setreg("pc", cpu.stop | 1)
            uc.emu_stop()

        hooks = [cpu.uc.hook_add(UC_HOOK_CODE, registers, begin=gate, end=gate),
                 cpu.uc.hook_add(UC_HOOK_CODE, finish, begin=end, end=end)]
        try:
            assert cpu.preempt((ram(native.RX_DECODER), ()), (gate, ()), ram(0x0E0C47B4))
        finally:
            for hook in hooks:
                cpu.uc.hook_del(hook)
        assert cpu.u32(EGU) == 1 and not cpu.byte(native.RX_PID)
        assert board.decode() == 1
        board.usb_pop(first)
        board.usb_pop(second)


def _short(image):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        assert board.motion(0, (1, 7, -6))
        short = bytes((3, 1, 2, 3))
        board.receive(short, special=True)
        assert cpu.u32(EGU) == 1 and cpu.byte(native.RX_PID) == 1
        board.receive(short, special=True)
        assert not cpu.u32(EGU) and cpu.byte(native.RX_PID) == 1
        assert board.decode() == board.decode() == 1 and board.decode() != 1
        board.usb_pop((1, 7, -6))
        board.usb_pop((3, 0, 0))
        assert board.motion(1, (0, 9, -8)) and not cpu.byte(native.RX_PID)
        assert board.decode() == 1 and not cpu.byte(stage.PREVIEW)
        board.usb_pop((0, 9, -8))


def _rebuild(image):
    with Arm(image, layout=native.replay_layout()) as cpu:
        board = ReceiverReplay(cpu)
        assert board.motion(0, (1, 7, -4))
        cpu.run(native.RADIO_INIT)
        assert board.decode() != 1
        new = (1, 9, -8)
        assert board.motion(1, new) and board.decode() == 1
        board.usb_pop(new)


def verify(candidate, original, *, metadata):
    if not __debug__:
        raise RuntimeError("PONG receiver staging verification requires Python without -O")
    if (metadata["stage"], metadata["ring"], metadata["usb_ring"], metadata["rx_depth"]) != (
            stage.STAGE, stage.RF_RING, native.USB_MOTION_RING, native.RX_DEPTH):
        raise ValueError("PONG RF staging metadata differs")
    if any(not original.end <= metadata[key] < candidate.end for key in ("guard", "warm_reset", "wake_decoder")):
        raise ValueError("PONG RF staging entry outside APP tail")
    stage.native_guards(original)
    for address, raw in stage.hook_bytes(metadata).items():
        if candidate.get(address, len(raw)) != raw:
            raise ValueError(f"PONG RF staging output hook differs at {address:#x}")
    _pending(original)
    _pending(candidate)
    _wire_irq(original)
    _wire_irq(candidate)
    _remote_wake(original, patched=False)
    _remote_wake(candidate, patched=True)
    _full(original, patched=False)
    _full(candidate, patched=True)
    _preempt_decode(candidate)
    _short(candidate)
    _rebuild(candidate)
    return dict(result="PASS", native_rx_ring=native.RX_DEPTH, full_ring_preserves_inbound_pid=True,
                native_retransmit_admitted=True, duplicate_after_admission_ignored=True,
                outbound_ack_independent=True, rx_preempts_egu=True, stale_staging_fenced=True,
                immediate_short_without_pid=True, native_irq=True, remote_wake=True)
