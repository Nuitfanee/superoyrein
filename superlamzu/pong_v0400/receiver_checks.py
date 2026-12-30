"""Exercise the `.04.00` receiver's native Feature callbacks and RF IRQs."""

from unicorn import UC_HOOK_CODE

from superlamzu.config import protocol as p
from superlamzu.config.product_version import version_bytes
from superlamzu.platforms.emulation import Arm

from superlamzu.updates.receiver_ota_checks import ReceiverEndpoint, verify_transport


from . import receiver_native as n
from .receiver_ota import SPEC


RADIO = 0x5302C000
TIMER = 0x53028000
EGU = 0x53025000
RF_DMA = 0x230065F1
EGU_STAGE, END = 0x230072F8, RADIO + 0x218
RF_DOWNLINK = n.RADIO_QUEUE + n.QUEUE_STRIDE


def run_until(cpu, entry, end, *args, count=250000):
    cpu.ends.add(end)
    try:
        result = cpu.run(entry, *args, count=count)
        assert cpu.reg("pc") == end
        return result
    finally:
        cpu.ends.remove(end)


def packet(command=p.GET, op=p.PRODUCT_VERSION, *, args=b"", target=0, profile=0,
           group=p.GROUP, size=None, pad=b""):
    size = 2 + len(args) if size is None else size
    return (bytes((0xA0, 0, target, size, group, command, profile, op)) + bytes(args) + pad).ljust(64, b"\0")


class FeatureReplay:
    """Two native HID callbacks, the stock mailbox, and one worker iteration."""

    SOURCE, RESPONSE, DEVICE = 0x23018000, 0x23018100, 0x23017500

    def __init__(self, cpu):
        self.cpu = cpu
        self.notifications = 0
        cpu.put32(n.HID_INSTANCE, self.DEVICE)
        cpu.stub(n.QUEUE_WAKE, effect=lambda arm: self._notify(arm, 1))
        cpu.stub(n.QUEUE_WAIT, effect=lambda arm: self._notify(arm, -1))

    def _notify(self, cpu, delta):
        assert cpu.reg("r0") == n.FEATURE_SEM
        self.notifications += delta
        assert self.notifications in (0, 1)

    def _hid(self, handler, address, length=64):
        self.cpu.put32(self.cpu.layout.stack, address)
        return self.cpu.run(handler, self.DEVICE, 3, 0, length)

    def send(self, report):
        assert len(report) == 64
        self.cpu.uc.mem_write(self.SOURCE, report)
        assert self._hid(n.HID_SET, self.SOURCE) == 0
        assert self.notifications == self.cpu.byte(n.PENDING) == 1

    def consume(self):
        run_until(self.cpu, n.CONFIG_THREAD, n.WORKER_END)
        assert self.notifications == self.cpu.byte(n.PENDING) == 0

    def read(self):
        assert self._hid(n.HID_GET, self.RESPONSE) == 64
        return bytes(self.cpu.uc.mem_read(self.RESPONSE, 64))

    def exchange(self, report):
        self.send(report)
        self.consume()
        return self.read()

    def request(self, *args, **fields):
        return self.exchange(packet(*args, **fields))


def prepare_receive(cpu):
    """Initialize the real receive queue and model the RF peripheral's RAM inputs."""
    cpu.uc.mem_map(0x53020000, 0x10000)
    cpu.uc.mem_map(0x5F9A3000, 0x1000)
    cpu.uc.mem_map(0xE000E000, 0x1000)
    for queue in range(3):
        cpu.run(n.RADIO_QUEUE_INIT, queue)
    cpu.run(0x0E0B3E3C)
    cpu.put32(0x2300649C, n.runtime(0x0E0C3D0C) | 1)
    cpu.put32(n.RADIO_STATE, 1)
    cpu.uc.mem_write(n.RADIO_STATE + 4, b"\1")
    cpu.uc.mem_write(0x2300769C, (500).to_bytes(2, "little") + (125).to_bytes(2, "little"))
    cpu.put32(TIMER + 0x54C, 500)
    cpu.put32(TIMER + 0x554, 150)
    cpu.put32(EGU + 0x304, 1)
    assert cpu.u32(EGU_STAGE) == n.runtime(0x0E0C3EA4) | 1


def receive_irq(cpu, frame, *, crc=True, match=None, service_egu=True):
    """Replay DMA and END on stock IRQ44, then the deferred IRQ37 if raised."""
    assert frame and len(frame) == frame[0] + 1 and len(frame) <= 64
    cpu.uc.mem_write(RF_DMA, frame)
    cpu.uc.mem_write(0x23006631, b"\6")
    cpu.put32(RADIO + 0xE0C, int(crc))
    cpu.put32(RADIO + 0xE10, cpu.byte(0x230079F4) if match is None else match)
    cpu.put32(END, 1)
    vector = cpu.u32(0x23000000 + 4 * (16 + 44))
    assert vector == n.RADIO_VECTOR | 1
    cpu.setreg("ipsr", 60)
    try:
        cpu.run(vector, count=100000)
        assert not cpu.u32(END)
        if service_egu and cpu.u32(EGU):
            cpu.put32(EGU, 0)
            cpu.put32(EGU + 0x100, 1)
            vector = cpu.u32(0x23000000 + 4 * (16 + 37))
            assert vector == n.EGU_VECTOR | 1
            cpu.setreg("ipsr", 53)
            cpu.run(vector, count=100000)
            assert not cpu.u32(EGU + 0x100)
    finally:
        cpu.setreg("ipsr", 0)
    return bytes(cpu.uc.mem_read(RF_DMA, 1 + cpu.byte(RF_DMA)))


def downlink_fragments(cpu):
    """Obtain the next native ACK payload and retire each acknowledged item."""
    scratch, parts = 0x23018200, []
    while not cpu.byte(RF_DOWNLINK + 1):
        cpu.run(n.runtime(0x0E0C45FC), scratch)
        assert cpu.byte(scratch) == 6 and len(parts) < n.QUEUE_DEPTH
        part = bytes(cpu.uc.mem_read(scratch + 2, 5))
        cpu.run(n.runtime(0x0E0C45FC), scratch)
        assert bytes(cpu.uc.mem_read(scratch + 2, 5)) == part
        parts.append(part)
        assert cpu.run(n.runtime(0x0E0C562C), 1) == 1
    return parts


def verify_local(candidate, original, *, entry):
    from .receiver import PATCH_SITES, _branches

    n.guard(original, {n.LOCAL_HOOK: PATCH_SITES[n.LOCAL_HOOK]}, "local verification")
    n.guard(candidate, {n.LOCAL_HOOK: _branches(entry)}, "emitted local dispatcher")
    cases = [(packet(), 0xA1), (packet(pad=bytes(range(56))), 0xA1)]
    cases.extend((packet(size=size), 0xA2) for size in (0, 1, 3, 58, 59, 255))
    cases.extend((packet(command=c), 0xA2) for c in (p.SET, 0x81))
    cases += [(data, 0xA3) for data in (packet(target=1), packet(target=3), packet(group=2),
                                     packet(profile=1), packet(op=p.CAPS))]
    native = [packet(0x80, group=0, size=1), packet(0x81, group=0, size=7),
              packet(0x32, group=0), packet(group=5), packet(target=2)]
    version = version_bytes('PONG_ZERO')
    with Arm(original, layout=n.replay_layout()) as s, Arm(candidate, layout=n.replay_layout()) as c:
        stock, built = FeatureReplay(s), FeatureReplay(c)
        for check in (stock, built):
            check.cpu.uc.mem_write(0x23007734, b"\x5a")
            assert check._hid(n.HID_SET, check.SOURCE, length=63) == (-134 & 0xFFFFFFFF)
            assert check.notifications == check.cpu.byte(n.PENDING) == 0
        for data, status in cases:
            expected = bytes((status,)) + data[1:]
            if status == 0xA1:
                expected = bytes((status, *data[1:3], 5, *data[4:8])) + version + data[11:]
            assert built.exchange(data) == expected, data[:8].hex()
        assert stock.request()[0] == 0xA3
        for data in native:
            assert built.exchange(data) == stock.exchange(data), data[:8].hex()
        binding = packet(0x8B, 0, target=1, group=0, profile=2, size=6)
        for bound, vid, pid in ((1, 0x3554, 0xF50D), (1, 0x37B0, 0x0040), (0, 0x3554, 0xF50D), (0, 0, 0)):
            for check in (stock, built):
                raw = bytes((bound, 0)) + vid.to_bytes(2, "little") + pid.to_bytes(2, "little")
                check.cpu.uc.mem_write(n.BOUND, raw)
            assert built.exchange(binding) == stock.exchange(binding)
    return dict(result="PASS", operation=p.PRODUCT_VERSION, version=list(version), cases=len(cases),
                native_routes=len(native) + 4, feature_callbacks=True)


def _uplink(cpu, part, *, pid=None, **radio):
    pid = cpu.byte(n.RX_PID) if pid is None else pid
    frame = bytes((len(part) + 1, pid | (cpu.byte(n.TX_SEQ) << 1))) + part
    ack = receive_irq(cpu, frame, **radio)
    assert len(ack) >= 3 and (ack[1] & 1) == cpu.byte(n.RX_PID)
    return ack


def verify_q5(candidate, _original, *, q5):
    from superlamzu.platforms.thumb import absolute_jump
    from superlamzu.radio.pong_receiver_q5_checks import _fragments, verify_decoder
    from superlamzu.updates import ota_protocol as wire

    from . import receiver_q5 as q

    assert candidate.get(n.RX_GATE, len(q.PATCH_SITES[n.RX_GATE])) == absolute_jump(
        q5["guard"], n.runtime(n.RX_GATE), len(q.PATCH_SITES[n.RX_GATE]))
    with Arm(candidate, layout=n.replay_layout()) as cpu:
        prepare_receive(cpu)
        feature = FeatureReplay(cpu)

        def exchange(data):
            return feature.exchange(data), downlink_fragments(cpu)

        def publish(pending, parts):
            for part in parts:
                assert feature.read() == pending
                _uplink(cpu, part)
            return feature.read()

        decoding = verify_decoder(exchange, publish)
        radio = []
        cpu.run(n.RADIO_INIT)
        assert cpu.byte(q.CURSOR) == q.CLOSED
        # Full native RF Q0 and an existing staged sample must be untouched.
        cpu.uc.mem_write(n.RADIO_QUEUE, b"\1\0")
        staged = b"\x0c" + b"\xa5" * 24
        cpu.uc.mem_write(n.STAGE, staged)
        for action in (wire.MOUSE_STATUS, wire.RUNNING_CRC):
            request = wire.mouse_request(2, action)
            assert exchange(request)[0] == request and cpu.byte(q.CURSOR) == q.OTA
            frame = b"\xa1\x00\x02\x10" + request[4:9] + bytes(12) + bytes((wire.MARKER,))
            parts = _fragments(frame)
            for index, part in enumerate(parts):
                assert feature.read() == request
                # The first sequence may have the previous PID. The next
                # sequence can still be accepted while its duplicates cannot.
                pid = cpu.byte(n.RX_PID) ^ int(index == 0 and action == wire.RUNNING_CRC)
                if index == 1:
                    invalid = bytes((part[0] + 16,)) + part[1:]
                    assert _uplink(cpu, invalid, pid=pid)[1] & 1 == pid
                    assert cpu.byte(q.CURSOR) == q.OTA + 5
                ack = _uplink(cpu, part, pid=pid)
                assert ack[1] & 1 == pid ^ 1
                radio.append(ack.hex())
                assert _uplink(cpu, part, pid=pid) == ack
                assert cpu.byte(q.CURSOR) == (q.OTA + (index + 1) * 5
                                             if index < len(parts) - 1 else q.READY + len(frame) - 1)
                assert not cpu.u32(EGU)
                assert bytes(cpu.uc.mem_read(n.STAGE, len(staged))) == staged
                assert bytes(cpu.uc.mem_read(n.RADIO_QUEUE, 2)) == b"\1\0"
            assert feature.read() == feature.read() == frame + request[len(frame):]
        cpu.run(n.RADIO_INIT)
        assert cpu.byte(q.CURSOR) == q.CLOSED
    return dict(result="PASS", decoder=decoding, rf_ring_full=True, lost_acks=len(radio),
                first_pid_resync=True, warm_closed=True, native_vectors=True)


def _expected_downlink(report, length):
    raw = report[:6 + length]
    starts = range(0, len(raw), 4)
    return [
        bytes(((((index + 1) << 4) | (13 if start == starts[-1] else 5)) & 0xFF,))
        + raw[start:start + 4].ljust(4, b"\0")
        for index, start in enumerate(starts)
    ]


def _stock_reassembly(stock_mouse, samples):
    from . import mouse_native as m
    from .mouse_checks import FeatureReplay as MouseFeature, receive_rf, replay_layout

    with Arm(stock_mouse, layout=replay_layout()) as cpu:
        feature = MouseFeature(cpu)
        cpu.run(m.QUEUE_REBUILD)
        cpu.uc.mem_write(m.RF_LINK, b"\1\1\1")
        for report, parts in samples:
            receive_rf(cpu, parts)
            end = 6 + report[3]
            assert feature.notified == cpu.byte(m.MAILBOX_BUSY) == 1
            assert bytes(cpu.uc.mem_read(m.MAILBOX, 64)) == (b"\xa0" + report[1:end]).ljust(64, b"\0")
            cpu.uc.mem_write(m.MAILBOX_BUSY, b"\0")
            feature.notified = 0


def _interleaved_feature(feature, report):
    """Complete an original target2 report after a competing native HID SET."""
    cpu, copy = feature.cpu, 0x0E0B2504
    feature.send(report)
    run_until(cpu, n.CONFIG_THREAD, copy)
    assert cpu.byte(n.PENDING) == 1 and not cpu.reg("primask")
    context = cpu.uc.context_save()
    try:
        cpu.uc.mem_write(feature.SOURCE, packet(group=0))
        assert feature._hid(n.HID_SET, feature.SOURCE) == 0
        assert feature.notifications == 0 and feature.read() == report
    finally:
        cpu.uc.context_restore(context)
    cpu.ends.add(n.WORKER_END)
    try:
        cpu.uc.emu_start(copy | 1, cpu.stop, count=20000)
        assert cpu.reg("pc") == n.WORKER_END and not cpu.byte(n.PENDING)
    finally:
        cpu.ends.remove(n.WORKER_END)
    return feature.read(), downlink_fragments(cpu)


def verify_relay(candidate, original, *, metadata, stock_mouse, paired_mouse=None):
    from superlamzu.builds.common import assemble

    from . import receiver_q5 as q
    from .receiver_pair_checks import verify_pair

    entry = metadata["entry"]
    n.guard(original, {n.RELAY_HOOK: q.PATCH_SITES[n.RELAY_HOOK]}, "target2 verification")
    n.guard(candidate, {n.RELAY_HOOK: assemble(f"b.w #{entry:#x}", n.RELAY_HOOK)}, "emitted target2 relay")
    with Arm(candidate, layout=n.replay_layout()) as cpu, Arm(original, layout=n.replay_layout()) as stock:
        for device in (cpu, stock):
            prepare_receive(device)
            assert bytes(device.uc.mem_read(RF_DOWNLINK + 4, 2)) == b"\x19\x19"
        built, factory = FeatureReplay(cpu), FeatureReplay(stock)

        def transfer(feature, report):
            result = feature.exchange(report)
            assert not (feature.cpu.reg("basepri") or feature.cpu.reg("primask"))
            return result, downlink_fragments(feature.cpu)

        reached = []
        for address in (entry, q._RELAY["copy"], n.RADIO_ENQUEUE):
            cpu.add_hook(UC_HOOK_CODE, lambda _uc, pc, *_: reached.append(pc), begin=address, end=address)
        samples = []
        for command in (p.GET, p.SET):
            report = packet(command, p.FPS, size=3, target=2)
            reached.clear()
            for device in (cpu, stock):
                device.uc.mem_write(n.RADIO_STATE + 4, b"\0")
            assert transfer(built, report) == transfer(factory, report) == (b"\xa4" + report[1:], [])
            assert not reached
            for device in (cpu, stock):
                device.uc.mem_write(n.RADIO_STATE + 4, b"\1")
            for size in (0, 1, 59, 255):
                invalid = packet(command, p.FPS, size=size, target=2, pad=b"\xa7" * 56)
                reached.clear()
                assert transfer(built, invalid) == (b"\xa2" + invalid[1:], [])
                assert reached == [entry]
            for size in range(2, 59):
                report = packet(command, p.FPS, size=size, target=2)
                reached.clear()
                result, parts = transfer(built, report)
                assert result == report and parts == _expected_downlink(report, size), size
                assert reached == [entry, q._RELAY["copy"], n.RADIO_ENQUEUE]
                samples.append((report, parts))
            report = packet(command, p.FPS, size=3, target=2)
            assert transfer(factory, report) == (report, _expected_downlink(report, 2))
        dirty = packet(p.SET, p.FPS, size=3, target=2, pad=b"\xa7" * 56)
        assert _interleaved_feature(built, dirty) == (dirty, _expected_downlink(dirty, 3))
        samples.append((dirty, _expected_downlink(dirty, 3)))
        for command, group in ((p.SET, 0), (0x88, p.GROUP)):
            native = packet(command, p.FPS, size=3, target=2, group=group)
            assert transfer(built, native) == transfer(factory, native) == (native, _expected_downlink(native, 2))
        _stock_reassembly(stock_mouse, samples)
        pair = verify_pair(built, stock_mouse, *paired_mouse) if paired_mouse else {}
    return dict(result="PASS", lengths=len(samples) - 1, rejected=8, disconnected=2, native_commands=2,
                interleaves=1, factory_mouse_reassembly=len(samples),
                paired_reads=0, paired_writes=0, paired_lod={"result": "not run"}) | pair


class PongReceiverEndpoint(ReceiverEndpoint):
    _HID_INSTANCE, _SET, _GET = n.HID_INSTANCE, n.HID_SET, n.HID_GET
    _FEATURE, _PENDING = 0x23018000, n.PENDING
    _THREAD, _WAKE, _WAIT = n.CONFIG_THREAD, n.QUEUE_WAKE, n.QUEUE_WAIT

    def __init__(self, image, *, bulk_entry=None):
        self.initialize(image, n.replay_layout(), SPEC, self._THREAD, cold_clear=n.COLD_CLEAR)
        cpu = self.cpu
        cpu.put32(self._HID_INSTANCE, 0x23017500)
        self.notifications = 0
        self.bulk_entry = bulk_entry
        self.bulk_calls = 0
        self.bulk_requests = 0
        if bulk_entry is not None:
            if bulk_entry & 1 or bulk_entry not in image.mem:
                raise ValueError("PONG bulk command entry must be aligned and present in the exported image")

            def bulk_command(_uc, _pc, _size, _user):
                self.bulk_calls += 1

            cpu.add_hook(UC_HOOK_CODE, bulk_command, begin=bulk_entry, end=bulk_entry)
        for entry, delta in ((self._WAKE, 1), (self._WAIT, -1)):
            def service(_uc, _pc, _size, _user, delta=delta):
                assert cpu.reg("r0") == 0x23003F64
                self.notifications += delta
                assert self.notifications in (0, 1)
                cpu.setreg("r0", 0)
                cpu.setreg("pc", cpu.reg("lr"))

            cpu.add_hook(UC_HOOK_CODE, service, begin=entry, end=entry)

    def _hid(self, handler):
        cpu = self.cpu
        cpu.put32(cpu.layout.stack, self._FEATURE)
        return cpu.run(handler, cpu.u32(self._HID_INSTANCE), 3, 0, 64)

    def command(self, report):
        assert len(report) == 64 and not self.reset_requested
        cpu = self.cpu
        bulk_calls = self.bulk_calls
        is_bulk = report[2] == 0 and report[4:6] == bytes((6, 0x7F))
        if is_bulk:
            self.bulk_requests += 1
        cpu.uc.mem_write(self._FEATURE, bytes(report))
        assert self._hid(self._SET) == 0
        assert self.notifications == 1 and cpu.byte(self._PENDING) == 1
        cpu.run(self.usb_entry, count=100_000)
        assert not self.notifications and not cpu.byte(self._PENDING)
        if is_bulk and self.bulk_entry is not None:
            assert self.bulk_calls == bulk_calls + 1, "local group6 did not call the exported bulk handler"
        assert self._hid(self._GET) == 64
        return bytes(cpu.uc.mem_read(self._FEATURE, 64))


def verify_receiver(candidate, *, bulk_entry):
    if not __debug__:
        raise RuntimeError("PONG receiver OTA replay requires Python without -O")
    endpoints = []

    def open_endpoint():
        endpoint = PongReceiverEndpoint(candidate, bulk_entry=bulk_entry)
        endpoints.append(endpoint)
        return endpoint

    result = verify_transport(open_endpoint)
    calls = sum(endpoint.bulk_calls for endpoint in endpoints)
    requests = sum(endpoint.bulk_requests for endpoint in endpoints)
    if calls != requests:
        raise AssertionError(f"exported PONG bulk handler reached {calls}/{requests} commands")
    return dict(result, local_group6_dispatch=True, bulk_handler_calls=calls)
