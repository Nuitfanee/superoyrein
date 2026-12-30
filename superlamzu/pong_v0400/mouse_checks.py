"""Thumb checks starting at .04.00 native Feature, RF, PAW and profile callbacks."""

from struct import pack
from zlib import crc32

from superlamzu.config import protocol as P
from superlamzu.config.product_version import version_bytes
from superlamzu.inputs.pong_debounce import _reply as _debounce_reply
from superlamzu.platforms.emulation import Arm
from superlamzu.updates import h20_relay_checks, ota_protocol as wire, pong_ota

from . import mouse_native as n, mouse_ota


replay_layout = n.target.mouse_layout
USB_BUFFER, SENSOR_QUEUE, SENSOR_BUFFER = 0x2302A000, 0x2300A708, 0x2302B000
FACTORY_PROFILES, PROFILE_BYTES, PROFILE_DB = 0x0E085B90, 688, n.PROFILES + 7
ACTIVE_PROFILE, LIVE_DB, SCAN_MODE = n.PROFILES + 4, 0x2300A94B, 0x230064B5
SAVE_FLAGS, SAVE_WORK, SAVE_DELAY = 0x23009BE0, 0x23007610, 0x0E07B5CC


def _packet(command, payload, *, length=None, target=0, group=P.GROUP):
    report = bytearray(64)
    report[2:6] = bytes((target, len(payload) if length is None else length, group, command))
    report[6:6 + len(payload)] = bytes(payload)
    return bytes(report)


class FeatureReplay:
    def __init__(self, cpu):
        self.cpu, self.notified, self.locked = cpu, 0, False
        cpu.put32(n.USB_DEVICE, n.USB_DEVICE)
        for entry in (n.CONFIG_NOTIFY, n.CONFIG_NOTIFY_RF):
            cpu.stub(entry, effect=self.notify)
        cpu.stub(n.CONFIG_WAIT, effect=self.wait)
        cpu.stub(n.CONFIG_LOCK, effect=self.lock)
        cpu.stub(n.CONFIG_UNLOCK, effect=self.unlock)

    def notify(self, cpu):
        assert cpu.reg("r0") == n.CONFIG_SIGNAL
        self.notified += 1

    def wait(self, cpu):
        assert cpu.reg("r0") == n.CONFIG_SIGNAL and self.notified == 1
        self.notified = 0

    def lock(self, cpu):
        assert cpu.reg("r0") == n.CONFIG_MUTEX and not self.locked
        self.locked = True

    def unlock(self, cpu):
        assert cpu.reg("r0") == n.CONFIG_MUTEX and self.locked
        self.locked = False

    def _usb(self, callback, count, report_type):
        self.cpu.put32(self.cpu.layout.stack, USB_BUFFER)
        return self.cpu.run(callback, n.USB_DEVICE, report_type, 0, count, count=10000)

    def receive(self, raw, *, count=64, report_type=3):
        self.cpu.uc.mem_write(USB_BUFFER, raw)
        return self._usb(n.USB_SET, count, report_type)

    def consume_report(self, *, stop=n.CONFIG_RELEASED, count=150000):
        self.cpu.ends.add(stop)
        try:
            self.cpu.run(n.CONFIG_WORKER, count=count)
        finally:
            self.cpu.ends.remove(stop)
        assert self.cpu.reg("pc") == stop and not self.notified
        assert self.locked == (stop < n.CONFIG_UNLOCK_SITE)

    def usb_reply(self):
        self.cpu.uc.mem_write(USB_BUFFER, b"\xa5" * 64)
        assert self._usb(n.USB_GET, 64, 3) == 64
        return bytes(self.cpu.uc.mem_read(USB_BUFFER, 64))

    def exchange_raw(self, request, *, count=150000):
        assert self.receive(request) == 0
        assert self.cpu.byte(n.MAILBOX_BUSY) and self.notified == 1
        self.consume_report(count=count)
        assert not self.cpu.byte(n.MAILBOX_BUSY)
        return self.usb_reply()

    def exchange(self, command, payload, **transport):
        return self.exchange_raw(_packet(command, payload, **transport))


def _map(cpu, address, size=4):
    start, end = address & ~0xFFF, (address + size + 0xFFF) & ~0xFFF
    for a, b, _ in sorted(cpu.uc.mem_regions()):
        if b < start or a >= end:
            continue
        if start < a:
            cpu.uc.mem_map(start, a - start)
        start = b + 1
    if start < end:
        cpu.uc.mem_map(start, end - start)


def receive_rf(cpu, fragments, *, second=False):
    """Feed a native RF downlink queue and service its synchronous dequeue path.

    The other consumer is a permanent thread, so `second` exercises both hook
    sites by entering immediately after native dequeue instead.
    """
    if second:
        h20_relay_checks.consume(cpu, n.RELAY, fragments, lambda index: index & 1)
        return
    scratch = 0x23020000
    for index, part in enumerate(fragments):
        cpu.uc.mem_write(scratch, part)
        assert cpu.run(n.RELAY_ENQUEUE, 0, scratch, len(part)) == 1
        assert cpu.run(n.RELAY_CONSUMERS[1]) == 1
        assert bool(cpu.byte(n.MAILBOX_BUSY)) == (index + 1 == len(fragments))


def _usb_expected(request, payload):
    end = 6 + len(payload)
    return b"\xa1" + request[1:3] + bytes((len(payload),)) + request[4:6] + payload + request[end:]


def verify_identity(candidate, original, *, metadata):
    def capture(image):
        with Arm(image, layout=replay_layout()) as cpu:
            board, scheduled = _debounce_board(cpu, original)
            cpu.stub(0x0E07CD0C)  # Native PAW diagnostic service beyond Feature.
            native = (board.exchange(0x08, (1, 13), group=0),
                      board.exchange(0x88, (1, 0), group=0),
                      board.exchange(P.GET, (), length=0))
            assert native[1][6:8] == bytes((1, 13)) and native[2][3] == 10
            assert len(scheduled) == 1
            product_req = _packet(P.GET, (0, P.PRODUCT_VERSION))
            caps_req = _packet(P.GET, (0, P.CAPS))
            return native, board.exchange_raw(product_req), board.exchange_raw(caps_req)

    native, version, caps = capture(candidate)
    stock_native, stock_version, stock_caps = capture(original)
    assert native == stock_native
    assert version != stock_version and caps != stock_caps
    assert version == _usb_expected(_packet(P.GET, (0, P.PRODUCT_VERSION)),
                                    bytes((0, P.PRODUCT_VERSION, *version_bytes('PONG_ZERO'))))
    decoded = P.decode_capabilities(caps[6:6 + caps[3]])
    assert decoded == {
        k: v for k, v in metadata["capabilities"].items() if k != "operation"
    }
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = FeatureReplay(cpu)
        for target in (1, 2, 3):
            assert board.receive(_packet(P.GET, (0, P.CAPS), target=target)) == 0
            assert not (cpu.byte(n.MAILBOX_BUSY) or board.notified)
        assert board.receive(_packet(P.GET, (0, P.CAPS), length=59)) == 0
        assert not (cpu.byte(n.MAILBOX_BUSY) or board.notified)
        assert board.receive(_packet(P.GET, (0, P.CAPS)), count=63) == (-134 & 0xFFFFFFFF)
        for command, selector, payload in ((P.SET, 0, ()), (P.GET, 1, ()), (P.GET, 0, (1,))):
            for op in (P.CAPS, P.PRODUCT_VERSION):
                request = _packet(command, (selector, op, *payload))
                assert board.exchange_raw(request) == b"\xa2" + request[1:]
    return dict(result="PASS", version=list(version_bytes('PONG_ZERO')), capabilities=decoded,
                capability_flags=decoded["flags"],
                native_fallback=True, native_commands=len(native), rejected_routes=5, invalid_commands=6)


def _debounce_board(cpu, original):
    cpu.uc.mem_write(n.PROFILES, original.get(FACTORY_PROFILES, PROFILE_BYTES))
    scheduled = []

    def schedule(c):
        scheduled.append(tuple(c.reg(r) for r in ("r0", "r1", "r2", "r3", "primask", "basepri")))
        return 1

    cpu.stub(SAVE_DELAY, effect=schedule)
    return FeatureReplay(cpu), scheduled


def _debounce_profiles(cpu, original):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

    board, scheduled = _debounce_board(cpu, original)
    expected = bytearray(original.get(FACTORY_PROFILES, PROFILE_BYTES))
    values = ((0, 255, 3, 254), (255, 1, 100, 0), (13, 17, 23, 29))
    for active in range(P.PROFILE_COUNT):
        cpu.uc.mem_write(ACTIVE_PROFILE, bytes((active,)))
        expected[ACTIVE_PROFILE - n.PROFILES] = active
        cpu.run(n.RELOAD_DB)
        for profile, fields in enumerate(values, 1):
            if active == 0:
                assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _debounce_reply(P.GET, profile, P.DB_FACTORY)
            value = bytes((item + active) & 0xFF for item in fields)
            old_live = bytes(cpu.uc.mem_read(LIVE_DB, 6))
            offset = PROFILE_DB - n.PROFILES + (profile - 1) * 224
            expected[offset:offset + 4] = value
            assert board.exchange(P.SET, (profile, P.DEBOUNCE, *value)) == _debounce_reply(P.SET, profile, value)
            assert cpu.uc.mem_read(n.PROFILES, PROFILE_BYTES) == expected
            assert cpu.uc.mem_read(LIVE_DB, 6) == (value + old_live[4:] if profile == active + 1 else old_live)
            assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _debounce_reply(P.GET, profile, value)
    assert scheduled == [(SAVE_WORK - 0xE0, SAVE_WORK, 18750, 0, 0, 0)] * 9
    assert cpu.u32(SAVE_FLAGS) == 4

    cpu.uc.mem_write(ACTIVE_PROFILE, b"\0")
    value = (7, 11, 19, 23)
    for mode in (1, 2, 0):
        cpu.uc.mem_write(SCAN_MODE, bytes((mode,)))
        assert board.exchange(P.SET, (1, P.DEBOUNCE, *value)) == _debounce_reply(P.SET, 1, value)
        assert cpu.uc.mem_read(LIVE_DB, 4) == bytes((0, *value[1:]) if mode else value)
        assert cpu.byte(SCAN_MODE) == mode
        assert board.exchange(P.GET, (1, P.DEBOUNCE)) == _debounce_reply(P.GET, 1, value)

    writes, save_masks = [], []
    cpu.add_hook(UC_HOOK_MEM_WRITE, lambda _uc, _kind, address, size, *_:
                 writes.append((address, size, cpu.reg("primask"))), begin=LIVE_DB, end=LIVE_DB + 5)
    cpu.add_hook(UC_HOOK_CODE, lambda *_: save_masks.append(cpu.reg("primask")),
                 begin=n.SCHEDULE_SAVE, end=n.SCHEDULE_SAVE)
    for primask in (0, 1):
        cpu.setreg("primask", primask)
        assert board.exchange(P.SET, (1, P.DEBOUNCE, *value)) == _debounce_reply(P.SET, 1, value)
        assert cpu.reg("primask") == primask
    assert save_masks == [0, 1]
    assert sorted(writes) == [(address, 1, 1) for address in range(LIVE_DB, LIVE_DB + 6) for _ in range(2)]


def _debounce_admission(cpu, original):
    board, scheduled = _debounce_board(cpu, original)
    cpu.run(n.RELOAD_DB)
    profile, live = cpu.uc.mem_read(n.PROFILES, PROFILE_BYTES), cpu.uc.mem_read(LIVE_DB, 6)
    bad = (
        (P.GET, (0, P.DEBOUNCE)), (P.GET, (4, P.DEBOUNCE)),
        (P.GET, (255, P.DEBOUNCE)), (P.GET, (1, P.DEBOUNCE, 0)),
        (P.SET, (0, P.DEBOUNCE, 1, 2, 3, 4)), (P.SET, (4, P.DEBOUNCE, 1, 2, 3, 4)),
        (P.SET, (1, P.DEBOUNCE, 1, 2, 3)), (P.SET, (1, P.DEBOUNCE, 1, 2, 3, 4, 5)),
    )
    for command, payload in bad:
        request = _packet(command, payload)
        assert board.exchange_raw(request) == b"\xa2" + request[1:]
        assert cpu.uc.mem_read(n.PROFILES, PROFILE_BYTES) == profile
        assert cpu.uc.mem_read(LIVE_DB, 6) == live
    assert not scheduled and not cpu.u32(SAVE_FLAGS)
    return len(bad)


def _debounce_optical(cpu, original, mode):
    board, scheduled = _debounce_board(cpu, original)
    cpu.uc.mem_write(SCAN_MODE, bytes((mode,)))
    pre, post, plock, relock = values = (7, 11, 19, 23)
    assert board.exchange(P.SET, (1, P.DEBOUNCE, *values)) == _debounce_reply(P.SET, 1, values)
    scheduled.clear()
    edge, expire = 0x23000F20, 0x2300104C
    key, descriptor, state = 1, 0x230044B0, 0x2300A839
    queue, events, bitmap = 0x23008284, 0x230082AC, 0x2300A7D8
    cpu.run(0x0E082D4A, queue, events, 10, 7)
    cpu.put32(0x2300824C, descriptor)
    cpu.uc.mem_write(descriptor + 6, bytes((key,)))
    cpu.uc.mem_write(state, b"\1")

    if mode:
        assert cpu.run(edge, key, 0) == 1
    else:
        assert cpu.run(edge, key, 0) == 5
        assert cpu.uc.mem_read(events, 10) == bytes(10) and not cpu.byte(bitmap)
        assert cpu.run(expire, key, 0) == 1
    assert cpu.uc.mem_read(events, 4) == bytes((1, 0, key, 0))
    assert cpu.byte(bitmap) == 1 << key
    assert cpu.run(edge, key, 1) == 3
    assert cpu.run(expire, key, 0) == 3
    assert cpu.run(edge, key, 1) == 4
    assert cpu.uc.mem_read(events + 10, 10) == bytes(10)
    assert cpu.run(expire, key, 1) == 2
    assert cpu.uc.mem_read(events + 10, 4) == bytes((0, 0, key, 0))
    assert not cpu.byte(bitmap)
    assert cpu.run(edge, key, 0) == 3
    assert cpu.run(expire, key, 1) == 4
    phases = (plock, post, relock) if mode else (pre, plock, post, relock)
    assert scheduled == [(0x23006780, 0x230068C0, (31250 * ms + 999) // 1000, 0, 0, 0) for ms in phases]


def _debounce_cold_load(candidate, original):
    values = ((3, 5, 7, 9), (1, 0, 100, 255), (60, 64, 68, 72))
    crc = 0x0E07DD12
    with Arm(candidate, layout=replay_layout()) as cpu:
        board, _ = _debounce_board(cpu, original)
        for profile, fields in enumerate(values, 1):
            assert board.exchange(P.SET, (profile, P.DEBOUNCE, *fields)) == _debounce_reply(P.SET, profile, fields)
        saved = None

        def store(c):
            nonlocal saved
            assert tuple(c.reg(r) for r in ("r0", "r1", "r2", "r3")) == (
                mouse_ota.DEVICE, 0x1A7000, n.PROFILES, PROFILE_BYTES)
            assert (c.reg("primask"), c.reg("basepri")) == (0, 0)
            saved = bytes(c.uc.mem_read(n.PROFILES, PROFILE_BYTES))

        cpu.stub(mouse_ota.DRIVER, effect=store)
        cpu.run(0x0E070BCC)
        assert saved is not None and int.from_bytes(saved[:2], "little") == PROFILE_BYTES
        assert int.from_bytes(saved[0x2A6:0x2A8], "little") == cpu.run(crc, n.PROFILES, 169, 0)
    for corrupt in (False, True):
        with Arm(candidate, layout=replay_layout()) as cpu:
            board, reads = FeatureReplay(cpu), []
            settings = bytearray(80)
            settings[:2] = b"\x50\0"
            cpu.uc.mem_write(0x23006680, bytes(settings))
            settings[0x46:0x48] = cpu.run(crc, 0x23006680, 17, 0).to_bytes(2, "little")
            restored = bytearray(saved)
            if corrupt:
                restored[PROFILE_DB - n.PROFILES] ^= 1
            storage = {0x1A6000: bytes(settings), 0x1A7000: bytes(restored)}

            def load(c):
                assert c.reg("r0") == mouse_ota.DEVICE
                offset = c.reg("r1")
                reads.append(offset)
                data = storage[offset]
                assert c.reg("r3") == len(data)
                c.uc.mem_write(c.reg("r2"), data)

            cpu.stub(0x0E070D2C)
            cpu.stub(0x0E081EC6, effect=load)
            stop = 0x0E070F00
            cpu.ends.add(stop)
            cpu.run(0x0E070E9C, count=100000)
            assert cpu.reg("pc") == stop and reads == [0x1A6000, 0x1A7000]
            for profile, fields in enumerate(values, 1):
                expected = P.DB_FACTORY if corrupt else fields
                cpu.uc.mem_write(ACTIVE_PROFILE, bytes((profile - 1,)))
                cpu.run(n.RELOAD_DB)
                assert cpu.uc.mem_read(LIVE_DB, 4) == bytes(expected)
                assert board.exchange(P.GET, (profile, P.DEBOUNCE)) == _debounce_reply(P.GET, profile, expected)


def verify_debounce(candidate, original):
    with Arm(candidate, layout=replay_layout()) as cpu:
        _debounce_profiles(cpu, original)
    with Arm(candidate, layout=replay_layout()) as cpu:
        invalid = _debounce_admission(cpu, original)
    for mode in (0, 1):
        with Arm(candidate, layout=replay_layout()) as cpu:
            _debounce_optical(cpu, original, mode)
    _debounce_cold_load(candidate, original)
    return dict(result="PASS", profile_pairs=9, speed_click_modes=3, invalid_commands=invalid,
                mask_cases=2, optical_traces=2, cold_loads=2,
                boundary="native USB worker, optical callbacks, and CRC save/load")


def _run_native_dequeue(cpu, *, ready):
    cpu.uc.mem_write(SENSOR_QUEUE, pack("<9I", SENSOR_QUEUE, SENSOR_QUEUE, 12, 10, SENSOR_BUFFER,
                                        SENSOR_BUFFER + 120, SENSOR_BUFFER, SENSOR_BUFFER + 12 * ready,
                                        int(ready)))
    stop = n.SENSOR_RECEIVE_SITE + 4
    cpu.ends.add(stop)
    try:
        return cpu.run(n.SENSOR_RECEIVE_SITE, SENSOR_QUEUE, SENSOR_BUFFER + 0x100, 0, 0)
    finally:
        cpu.ends.remove(stop)


def verify_session(candidate, original, *, metadata, occupied_prefix=0):
    size, pointer, ensure = (metadata[key] for key in ("bytes", "pointer", "ensure"))
    heap, backing, capacity = n.HEAP
    assert 0 < occupied_prefix < size and original.end <= ensure < candidate.end
    with Arm(candidate, layout=replay_layout()) as cpu:
        cpu.uc.mem_write(pointer, b"\xff" * 3)
        cpu.run(n.CLEAR_BSS, count=250000)
        assert not cpu.u32(heap) and cpu.uc.mem_read(pointer, 3) == bytes(3)
        assert _run_native_dequeue(cpu, ready=True) == 0
        assert cpu.uc.mem_read(pointer, 3) == bytes(3)
        assert cpu.run(n.HEAP_INIT) == 0 and cpu.u32(heap) == backing
        assert _run_native_dequeue(cpu, ready=False) != 0
        fill = cpu.run(n.ALLOC, 0x1FB0)
        assert backing < fill < backing + capacity
        assert _run_native_dequeue(cpu, ready=True) == 0
        assert cpu.uc.mem_read(pointer, 3) == bytes(3)
        cpu.run(n.FREE, fill)
        cpu.uc.mem_write(fill, b"\xff" * size)
        cpu.uc.mem_write(pointer - 1, b"\x4d\0\0\xf0\x59")
        assert _run_native_dequeue(cpu, ready=True) == 0
        assert cpu.uc.mem_read(fill, size) == bytes(size)
        expected = b"\x4d" + (fill - 0x23000000 | 0xF00000).to_bytes(3, "little") + b"\x59"
        assert cpu.uc.mem_read(pointer - 1, len(expected)) == expected
        sentinel = b"\xaa" * (size - occupied_prefix)
        cpu.uc.mem_write(fill + occupied_prefix, sentinel)
        cpu.run(n.QUEUE_REBUILD)
        assert _run_native_dequeue(cpu, ready=True) == 0
        assert cpu.uc.mem_read(pointer - 1, len(expected)) == expected
        assert cpu.uc.mem_read(fill + occupied_prefix, len(sentinel)) == sentinel

    raw = candidate.get(ensure, metadata["receive"] - ensure)
    before_publish = ensure + raw.index(bytes.fromhex("eff31085"))  # MRS r5, PRIMASK.
    with Arm(candidate, layout=replay_layout()) as cpu:
        cpu.run(n.HEAP_INIT)
        assert cpu.preempt((ensure, ()), (ensure, ()), before_publish)
        published = cpu.reg("r0")
        assert cpu.u32(pointer - 1) >> 8 == published - 0x23000000
        reclaimed = cpu.run(n.ALLOC, size)
        assert backing < reclaimed < published <= backing + capacity - size
        assert cpu.run(ensure) == published and not cpu.reg("primask") and not cpu.reg("basepri")
    return dict(result="PASS", native_dequeues=5, allocator_races=1, warm_rebuild_preserves_state=True)


def verify_ota(candidate, original, *, metadata):
    query, update = metadata["ota_query"], metadata["ota_update"]
    with Arm(candidate, layout=replay_layout()) as cpu:
        board = FeatureReplay(cpu)
        data = pong_ota.load_standard_app(cpu, original, query)
        cpu.uc.mem_write(n.WIRED, b"\1")
        for action, info in ((wire.MOUSE_STATUS, query["capabilities"]), (wire.RUNNING_CRC, crc32(data))):
            request = wire.mouse_request(0, action)
            expected = _usb_expected(request, pong_ota.query_payload(action, query, info))
            assert board.exchange_raw(request, count=pong_ota.CRC_BUDGET) == expected
        _map(cpu, n.GRTC, 8)
        _map(cpu, n.RADIO, 0x1000)
        _map(cpu, n.TIMER020, 0x1000)
        cpu.uc.mem_write(n.WIRED, b"\0")
        cpu.uc.mem_write(n.RF_LINK, b"\1\1\1")
        relay = h20_relay_checks.verify(
            cpu, n.RELAY, n.MAILBOX, n.MAILBOX_BUSY, len(data),
            lambda delta: cpu.put32(n.GRTC, cpu.u32(n.GRTC) + delta), header=0xA0,
        )
        radio = _check_q5_retry(cpu, update)
    return dict(result="PASS", pid=query["pid"], image_len=len(data), running_crc32=crc32(data),
                capabilities=query["capabilities"], fragment_ingress=relay, native_q5=radio)


def _check_q5_retry(cpu, metadata):
    """Drive stock RADIO state 6 through both PID outcomes and request fast status."""
    from superlamzu.platforms.thumb import absolute_jump

    for site, entry in ((n.Q5_ACK_SITE, metadata["q5"]["ack"]),
                        (n.FAST_STATUS_SITE, metadata["q5"]["fast_guard"])):
        expected = n.OTA_SITES[site]
        assert cpu.image.get(site, len(expected)) == absolute_jump(entry, n.runtime(site), len(expected))
    _map(cpu, 0x53022000, 0x1000)
    cpu.uc.mem_write(n.RX_PIPE, b"\2")
    cpu.put32(n.RADIO + 0xE0C, 1)
    cpu.put32(n.RADIO + 0xE10, 2)
    cpu.put32(n.RADIO + 0x520, 0)
    cpu.uc.mem_write(n.FAST_STATUS_PERIOD, b"\xfa\0")

    def ack(pid):
        cpu.uc.mem_write(n.DMA, bytes((2, pid, 0xA8)))
        cpu.put32(n.RADIO + 0x21C, 1)
        cpu.run(n.RADIO_IRQ)

    for mode in (1, 2):
        cpu.uc.mem_write(n.RF_MODE, bytes((mode,)))
        frozen = bytes((6, 0, 0x15, 1, 2, 3, 4))
        cpu.uc.mem_write(n.FROZEN, frozen)
        cpu.uc.mem_write(n.ACTIVE_KIND, b"\5")
        cpu.uc.mem_write(n.OUTSTANDING, b"\5")
        cpu.uc.mem_write(n.OUTSTANDING - 1, b"\1")
        cpu.uc.mem_write(n.ACK_SEEN, b"\0")
        cpu.uc.mem_write(n.TX_PID, b"\0")
        for state in (4, 6):
            cpu.uc.mem_write(n.RF_STATE, bytes((state,)))
            assert cpu.run(n.runtime(0x0E0894C8), 1) == 1
            assert cpu.uc.mem_read(n.FROZEN, len(frozen)) == frozen and cpu.byte(n.RF_STATE) == state
            assert cpu.byte(n.FAST_STATUS_LATCH) == 1
        for pid in (0, 1):
            ack(pid)
            assert cpu.byte(n.RF_STATE) == (6 if pid == 0 else 8)
            assert cpu.byte(n.TX_PID) == cpu.byte(n.ACK_SEEN) == pid
            assert cpu.byte(n.OUTSTANDING) == (5 if pid == 0 else 0)
        cpu.uc.mem_write(n.RF_STATE, b"\6")
        cpu.uc.mem_write(n.OUTSTANDING, b"\2")
        ack(1)
        assert cpu.byte(n.RF_STATE) == 8 and cpu.byte(n.TX_PID) == 1
    return dict(native_modes=2, same_pid_retained=True, confirmed_retired=True,
                in_flight_short_status_deferred=True, ordinary_ack_unchanged=True)
