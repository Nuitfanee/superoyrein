"""Replay PONG's native Q5 OTA worker and check its APP handoff.

The handoff and running CRC execute in Thumb. The boot copy uses an in-memory
slot model; it does not execute the factory selector or simulate boot hardware.
"""

import struct
from hashlib import sha256
from zlib import crc32

from unicorn import UC_HOOK_CODE, UC_HOOK_INSN_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from superlamzu.platforms.emulation import Arm, load_runtime_copies
from superlamzu.radio import pong_mouse_rf_checks as native_rf
from superlamzu.radio import pong_status_yield as turn
from superlamzu.radio.pong_live_delta import _QueueReplay as RF
from superlamzu.sampling.pong_plock import RF_LINK
from superlamzu.sampling.pong_wired_phase import TRANSPORT, WIRED
from superlamzu.sensors import pong_policy as policy
from superlamzu.targets import pong_zero as target
from superlamzu.updates import h20_relay_checks, ota_length_checks, ota_mouse, ota_protocol as wire, pong_ota
from superlamzu.updates.ota_image import standard_app
from superlamzu.updates.ota_install import (
    COPYING, PENDING, READY, P_MINIMUM, P_NATIVE_DEVICE, P_NATIVE_DRIVER, P_RAM, P_RESET, pong_geometry,
)
from superlamzu.updates.pong_ota_receiver_checks import PongReceiverEndpoint


SLOTS = pong_geometry()
RADIO, CLOCK = 0x5302C000, 0x5F99C770
QUEUE5 = turn.QUEUE_BASE + 5 * turn.QUEUE_STRIDE
RX_PIPE, CHANNEL = 2, 78
RESTART = P_RESET
APP_TAIL_BYTES = target.MOUSE.app_extension[1] - ((target.MOUSE.BASE + target.MOUSE.SPAN + 15) & ~15)
AIRCR = 0xE000ED0C

COPY_PAGE = 0x800


def _model_boot_copy(primary, secondary, state, *, fail_page=None):
    """Exercise the captured PONG slot and state contract in memory."""
    SLOTS.validate()
    if (len(primary), len(secondary), len(state)) != (SLOTS.span, SLOTS.span, 32):
        raise ValueError("PONG boot copy model requires both full slots and the 32-byte state")
    if any(value % COPY_PAGE for value in (SLOTS.primary, SLOTS.secondary, SLOTS.span)):
        raise ValueError("PONG boot copy model requires page-aligned slots")
    flags = struct.unpack_from("<III", state)
    if flags in ((READY, 0, 0), (READY, PENDING, 0)) and fail_page is None:
        return primary, state
    if flags != (0, PENDING, COPYING):
        raise ValueError("unexpected PONG boot copy state")
    if fail_page is not None and (
            not SLOTS.primary <= fail_page < SLOTS.primary + SLOTS.span
            or fail_page % COPY_PAGE):
        raise ValueError("PONG boot copy interruption must name a primary slot page")

    installed = bytearray(primary)
    for offset in range(0, SLOTS.span, COPY_PAGE):
        if SLOTS.primary + offset == fail_page:
            return bytes(installed), state
        boundary = offset + COPY_PAGE
        installed[offset:boundary] = secondary[offset:boundary]
    return bytes(installed), struct.pack("<III", READY, PENDING, 0) + state[12:]


def _map(cpu, address, size):
    start = address & ~4095
    stop = (address + size + 4095) & ~4095
    for begin, end, _ in sorted(cpu.uc.mem_regions()):
        if end < start or begin >= stop:
            continue
        if start < begin:
            cpu.uc.mem_map(start, begin - start)
        start = end + 1
    if start < stop:
        cpu.uc.mem_map(start, stop - start)


def _watch_config(cpu, *stops, released=policy.CONFIG_RELEASED):
    # Keep service stubs at their actual PCs while executing the APP code.
    cpu.uc.hook_del(cpu._hooks.pop(0))
    for address in cpu.stubs.keys() | {released, *stops}:
        cpu.add_hook(UC_HOOK_CODE, cpu._hook, begin=address, end=address)


class _MouseReplay:
    layout = staticmethod(policy.replay_layout)
    feature_type = policy._FeatureReplay
    worker, released = policy.CONFIG_WORKER, policy.CONFIG_RELEASED
    mailbox, mailbox_busy = policy.MAILBOX, policy.MAILBOX_BUSY
    transport, wired, rf_link = TRANSPORT, WIRED, RF_LINK
    native_driver, native_device, restart = P_NATIVE_DRIVER, P_NATIVE_DEVICE, RESTART
    heap_init, session_pointer = target.MOUSE_HEAP_INIT, target.MOUSE_SESSION_POINTER
    rf_state, dma, frozen = RF.RF_STATE, RF.DMA, RF.FROZEN
    active_kind, outstanding, ack_seen = turn.ACTIVE_KIND, turn.OUTSTANDING, turn.ACK_SEEN
    rx_pipe, rx_irq, tx_trigger, tx_irq = native_rf.RX_PIPE, native_rf.RX_IRQ, RF.TX_TRIGGER, RF.TX_IRQ

    def __init__(self, cpu, query, original, installer):
        self.cpu = cpu
        self.install = installer
        self.query = query
        self.on_frame = None
        self._verify_hooks(original)
        assert (installer["base"], installer["staging"], installer["span"],
                installer["native_state"], installer["capacity"]) == (
                    SLOTS.primary, SLOTS.secondary, SLOTS.span,
                    SLOTS.state, SLOTS.prefix)
        assert installer["length_address"] == query["length_address"]
        self.primary = pong_ota.load_standard_app(cpu, original, query).ljust(SLOTS.span, b"\xff")
        for address, data in (
                (SLOTS.primary, self.primary), (SLOTS.secondary, b"\xff" * SLOTS.span),
                (SLOTS.state, struct.pack("<III20s", READY, 0, 0, b"\x5a" * 20))):
            _map(cpu, address, len(data))
            cpu.uc.mem_write(address, data)
        _map(cpu, 0x53020000, 0x10000)
        for address in (CLOCK, AIRCR):
            _map(cpu, address, 4)
        self.writes = []
        self.commit_calls = 0
        self.feature = self.feature_type(cpu)
        _watch_config(cpu, installer["wait_radio"], installer["worker"], released=self.released)
        self.time, self.event, self.reset = 1_000_000, None, None
        self.parked, self.in_worker = False, False
        cpu.add_hook(UC_HOOK_MEM_READ, self._tick, begin=CLOCK, end=CLOCK + 7)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._radio, begin=RADIO, end=RADIO + 0xFFF)
        cpu.add_hook(UC_HOOK_MEM_WRITE, self._reset, begin=AIRCR, end=AIRCR + 3)
        cpu.add_hook(UC_HOOK_CODE, self._write, begin=self.native_driver, end=self.native_driver)
        cpu.add_hook(UC_HOOK_CODE, self._record_commit, begin=installer["commit"], end=installer["commit"])
        assert cpu.run(self.heap_init) == 0
        self._prepare()
        assert not self._session()

    def _verify_hooks(self, original):
        installer = self.install
        policy._verify_hooks(self.cpu.image, original, tuple(
            (installer[f"{site}_site"], installer[name],
             f"bl #{installer[name]:#x}", installer[f"{site}_site"])
            for site, name in (("reply", "queue_reply"), ("resume", "resume"))
        ))

    def _prepare(self):
        native_rf.prepare(self.cpu)

    def _empty(self):
        from superlamzu.radio.pong_status_yield_checks import empty

        return empty(self.cpu)

    def _pick(self):
        self._irq(native_rf.PICKER, self.install["timer_irq"])

    def _owner(self):
        pointer = self.session_pointer
        relative = (self.cpu.u32(pointer - 1) >> 8) & 0xFFFFF
        return 0x23000000 + relative + self.install["owner_offset"] if relative else 0

    def _session(self):
        owner = self._owner()
        return self.cpu.u32(owner) if owner else 0

    def _tick(self, uc, _access, _address, _size, _value, _user):
        uc.mem_write(CLOCK, struct.pack("<Q", self.time))
        self.time += 1
        if self.parked:
            uc.emu_stop()

    def _radio(self, _uc, _access, address, _size, value, _user):
        if self.in_worker and value == 1 and address in (RADIO + 4, RADIO):
            self.event = "rx" if address == RADIO + 4 else "tx"
            self.parked = True

    def _reset(self, uc, _access, _address, _size, value, _user):
        assert value & 0xFFFF0004 == 0x05FA0004
        self.reset = (self.cpu.reg("pc"), value)
        uc.emu_stop()

    def _write(self, _uc, _pc, _size, _user):
        cpu = self.cpu
        device, offset, buffer, length = (cpu.reg(f"r{i}") for i in range(4))
        assert device == self.native_device
        address = 0x0E000000 + offset
        assert address % 16 == length % 16 == 0 and length > 0
        assert length <= 0x800
        assert not cpu.reg("primask") and not cpu.reg("basepri")
        assert (SLOTS.secondary <= address < address + length <= SLOTS.secondary + SLOTS.prefix
                or (address, length) == (SLOTS.state, 16)), (
                    hex(address), hex(length), hex(device), hex(offset), hex(buffer))
        assert buffer % 4 == 0
        self.writes.append((address, length))

    def _wake(self):
        cpu = self.cpu
        if cpu.reg("pc") == self.install["wait_radio"]:
            assert self.get(cpu.reg("pc"), 4) == b"\x20\xbf\x70\x47"
            cpu.uc.emu_start(cpu.reg("lr") | 1, cpu.stop, count=1_000)
            assert cpu.reg("pc") in cpu.ends

    def _record_commit(self, *_):
        self.commit_calls += 1

    def _irq(self, entry, irq):
        cpu = self.cpu
        context = cpu.uc.context_save()
        try:
            cpu.setreg("sp", cpu.layout.stack - 0x8000)
            cpu.setreg("lr", cpu.stop | 1)
            cpu.setreg("ipsr", irq + 16 if irq is not None else 0)
            cpu.setreg("basepri", 0x60)
            cpu.uc.emu_start(entry | 1, cpu.stop, count=100_000)
            assert cpu.reg("pc") == cpu.stop
            return cpu.reg("r0")
        finally:
            cpu.uc.context_restore(context)

    def _receive_ack(self, ack):
        cpu = self.cpu
        retry = cpu.byte(self.outstanding) == 5 and not ((cpu.byte(self.frozen + 1) ^ ack[1]) & 1)
        cpu.uc.mem_write(self.rf_state, b"\x06")
        cpu.uc.mem_write(self.dma, ack)
        cpu.put32(RADIO + 0x21C, 1)
        cpu.put32(RADIO + 0xE0C, 1)
        cpu.put32(RADIO + 0xE10, cpu.byte(self.rx_pipe))
        self._irq(self.rx_irq, self.install["radio_irq"])
        assert cpu.byte(self.rf_state) == (6 if retry else 8)
        if retry:
            assert cpu.byte(self.active_kind) == cpu.byte(self.outstanding) == 5
            assert not cpu.byte(self.ack_seen)
        self._wake()
        if retry:
            assert cpu.reg("pc") != self.install["worker"]

    def _drain(self):
        """Native Q5 selection, serialization and ACK retirement around modeled RF airtime."""
        cpu = self.cpu
        waiting = cpu.reg("pc") == self.install["wait_radio"]
        fragments = []
        for _ in range(32):
            self._pick()
            self.time += 125
            cpu.put32(self.tx_trigger, 1)
            self._irq(self.tx_irq, self.install["timer_irq"])
            frame = self.get(self.dma, cpu.byte(self.dma) + 1)
            assert frame[2] & 15 in (5, 13) and frame[2] >> 4 == len(fragments) + 1
            assert cpu.byte(self.active_kind) == cpu.byte(self.outstanding) == 5
            assert not cpu.byte(self.ack_seen)
            ack = self.on_frame(frame) if self.on_frame else bytes((2, (frame[1] & 1) ^ 1, 0xA8))
            # Even the final TX has already emptied Q5. The waiting thread
            # cannot take the radio until the corresponding RX callback.
            self._wake()
            if waiting and cpu.reg("pc") == self.released:
                assert cpu.u32(self.session) == 0
                return None
            assert cpu.reg("pc") != self.install["worker"]
            if ack is None:
                continue
            self._receive_ack(ack)
            if cpu.byte(self.outstanding) == 5:
                assert cpu.reg("pc") != self.install["worker"]
                continue
            assert cpu.byte(self.ack_seen) == 1
            fragments.append(frame[3:])
            if frame[2] & 15 == 13:
                assert self._empty()
                assert not waiting or cpu.reg("pc") == self.install["worker"]
                return b"".join(fragments)
            assert cpu.reg("pc") != self.install["worker"]
        raise AssertionError("PONG Q5 response exceeded the replay slot budget")

    def _receive_rf(self, report, downlink=None):
        expected = h20_relay_checks.fragments(report)
        parts = expected if downlink is None else list(downlink)
        assert parts == expected
        for part in parts:
            native_rf.consume(self.cpu, part)
        assert self.feature.notified == 1

    def _request(self, packet, *, downlink=None):
        assert len(packet) == 64 and packet[2] == 2 and not self.in_worker
        cpu = self.cpu
        cpu.uc.mem_write(self.transport, b"\1")
        cpu.uc.mem_write(self.wired, b"\0")
        cpu.uc.mem_write(self.rf_link, b"\1\1\1")
        cpu.put32(RADIO + 0xE20, 6)
        cpu.put32(RADIO + 0xE3C, RX_PIPE)
        cpu.put32(RADIO + 0xE40, 1 << RX_PIPE)
        self._receive_rf(packet, downlink)
        stops = (self.install["wait_radio"], self.install["worker"], self.released)
        cpu.ends.update(stops)
        try:
            cpu.run(self.worker, count=9_000_000)
        finally:
            cpu.ends.difference_update(stops)
        assert cpu.reg("pc") in stops
        assert not self.feature.locked and not self.feature.notified and not cpu.byte(self.mailbox_busy)
        self.session = self._session()

    def report(self, packet, *, downlink=None):
        """Pass a relayed configuration request through the PONG RF queue and worker."""
        self._request(packet, downlink=downlink)
        cpu = self.cpu
        entry = self.install["worker"]
        stops = (self.install["wait_radio"], entry, self.released)
        if self._empty():
            assert cpu.reg("pc") == self.released
            return None
        cpu.ends.update(stops)
        try:
            response = self._drain()
        finally:
            cpu.ends.difference_update(stops)
        if response is None:
            return None
        assert response == self.get(self.mailbox, 6 + response[3])
        if cpu.reg("pc") == entry:
            assert packet[7:9] == bytes((wire.OP, wire.ENTER))
            assert self.session and cpu.u32(self.session) == ota_mouse.PENDING
            assert cpu.reg("r0") == self.install["config"] and cpu.reg("r1") == self.session
            self._take()
        return response.ljust(64, b"\0")

    def _take(self):
        cpu = self.cpu
        self.in_worker = True

        def wake(uc, _user):
            if self.get(cpu.reg("pc") - 2, 2) != b"\x20\xbf":
                return False
            self.time += 999
            return True

        started = cpu.u32(self.session + 4)
        delay = max(60_000, (self.time - started) & 0xFFFFFFFF)
        hook = cpu.uc.hook_add(UC_HOOK_INSN_INVALID, wake)
        try:
            self._resume()
        finally:
            cpu.uc.hook_del(hook)
        assert self.event == "rx" and delay <= (self.time - started) & 0xFFFFFFFF <= delay + 1_100
        assert cpu.u32(RADIO + 0x708) == CHANNEL
        assert cpu.byte(self.rf_link) == 0 and cpu.u32(RADIO + 0xE3C) == RX_PIPE

    def begin(self, image, checksum, *, wireless=False, wrong_digest=False):
        cpu = self.cpu
        arguments = struct.pack("<BII", CHANNEL, len(image), checksum)
        body = arguments + sha256(image).digest()
        if wrong_digest:
            body = body[:-1] + bytes([body[-1] ^ 1])
        arm = wire.mouse_request(2 if wireless else 0, wire.ARM, body)
        if wireless:
            response = self.report(arm)
        else:
            cpu.uc.mem_write(self.wired, b"\1")
            cpu.uc.mem_write(self.transport, b"\0")
            assert self.feature.receive(arm) == 0 and self.feature.notified == 1
            self.feature.consume_report()
            response = self.feature.usb_reply()
        assert response[0] == 0xA1 and not self.writes
        prepared = wire.mouse_reply(response[6:6 + response[3]], wire.ARM)
        assert (prepared.result, prepared.span, prepared.info) == (0, len(image), crc32(body))
        self.session = self._session()
        assert self.session and cpu.u32(self.session) == ota_mouse.ARMED
        response = self.report(wire.mouse_request(2, wire.ENTER, wire.enter_body(body)))
        assert response[0] == 0xA1
        ready = wire.mouse_reply(response[6:6 + response[3]], wire.ENTER)
        assert (ready.result, ready.pid, ready.span, ready.info) == (
            0, target.MOUSE_APP_PID, len(image), checksum)
        assert not self.writes

    def _resume(self):
        self.parked, self.event = False, None
        cpu = self.cpu
        cpu.uc.emu_start(cpu.reg("pc") | 1, cpu.stop, count=20_000_000)
        assert self.parked or self.reset, hex(cpu.reg("pc"))

    def frame(self, packet):
        cpu = self.cpu
        assert self.event == "rx" and self.parked
        cpu.uc.mem_write(cpu.u32(RADIO + 0xED0), packet)
        cpu.put32(RADIO + 0xE0C, 1)
        cpu.put32(RADIO + 0xE10, RX_PIPE)
        cpu.put32(RADIO + 0x220, 1)
        self._resume()
        assert self.event == "tx", self.event
        ack = self.get(cpu.u32(RADIO + 0xED0), 9)
        cpu.put32(RADIO + 0x220, 1)
        self._resume()
        assert self.event == "rx"
        return ack

    def finish(self, *, commit_calls=1, restart=True):
        self.time += 100_000
        self._resume()
        assert self.reset
        if restart:
            assert self.restart <= self.reset[0] < self.restart + 28
        else:
            assert self.reset[1] & 0xFFFF0004 == 0x05FA0004
        assert self.commit_calls == commit_calls

    def get(self, address, size):
        return bytes(self.cpu.uc.mem_read(address, size))


def verify_handoff(mouse, original, query, installer):
    body = struct.pack("<BII", CHANNEL, query["image_len"], 0x12345678) + bytes(range(32))
    arm = wire.mouse_request(2, wire.ARM, body)
    enter = wire.mouse_request(2, wire.ENTER, wire.enter_body(body))
    with Arm(mouse, layout=policy.replay_layout()) as cpu:
        board = _MouseReplay(cpu, query, original, installer)

        def advance(us):
            board.time += us

        def replay(cpu, part):
            if len(part) == 5:
                native_rf.consume(cpu, part)
            else:
                native_rf.consume_record(cpu, part)

        relay = h20_relay_checks.verify(cpu, target.MOUSE_RELAY, policy.MAILBOX, policy.MAILBOX_BUSY,
                                        query["image_len"], advance, header=0xa0, receive=replay)
    with Arm(mouse, layout=policy.replay_layout()) as cpu:
        board = _MouseReplay(cpu, query, original, installer)
        assert board.report(arm)[10] == 0
        idle = board.get(QUEUE5, 4)
        for bad in (b"\0\x17\x18\x0c", b"\0\0\x14\x0c", b"\0\0\x18\0", b"\0\x18\x18\x0c"):
            cpu.uc.mem_write(QUEUE5, bad)
            before = board.get(QUEUE5, turn.QUEUE_STRIDE)
            board._request(enter)
            assert cpu.reg("pc") == policy.CONFIG_RELEASED and not cpu.u32(board.session)
            assert board.get(QUEUE5, turn.QUEUE_STRIDE) == before
            cpu.uc.mem_write(QUEUE5, idle)
            assert board.report(arm)[10] == 0
            idle = board.get(QUEUE5, 4)
        board._request(enter)
        assert cpu.reg("pc") == installer["wait_radio"] and cpu.u32(board.session) == ota_mouse.PENDING
        before = board.get(policy.MAILBOX, 64)
        report = wire.mouse_request(2, wire.MOUSE_STATUS)
        for part in h20_relay_checks.fragments(report):
            native_rf.consume(cpu, part, execute=lambda address: board._irq(
                address, installer["radio_irq"] if address == native_rf.RX_IRQ else None))
        assert not cpu.byte(policy.MAILBOX_BUSY) and not board.feature.notified
        assert before == board.get(policy.MAILBOX, 64)
        board.time += installer["handoff_timeout_us"]
        cpu.ends.add(policy.CONFIG_RELEASED)
        board._wake()
        assert cpu.reg("pc") == policy.CONFIG_RELEASED and not cpu.u32(board.session)
        assert not board.writes and not board.commit_calls and not board.in_worker
    return dict(result="PASS", native_relay=relay, queue_refused=4, mailbox_locked=True, timeout_idle=True)


def _q5_retries(mouse, original, query, installer, image, board_type=_MouseReplay):
    with Arm(mouse, layout=board_type.layout()) as cpu:
        board = board_type(cpu, query, original, installer)
        sent = []

        def busy_then_accept(frame):
            # Retry count and downlink sequence can change, but TX PID,
            # fragment number, length and payload must remain frozen.
            pid = frame[1] & 1
            retry = len(sent) & 1
            if retry:
                assert frame[0] == sent[-1][0] and frame[2:] == sent[-1][2:]
                assert pid == sent[-1][1] & 1
            sent.append(frame)
            return bytes((2, pid ^ retry, 0xA8))

        board.on_frame = busy_then_accept
        board.begin(image, crc32(image), wireless=True)
        assert [frame[2] >> 4 for frame in sent] == [1, 1, 2, 2, 3, 3, 4, 4, 5, 5] * 2
        assert board.in_worker and not board.writes and not board.commit_calls
        return len(sent) // 2


def verify_install(receiver, mouse, original, query, installer, update, *,
                   board_type=_MouseReplay, receiver_type=PongReceiverEndpoint, verify_radio=None):
    """Replay PONG's native queue and geometry through the shared H20 installer."""
    if verify_radio is None:
        from superlamzu.radio.pong_receiver_q5_checks import verify_radio

    if not __debug__:
        raise RuntimeError("PONG OTA replay requires Python without -O")
    image = standard_app(SLOTS.primary, original.end, SLOTS.primary + query["image_len"], update.mem)
    q5_retries = _q5_retries(mouse, original, query, installer, image, board_type)
    q5_pair = verify_radio(receiver, mouse, original, query, installer, image)
    longer = ota_length_checks.extended_app(image, SLOTS.primary, query["length_address"], SLOTS.prefix)
    size = len(image)
    with Arm(mouse, layout=board_type.layout()) as cpu:
        board = board_type(cpu, query, original, installer)
        variable = ota_length_checks.verify_bounds(
            board.report, target.MOUSE_APP_PID, size,
            P_MINIMUM, SLOTS.prefix, universal=True)
        assert not board.writes
    for case, initial, payload in (("long_to_short", longer, image), ("short_to_long", image, longer),
                                   ("equal", None, image)):
        result, status = _transfer(receiver, mouse, original, query, installer, update, initial, payload,
                                   wireless=case != "long_to_short", board_type=board_type,
                                   receiver_type=receiver_type)
        variable[case] = ota_length_checks.installed_case(
            len(initial) if initial else size, payload, status, result["install_ack"])
    errors = {case: _transfer(receiver, mouse, original, query, installer, update, None, image,
                              fault=case, board_type=board_type, receiver_type=receiver_type)
              for case in ("crc", "digest", "after_verify", "invalid_vectors")}
    return dict(result, variable_length=variable,
                rejected=errors, integrity_rejections=len(errors),
                usb_arm=True, paired_arm=True, q5_pid_retries=q5_retries, q5_pair=q5_pair)


def _transfer(receiver, mouse, original, query, installer, update, initial, image, *,
              fault=None, wireless=True, board_type=_MouseReplay, receiver_type=PongReceiverEndpoint):
    expected_crc = crc32(image)

    def push(rx, op, body=b""):
        request = wire.receiver_request(op, body)
        raw = rx.command(request)
        assert raw[0] == 0xA1
        return wire.receiver_reply(raw[6:6 + raw[3]], op)

    with Arm(mouse, layout=board_type.layout()) as cpu, receiver_type(receiver) as rx:
        board = board_type(cpu, query, original, installer)
        if initial is not None:
            board.primary = initial.ljust(SLOTS.span, b"\xff")
            cpu.uc.mem_write(SLOTS.primary, board.primary)
            response = board.report(wire.mouse_request(2, wire.RUNNING_CRC))
            running = wire.mouse_reply(response[6:6 + response[3]], wire.RUNNING_CRC)
            assert (running.result, running.span, running.info) == (0, len(initial), crc32(initial))
        else:
            # A wired install updates just the APP. Neither slot tail need be erased.
            board.primary = board.primary[:SLOTS.prefix].ljust(SLOTS.span, b"\x35")
            cpu.uc.mem_write(SLOTS.primary, board.primary)
            cpu.uc.mem_write(SLOTS.secondary, b"\xa6" * SLOTS.span)
        tail = board.get(SLOTS.secondary + len(image), SLOTS.span - len(image))
        board.begin(image, expected_crc, wireless=wireless, wrong_digest=fault == "digest")
        assert push(rx, wire.START, bytes((CHANNEL,))).on
        index = 0

        def exchange(frame, *, status=0, retry=False, install=False):
            nonlocal index
            mode = wire.PUT if install else wire.PUT_INDEXED
            body = frame if install else struct.pack("<I", index) + frame
            accepted = push(rx, mode, body)
            assert (accepted.result, accepted.accepted) == (0, index + 1)
            packet = rx.packet()
            assert packet == bytes((len(frame) + 1, frame[0], index & 255)) + frame[1:]
            rx.tx_complete()
            ack = board.frame(packet)
            assert ack[:4] == bytes((8, wire.BK_ACK, index & 255, status))
            if retry:
                writes = len(board.writes)
                rx.advance(wire.TIMEOUT_US + rx.slot_us)
                board.time += wire.TIMEOUT_US + rx.slot_us
                assert rx.packet() == packet
                rx.tx_complete()
                assert board.frame(packet) == ack and len(board.writes) == writes
            rx.ack(ack)
            observed = push(rx, wire.STATUS)
            assert observed.acked == index + 1
            index += 1
            return observed

        for frame in wire.stage_frames(image, expected_crc):
            if frame[0] == wire.BK_VERIFY:
                break
            exchange(frame, retry=index == 7)
        staging = SLOTS.secondary
        assert board.get(staging, len(image)) == image
        assert board.get(SLOTS.primary, SLOTS.span) == board.primary
        assert board.get(staging + len(image), len(tail)) == tail
        assert all(staging <= start < start + count <= staging + len(image)
                   for start, count in board.writes)

        if fault:
            install = fault == "after_verify"
            if install:
                exchange(bytes((wire.BK_VERIFY,)))
            if fault == "invalid_vectors":
                cpu.put32(staging, P_RAM[1] + 8)
            elif fault != "digest":
                cpu.uc.mem_write(staging + 0x100, bytes((image[0x100] ^ 0x80,)))
            frame = struct.pack("<BI", wire.BK_INSTALL, expected_crc) if install else bytes([wire.BK_VERIFY])
            error = {"digest": 8, "invalid_vectors": 5}.get(fault, 4)
            observed = exchange(frame, status=error, retry=True, install=install)
            assert observed.status == error and observed.on
            assert observed.info == (0 if error == 5 else crc32(board.get(staging, len(image))))
            board.finish(commit_calls=0, restart=False)
            assert board.get(SLOTS.primary, SLOTS.span) == board.primary
            unchanged = _model_boot_copy(board.primary, board.get(staging, SLOTS.span),
                                         board.get(SLOTS.state, 32))
            assert unchanged == (board.primary, struct.pack("<III20s", READY, 0, 0, b"\x5a" * 20))
            return dict(status=error, commits=0, repeated_ack=True)

        exchange(bytes((wire.BK_VERIFY,)))

        confirmation = exchange(bytes((wire.BK_INSTALL,)) + struct.pack("<I", expected_crc),
                                install=True, status=0x80, retry=True)
        assert confirmation.info == expected_crc and confirmation.resent == 2
        assert board.commit_calls == 1
        primary = board.get(SLOTS.primary, SLOTS.span)
        secondary = board.get(SLOTS.secondary, SLOTS.span)
        state = board.get(SLOTS.state, 32)
        assert primary == board.primary and secondary == image + tail
        assert state == struct.pack("<III20s", 0, PENDING, COPYING, b"\x5a" * 20)
        writes = len(board.writes)
        board.finish()

    interrupted, pending = _model_boot_copy(primary, secondary, state, fail_page=SLOTS.primary + COPY_PAGE)
    assert interrupted == secondary[:COPY_PAGE] + primary[COPY_PAGE:] and pending == state
    installed, flags = _model_boot_copy(interrupted, secondary, pending)
    assert installed == secondary and flags == struct.pack("<III20s", READY, PENDING, 0, b"\x5a" * 20)
    with Arm(mouse, layout=board_type.layout()) as running:
        _map(running, SLOTS.primary, len(installed))
        running.uc.mem_write(SLOTS.primary, installed)
        load_runtime_copies(running.uc, update, running.layout)
        running.uc.mem_write(board_type.wired, b"\1")
        feature = board_type.feature_type(running)
        _watch_config(running, released=board_type.released)
        request = wire.mouse_request(0, wire.RUNNING_CRC)
        assert feature.receive(request) == 0
        feature.consume_report(count=pong_ota.CRC_BUDGET)
        response = feature.usb_reply()
        assert response[0] == 0xA1
        status = wire.mouse_reply(response[6:6 + response[3]], wire.RUNNING_CRC)
        assert (status.pid, status.span, status.info) == (target.MOUSE_APP_PID, len(image), expected_crc)
    return dict(result="PASS", frames=index, native_mram_writes=writes, retries=confirmation.resent,
                installed_crc32=expected_crc, copy_retry=1, rf_enter=True, install_ack=True,
                native_queue5=True, native_reset=True, boot_copy="offline-model",
                geometry=dict(primary=SLOTS.primary, secondary=SLOTS.secondary,
                              span=SLOTS.span, state=SLOTS.state, prefix=SLOTS.prefix)), status
