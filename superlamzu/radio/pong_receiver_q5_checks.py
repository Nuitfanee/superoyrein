"""Exercise PONG Q5 through the native receiver decoder and RF PID gate."""

from struct import pack
from zlib import crc32

from superlamzu.targets.pong_zero import MOUSE_APP_PID
from superlamzu.updates import ota_protocol as ota


def _fragments(data):
    return [bytes(((i + 1) << 4 | (13 if start + 5 >= len(data) else 5),)) + data[start:start + 5]
            for i, start in enumerate(range(0, len(data), 5))]


def verify_decoder(exchange, publish, pending_report=lambda request: request):
    # Same transaction geometry as the 22 zero bytes + 17 byte suffix
    # captured after ARM. Both commands use the same SET envelope.
    span, crc = 176416, 0xE60D5ABA
    body = pack("<BII", 78, span, crc) + bytes(range(32))
    arm = ota.mouse_request(2, ota.ARM, body)
    enter = ota.mouse_request(2, ota.ENTER, ota.enter_body(body))

    def reply(request, info):
        return (b"\xa1\x00\x02\x10" + request[4:9] +
                pack("<BBHIIB", ota.VERSION, 0, MOUSE_APP_PID, span, info, ota.MARKER))

    armed, ready = reply(arm, crc32(body)), reply(enter, crc)
    parts = _fragments(ready)
    assert len(parts) == 5
    for missing in range(5):
        assert exchange(arm)[0] == pending_report(arm)
        assert publish(arm, _fragments(armed)) == armed + arm[22:]
        assert exchange(enter)[0] == pending_report(enter)
        assert publish(enter, parts[:missing] + parts[missing + 1:]) == pending_report(enter)
    invalid_cases = (parts[:1] + _fragments(armed)[1:], parts[:1] + parts[2:3] + parts[1:2] + parts[3:],
                     [parts[0][:-1]] + parts[1:], parts[:-1] + [parts[-1][:-1] + b"\x00"],
                     _fragments(ready[:3] + b"\x11" + ready[4:]), _fragments(ready + b"\x5a"))
    for invalid in invalid_cases:
        assert exchange(enter)[0] == pending_report(enter)
        assert publish(enter, invalid) == pending_report(enter)
    assert exchange(enter)[0] == pending_report(enter)
    assert publish(enter, parts[:3]) == pending_report(enter)
    assert exchange(enter)[0] == pending_report(enter)
    assert publish(enter, parts[3:]) == pending_report(enter)
    assert publish(enter, parts[:2] + parts[1:]) == ready + enter[22:]
    assert publish(ready + enter[22:], parts[-1:]) == ready + enter[22:]
    for refusal in (ready[:10] + b"\x03" + ready[11:], b"\xa2" + enter[1:23]):
        assert exchange(enter)[0] == pending_report(enter)
        assert publish(enter, _fragments(refusal)) == refusal + enter[len(refusal):]

    # A full-size target2 reply ends with a four-byte thirteenth fragment.
    request = bytes.fromhex("00 00 02 02 01 96 00 17").ljust(64, b"\0")
    maximum = bytes.fromhex("a1 00 02 3a 01 96 00 17") + bytes(range(56))
    assert exchange(request)[0] == pending_report(request)
    assert publish(request, _fragments(maximum + b"\xff")) == pending_report(request)
    for index in (2, 4, 5):
        mismatched = maximum[:index] + bytes((maximum[index] ^ 0x80,)) + maximum[index + 1:]
        assert exchange(request)[0] == pending_report(request)
        assert publish(request, _fragments(mismatched)) == pending_report(request)
    assert exchange(request)[0] == pending_report(request)
    assert publish(request, _fragments(maximum)) == maximum
    return dict(result="PASS", missing=len(parts), malformed=len(invalid_cases), new_request_reset=True,
                duplicate=True, max_reply=64, refusals=2)


def verify_admission(candidate):
    """Run the op24 IRQ fast path even when every native RX record is occupied."""
    from superlamzu.platforms.emulation import Arm

    from . import pong_receiver_native as native, pong_receiver_q5 as q5
    from .pong_receiver_staging_checks import EGU, ReceiverReplay

    source, output = 0x23018000, 0x23018100
    ram = native.receiver_runtime
    with Arm(candidate, layout=native.replay_layout()) as cpu:
        receiver = ReceiverReplay(cpu)
        cpu.stub(native.WAIT)
        cpu.put32(native.HID_INSTANCE, 0x23017500)
        assert cpu.byte(q5.CURSOR) == q5.CLOSED

        def hid(entry, buffer):
            cpu.put32(cpu.layout.stack, buffer)
            return cpu.run(entry, cpu.u32(native.HID_INSTANCE), 3, 0, 64)

        def read():
            assert hid(native.HID_GET, output) == 64
            return bytes(cpu.uc.mem_read(output, 64))

        cpu.uc.mem_write(native.RX_RING, bytes((native.RX_DEPTH, 0)))
        for action in (ota.MOUSE_STATUS, ota.RUNNING_CRC):
            request = ota.mouse_request(2, action)
            cpu.uc.mem_write(source, request)
            assert hid(native.HID_SET, source) == 0
            cpu.ends.add(native.WORKER_END)
            cpu.run(native.THREAD)
            cpu.ends.remove(native.WORKER_END)
            assert cpu.reg("pc") == native.WORKER_END and not cpu.byte(native.PENDING)
            while not cpu.byte(native.RADIO_QUEUE1 + 1):
                cpu.run(ram(native.ACK_BUILD), output)
                assert cpu.run(ram(native.ACK_RETIRE), 1) == 1
            pending = b"\xa0" + request[1:]
            assert read() == pending and cpu.byte(q5.CURSOR) == q5.OTA
            reply = bytes.fromhex("a1 00 02 10") + request[4:9] + bytes(12) + bytes((ota.MARKER,))
            assert len(reply) == 22
            ring_bytes = 2 + native.RX_DEPTH * native.RX_RECORD_BYTES
            before = bytes(cpu.uc.mem_read(native.RX_RING, ring_bytes))

            def receive(pid, fragment):
                header = pid | (cpu.byte(native.TX_SEQ) << 1)
                ack = receiver.receive(bytes((len(fragment) + 1, header)) + fragment)
                assert bytes(cpu.uc.mem_read(native.RX_RING, ring_bytes)) == before
                assert cpu.u32(EGU) == 0 and ack[1] & 1 == cpu.byte(native.RX_PID)
                return ack[1] & 1

            parts = _fragments(reply)
            pid = cpu.byte(native.RX_PID) ^ 1
            for i, part in enumerate(parts):
                if i == 1:
                    assert receive(pid, bytes((part[0] + 16,)) + part[1:]) == pid
                    assert cpu.byte(q5.CURSOR) == q5.OTA + 5 and read() == pending
                assert receive(pid, part) == (pid ^ 1)
                if i < len(parts) - 1:
                    assert cpu.byte(q5.CURSOR) == q5.OTA + (i + 1) * 5 and read() == pending
                assert receive(pid, part) == (pid ^ 1)
                pid ^= 1
            assert read() == read() == reply + request[22:]
        cpu.run(native.RADIO_INIT)
        assert cpu.byte(q5.CURSOR) == q5.CLOSED
    return dict(result="PASS", rf_ring_full=True, lost_acks=10, warm_closed=True)


def verify_radio(receiver, mouse, original, query, installer, image):
    """Feed native mouse TX into the receiver IRQ and its actual ACK back to the mouse."""
    from hashlib import sha256

    from superlamzu.platforms.emulation import Arm
    from superlamzu.sensors.pong_policy import replay_layout
    from superlamzu.updates.pong_ota_install_checks import CHANNEL, _MouseReplay

    from . import pong_receiver_native as native, pong_receiver_q5 as q5
    from .pong_receiver_staging_checks import EGU, ReceiverReplay

    source, out, ack_buffer = 0x23018000, 0x23018100, 0x23018200
    ram = native.receiver_runtime
    with Arm(receiver, layout=native.replay_layout()) as cpu, Arm(mouse, layout=replay_layout()) as tx:
        rx = ReceiverReplay(cpu)
        board = _MouseReplay(tx, query, original, installer)
        cpu.stub(native.WAIT)
        cpu.put32(native.HID_INSTANCE, 0x23017500)

        def hid(entry, buffer):
            cpu.put32(cpu.layout.stack, buffer)
            return cpu.run(entry, cpu.u32(native.HID_INSTANCE), 3, 0, 64)

        def read():
            assert hid(native.HID_GET, out) == 64
            return bytes(cpu.uc.mem_read(out, 64))

        def pending(request):
            return b"\xa0" + request[1:]

        def begin(request):
            cpu.uc.mem_write(source, request)
            assert hid(native.HID_SET, source) == 0 and cpu.byte(native.PENDING)
            cpu.ends.add(native.WORKER_END)
            try:
                cpu.run(native.THREAD)
                assert cpu.reg("pc") == native.WORKER_END and not cpu.byte(native.PENDING)
            finally:
                cpu.ends.remove(native.WORKER_END)
            parts = []
            while not cpu.byte(native.RADIO_QUEUE1 + 1):
                cpu.run(ram(native.ACK_BUILD), ack_buffer)
                assert cpu.byte(ack_buffer) == 6 and len(parts) < 16
                parts.append(bytes(cpu.uc.mem_read(ack_buffer + 2, 5)))
                assert cpu.run(ram(native.ACK_RETIRE), 1) == 1
            assert parts and read() == pending(request) and cpu.byte(q5.CURSOR) == q5.OTA
            return parts

        def receive(frame):
            ack = rx.receive_irq(frame)
            assert not cpu.u32(EGU) and bytes(cpu.uc.mem_read(native.RX_RING, len(staged))) == staged
            return ack

        body = pack("<BII", CHANNEL, len(image), crc32(image)) + sha256(image).digest()
        # Native RX credits are exhausted. Q5 OTA still admits replies without
        # modifying the pending motion records or notifying their worker.
        staged = bytes((native.RX_DEPTH, 0)) + b"\xa5" * (native.RX_DEPTH * native.RX_RECORD_BYTES)
        cpu.uc.mem_write(native.RX_RING, staged)
        for action in (ota.MOUSE_STATUS, ota.RUNNING_CRC):
            request = ota.mouse_request(2, action)
            downlink = begin(request)
            board.on_frame = receive
            response = board.report(request, downlink=downlink)
            assert read() == response[:22] + request[22:]
            assert ota.mouse_reply(response[6:22], action).result == 0
        for action, args in ((ota.ARM, body), (ota.ENTER, ota.enter_body(body))):
            request = ota.mouse_request(2, action, args)
            downlink = begin(request)
            sent = []

            def on_frame(frame):
                seq, pid = frame[2] >> 4, frame[1] & 1
                if seq != 5 or 5 not in sent:
                    assert read() == pending(request)
                if not sent:
                    # ENTER starts with the opposite one-bit PID. The matching
                    # first fragment must be captured, not mistaken for a duplicate.
                    cpu.uc.mem_write(native.RX_PID, bytes((pid ^ int(action == ota.ENTER),)))
                sent.append(seq)
                if seq == 2 and sent.count(seq) == 1:
                    bad = frame[:2] + bytes((frame[2] + 16,)) + frame[3:]
                    ack = receive(bad)
                    assert ack[1] & 1 == pid and cpu.byte(q5.CURSOR) == q5.OTA + 5
                    return ack
                ack = receive(frame)
                assert ack[1] & 1 != pid
                if seq in (3, 5) and sent.count(seq) == 1:
                    return None  # Lost ACK: the same fragment must not append twice.
                return ack

            board.on_frame = on_frame
            response = board.report(request, downlink=downlink)
            assert sent == [1, 2, 2, 3, 3, 4, 5, 5]
            assert response[0] == 0xA1 and response[10] == 0
            assert read() == read() == response[:22] + request[22:]
        assert board.in_worker and not board.writes and not board.commit_calls
        begin(request)
        cpu.run(native.RADIO_INIT)
        assert cpu.byte(q5.CURSOR) == q5.CLOSED and read() == pending(request)
    return dict(result="PASS", actions=4, busy_stage=True, first_pid_resync=True,
                rejected_then_retried=2, lost_acks=4, warm_reset=True, native_downlink=True)
