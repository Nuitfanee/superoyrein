"""Replay .04.00 preflight, radio handoff and staged APP installs."""

from hashlib import sha256
from struct import pack
from zlib import crc32

from superlamzu.builds.common import assemble
from superlamzu.platforms.emulation import Arm
from superlamzu.updates import h20_relay_checks, ota_mouse, ota_protocol as wire
from superlamzu.updates import pong_ota_install_checks as install_checks

from . import mouse_checks, mouse_native as n, mouse_ota


class _MouseReplay(install_checks._MouseReplay):
    layout = staticmethod(mouse_checks.replay_layout)
    feature_type = mouse_checks.FeatureReplay
    worker, released = n.CONFIG_WORKER, n.CONFIG_RELEASED
    mailbox, mailbox_busy = n.MAILBOX, n.MAILBOX_BUSY
    transport, wired, rf_link = n.TRANSPORT, n.WIRED, n.RF_LINK
    native_driver, native_device, restart = mouse_ota.DRIVER, mouse_ota.DEVICE, mouse_ota.RESTART
    heap_init, session_pointer = n.HEAP_INIT, n.SESSION_POINTER
    rf_state, dma, frozen = n.RF_STATE, n.DMA, n.FROZEN
    active_kind, outstanding, ack_seen = n.ACTIVE_KIND, n.OUTSTANDING, n.ACK_SEEN
    rx_pipe, rx_irq, tx_trigger, tx_irq = n.RX_PIPE, n.RADIO_IRQ, n.TX_TRIGGER, n.TX_IRQ

    def _verify_hooks(self, original):
        for site, name in ((n.CONFIG_REPLY_SITE, "queue_reply"), (n.CONFIG_UNLOCK_SITE, "resume")):
            entry = self.install[name]
            assert original.get(site, 4) == n.OTA_SITES[site]
            assert self.cpu.image.get(site, 4) == assemble(f"bl #{entry:#x}", site)
            assert original.end <= entry < self.cpu.image.end

    def _prepare(self):
        cpu = self.cpu
        cpu.run(n.QUEUE_REBUILD)
        cpu.uc.mem_write(n.RF_LINK, b"\1\1\1")
        cpu.uc.mem_write(n.RX_PIPE, b"\2")
        cpu.uc.mem_write(n.RATE_REQUEST, b"\x80")
        cpu.run(n.RATE_SETUP)
        cpu.uc.mem_write(n.RF_STATE, b"\4")
        cpu.run(n.RATE_RESTORE)
        cpu.uc.mem_write(n.RF_STATE, b"\x08")

    def _empty(self):
        return bool(self.cpu.byte(n.QUEUE5 + 1))

    def _pick(self):
        # Native scan of queues 3..6, called by the stock timer-restore path.
        self._irq(n.runtime(0x0E088B40), self.install["timer_irq"])

    def _receive_rf(self, report, downlink=None):
        parts = h20_relay_checks.fragments(report)
        if downlink is not None:
            assert downlink == parts
            parts = downlink
        mouse_checks.receive_rf(self.cpu, parts)
        assert self.feature.notified == 1


def _handoff(mouse, original, query, installer):
    body = pack("<BII", install_checks.CHANNEL, query["image_len"], 0x12345678) + bytes(range(32))
    arm = wire.mouse_request(2, wire.ARM, body)
    enter = wire.mouse_request(2, wire.ENTER, wire.enter_body(body))
    with Arm(mouse, layout=_MouseReplay.layout()) as cpu:
        board = _MouseReplay(cpu, query, original, installer)
        refused = (
            b"\x01\x00\x00\x00\x18\x0c",  # Full.
            b"\x00\x00\x00\x01\x18\x0c",  # One free record, fewer than required.
            b"\x00\x01\x18\x00\x18\x0c",  # Write cursor outside the ring.
            b"\x00\x01\x00\x18\x18\x0c",  # Read cursor outside the ring.
            b"\x00\x01\x00\x00\x17\x0c",  # Wrong capacity.
            b"\x00\x01\x00\x00\x18\x0b",  # Wrong record width.
        )
        for bad in refused:
            assert board.report(arm)[10] == 0
            idle = board.get(n.QUEUE5, 6)
            cpu.uc.mem_write(n.QUEUE5, bad)
            before = board.get(n.QUEUE5, n.QUEUE_STRIDE)
            board._request(enter)
            assert cpu.reg("pc") == n.CONFIG_RELEASED and not cpu.u32(board.session)
            assert board.get(n.QUEUE5, n.QUEUE_STRIDE) == before
            cpu.uc.mem_write(n.QUEUE5, idle)
        assert board.report(arm)[10] == 0
        board._request(enter)
        assert cpu.reg("pc") == installer["wait_radio"] and cpu.u32(board.session) == ota_mouse.PENDING
        before = board.get(n.MAILBOX, 64)
        # The config mutex is free; the pending OTA owner still protects its reply.
        parts = h20_relay_checks.fragments(wire.mouse_request(2, wire.MOUSE_STATUS))
        h20_relay_checks.consume(cpu, n.RELAY, parts, lambda i: i & 1)
        assert not cpu.byte(n.MAILBOX_BUSY) and not board.feature.notified
        assert before == board.get(n.MAILBOX, 64)
        board.time += installer["handoff_timeout_us"]
        cpu.ends.add(n.CONFIG_RELEASED)
        board._wake()
        assert cpu.reg("pc") == n.CONFIG_RELEASED and not cpu.u32(board.session)
        assert not board.writes and not board.commit_calls and not board.in_worker
    return dict(result="PASS", queue_refused=len(refused), mailbox_locked=True, timeout_idle=True)


def _verify_radio(receiver, mouse, original, query, installer, image):
    """Run Q5 reply fragments through the real CPURAD IRQ and native HID callbacks."""
    from . import receiver_checks, receiver_native as rx, receiver_q5

    with Arm(receiver, layout=rx.replay_layout()) as cpu, Arm(mouse, layout=_MouseReplay.layout()) as tx:
        receiver_checks.prepare_receive(cpu)
        feature = receiver_checks.FeatureReplay(cpu)
        board = _MouseReplay(tx, query, original, installer)
        staged = b"\x08" + b"\xa5" * 24
        cpu.uc.mem_write(rx.STAGE, staged)
        cpu.uc.mem_write(rx.RADIO_QUEUE, b"\1")

        def begin(request):
            pending = request
            assert feature.exchange(request) == pending
            parts = receiver_checks.downlink_fragments(cpu)
            assert parts and feature.read() == pending and cpu.byte(receiver_q5.CURSOR) == receiver_q5.OTA
            return parts, pending

        def receive(frame):
            ack = receiver_checks.receive_irq(cpu, frame, service_egu=False)
            assert not cpu.u32(receiver_checks.EGU)
            assert cpu.byte(rx.RADIO_QUEUE) == 1
            assert bytes(cpu.uc.mem_read(rx.STAGE, len(staged))) == staged
            return ack

        body = pack("<BII", install_checks.CHANNEL, len(image), crc32(image)) + sha256(image).digest()
        for action in (wire.MOUSE_STATUS, wire.RUNNING_CRC, wire.ARM, wire.ENTER):
            args = {wire.ARM: body, wire.ENTER: wire.enter_body(body)}.get(action, b"")
            request = wire.mouse_request(2, action, args)
            parts, pending = begin(request)
            sent = []

            def on_frame(frame):
                seq, pid = frame[2] >> 4, frame[1] & 1
                if seq != 5 or seq not in sent:
                    assert feature.read() == pending
                if not sent:
                    cpu.uc.mem_write(rx.RX_PID, bytes((pid ^ int(action == wire.ENTER),)))
                sent.append(seq)
                if action in (wire.ARM, wire.ENTER) and seq == 2 and sent.count(seq) == 1:
                    bad = frame[:2] + bytes((frame[2] + 16,)) + frame[3:]
                    ack = receive(bad)
                    assert ack[1] & 1 == pid and cpu.byte(receiver_q5.CURSOR) == receiver_q5.OTA + 5
                    return ack
                ack = receive(frame)
                assert ack[1] & 1 != pid
                if action in (wire.ARM, wire.ENTER) and seq in (3, 5) and sent.count(seq) == 1:
                    return None
                return ack

            board.on_frame = on_frame
            reply = board.report(request, downlink=parts)
            expected = [1, 2, 2, 3, 3, 4, 5, 5] if action in (wire.ARM, wire.ENTER) else [1, 2, 3, 4, 5]
            assert sent == expected and reply[0] == 0xA1
            assert feature.read() == feature.read() == reply[:22] + request[22:]
            assert wire.mouse_reply(reply[6:22], action).result == 0
        assert board.in_worker and not board.writes and not board.commit_calls
        _, pending = begin(request)
        cpu.run(rx.RADIO_INIT)
        assert cpu.byte(receiver_q5.CURSOR) == receiver_q5.CLOSED and feature.read() == pending
    return dict(result="PASS", actions=4, busy_stage=True, first_pid_resync=True,
                rejected_then_retried=2, lost_acks=4, warm_reset=True, native_downlink_queue=True)


def verify_install(receiver, mouse, original, query, installer, update):
    from .receiver_checks import PongReceiverEndpoint

    handoff = _handoff(mouse, original, query, installer)
    result = install_checks.verify_install(
        receiver, mouse, original, query, installer, update, board_type=_MouseReplay,
        receiver_type=PongReceiverEndpoint, verify_radio=_verify_radio,
    )
    return dict(result, handoff=handoff)
