"""Exercise PONG fast OTA admission and reconnect with scripted HID replies."""

from collections import deque
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zlib import crc32

from superlamzu.host.pong_transport import pkt
from superlamzu.targets import pong_zero
from superlamzu.updates import ota, ota_protocol as wire
from superlamzu.updates.ota_image import TransferImage, writable_app


MODEL = 'PONG_ZERO'
BASE, CAPACITY = writable_app(MODEL)
SMALL, LARGE = 160_000, 166_704
CHANNEL = 78
BINDING = pkt(1, 6, 0, 0x8B, 2)
CAPS = wire.mouse_capabilities(CAPACITY, universal=True)
LEGACY_CAPS = wire.mouse_capabilities(CAPACITY)


def _image(size):
    data = pack('<II', 0x23010000, BASE + 9) + b'\x5a' * (size - 8)
    return TransferImage(MODEL, BASE, data, sha256(data).hexdigest())


def _reply(request, payload):
    header = bytes((0xA1, 0, request[2], len(payload), *request[4:6]))
    return b'\0' + (header + payload).ljust(64, b'\0')


def _receiver(op=wire.CAPABILITIES, *, info=wire.RX_CAPS, result=0):
    request = wire.receiver_request(op)
    payload = pack('<BBBIBBIBBIBB', 0x4B, result, wire.DEPTH, 0, 0, 0, info, 0, 0, 0, 0, op)
    return request, _reply(request, payload)


def _mouse(action, span, info, *, body=b'', lose_reply=False):
    request = wire.mouse_request(2, action, body)
    binding = pack('>BBHH', 2, 1, pong_zero.USB_VID, pong_zero.MOUSE_APP_PID)
    payload = pack('<5BHIIB', 0, wire.OP, action, wire.VERSION, 0,
                   pong_zero.MOUSE_APP_PID, span, info, wire.MARKER)
    response = OSError('lost ARM acknowledgement') if lose_reply else _reply(request, payload)
    return (BINDING, _reply(BINDING, binding)), (request, response)


def _reservation(image):
    return pack('<BII', CHANNEL, len(image.data), crc32(image.data)) + sha256(image.data).digest()


class _PongPeer:
    def __init__(self, *steps):
        self.steps = deque(steps)
        self.closed = False

    def set_report(self, report):
        if not self.steps:
            raise AssertionError(f'unexpected HID request: {report[:12].hex()}')
        expected, self.response = self.steps.popleft()
        if report != expected:
            raise AssertionError(f'HID request {report[:12].hex()} != {expected[:12].hex()}')

    def get_report(self):
        if isinstance(self.response, OSError):
            raise self.response
        return self.response

    def close(self):
        self.closed = True


class PongOtaHostTests(unittest.TestCase):
    def setUp(self):
        no_delay = patch.object(ota.time, 'sleep')
        no_delay.start()
        self.addCleanup(no_delay.stop)

    def test_pong_admits_both_baselines_and_reserves_the_target_span(self):
        for source, target in ((SMALL, LARGE), (LARGE, SMALL), (SMALL, SMALL)):
            with self.subTest(source=source, target=target):
                image = _image(target)
                key = _reservation(image)
                status = _mouse(wire.MOUSE_STATUS, source, CAPS | 8)
                peer = _PongPeer(_receiver(), *status, *status,
                                 *_mouse(wire.ARM, target, crc32(key), body=key))
                endpoint = ota.Endpoint(peer, MODEL, wireless=True)
                running = ota.check_transfer(endpoint, image)
                self.assertEqual(running.span, source)
                ota.arm(endpoint, image, CHANNEL, running=running)
                self.assertFalse(peer.steps)

    def test_legacy_mouse_or_receiver_cannot_write_or_prepare_a_job(self):
        scenarios = {
            'mouse': (_receiver(), *_mouse(wire.MOUSE_STATUS, SMALL, LEGACY_CAPS)),
            'receiver': (_receiver(info=0, result=wire.RX_UNSUPPORTED),),
        }
        for legacy, steps in scenarios.items():
            with (
                self.subTest(legacy=legacy),
                TemporaryDirectory() as directory,
                patch.object(ota, 'device_lock', return_value=nullcontext()),
            ):
                args = SimpleNamespace(job=Path(directory) / 'ota', receiver_serial='pong', channel=CHANNEL)
                peer = _PongPeer(*steps)
                with patch.object(ota, 'open_serial', return_value=peer):
                    with self.assertRaisesRegex(ota.OtaError, 'install over USB'):
                        ota.update(args, _image(SMALL))
                self.assertFalse(args.job.exists())
                self.assertFalse(peer.steps)
                self.assertTrue(peer.closed)

    def test_capability_is_rechecked_before_arm_and_before_retry(self):
        image = _image(LARGE)
        key = _reservation(image)
        current = _mouse(wire.MOUSE_STATUS, SMALL, CAPS)
        dropped = _mouse(wire.MOUSE_STATUS, SMALL, LEGACY_CAPS)
        first_arm = _mouse(wire.ARM, LARGE, crc32(key), body=key, lose_reply=True)
        for attempts in ((), (*current, *first_arm, _receiver())):
            with self.subTest(after_lost_arm=bool(attempts)):
                peer = _PongPeer(_receiver(), *current, *attempts, *dropped)
                endpoint = ota.Endpoint(peer, MODEL, wireless=True)
                running = ota.check_transfer(endpoint, image)
                with self.assertRaisesRegex(ota.OtaError, 'universal.*USB'):
                    ota.arm(endpoint, image, CHANNEL, running=running)
                self.assertFalse(peer.steps)

    def test_reconnect_checks_both_span_and_crc(self):
        checksum = crc32(_image(LARGE).data)
        peers = [_PongPeer(_receiver(wire.STATUS, info=0), *_mouse(wire.RUNNING_CRC, span, crc))
                 for span, crc in ((SMALL, checksum), (LARGE, checksum ^ 1), (LARGE, checksum))]
        with patch.object(ota, 'open_serial', side_effect=peers) as opened:
            running = ota.confirm_reconnect(MODEL, 'pong', LARGE, checksum)
        self.assertEqual((running.span, running.info), (LARGE, checksum))
        self.assertEqual([call.args for call in opened.call_args_list], [(pong_zero.RECEIVER_APP_PID, 'pong')] * 3)
        self.assertTrue(all(peer.closed and not peer.steps for peer in peers))
