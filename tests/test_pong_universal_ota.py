"""Execute both PONG installers up to their reset request, without booting the test APP."""

from pathlib import Path
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
import unittest
from zlib import crc32

from superlamzu.builds import pong_zero, pong_zero_0400
from superlamzu.builds.hexfile import Image
from superlamzu.platforms.emulation import Arm
from superlamzu.pong_v0400 import ota_pair_checks
from superlamzu.updates import ota_protocol as wire, pong_ota_install_checks
from superlamzu.updates.ota_install import COPYING, PENDING
from superlamzu.updates.pong_ota_install_checks import SLOTS


class UniversalPongOtaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.installers = []
        with TemporaryDirectory() as directory:
            for build, replay in ((pong_zero_0400.build_role, ota_pair_checks._MouseReplay),
                                  (pong_zero._build_candidate_role, pong_ota_install_checks._MouseReplay)):
                builder, features, _ = build("mouse")
                candidate = Image(builder.write(Path(directory) / "mouse.hex"))
                cls.installers.append((candidate, replay, builder.image, features["updates"]))

    def transfer(self, installer, sp, reset, size, *, reject_at=None):
        candidate, replay, original, updates = installer
        # Give even invalid vectors matching CRC and SHA, so B3 tests structural validation.
        payload = pack("<II", sp, reset) + bytes(size - 8)
        checksum = crc32(payload)
        with Arm(candidate, layout=replay.layout()) as cpu:
            board = replay(cpu, updates["M-OP24"], original, updates["P-OTA"])
            state = board.get(SLOTS.state, 32)
            board.begin(payload, checksum, wireless=True)
            frames = [*wire.stage_frames(payload, checksum), pack("<BI", wire.BK_INSTALL, checksum)]
            for seq, frame in enumerate(frames):
                op = frame[0]
                if op == wire.BK_INSTALL and reject_at == op:
                    # B3 succeeded. Move Reset just past the image before committing.
                    cpu.put32(SLOTS.secondary + 4, SLOTS.primary + size + 1)
                ack = board.frame(bytes((len(frame) + 1, op, seq)) + frame[1:])
                self.assertEqual(ack[:3], bytes((8, wire.BK_ACK, seq)))
                if op == reject_at:
                    self.assertEqual((ack[3], unpack_from("<I", ack, 5)[0]), (5, 0))
                    break
                self.assertEqual(ack[3], 0x80 if op == wire.BK_INSTALL else 0)
                if op in (wire.BK_VERIFY, wire.BK_INSTALL):
                    self.assertEqual(unpack_from("<I", ack, 5)[0], checksum)
            accepted = reject_at is None
            board.finish(commit_calls=int(accepted), restart=accepted)
            self.assertEqual(board.get(SLOTS.primary, SLOTS.span), board.primary)
            if accepted:
                self.assertEqual(board.get(SLOTS.secondary, size), payload)
                self.assertEqual(board.get(SLOTS.state, 32), pack("<III", 0, PENDING, COPYING) + state[12:])
            else:
                self.assertEqual(board.get(SLOTS.state, 32), state)
                self.assertTrue(all(SLOTS.secondary <= a < a + n <= SLOTS.secondary + size
                                    for a, n in board.writes))

    def test_new_vectors_and_shorter_app_commit_once(self):
        for installer in self.installers:
            for size, sp, entry in ((64, 0x23024580, 0x3F), (16, 0x23030000, 9)):
                with self.subTest(source=installer[2].path.name, size=size):
                    self.transfer(installer, sp, SLOTS.primary + entry, size)

    def test_bad_stack_or_thumb_entry_rejected_at_verify(self):
        sp, reset = 0x23024580, SLOTS.primary + 0x21
        bad_stacks = (0x22FFFFF8, 0x23000000, sp + 4, 0x23030008)
        bad_entries = (reset - 1, SLOTS.primary - 1, SLOTS.primary + 5, SLOTS.primary + 65, SLOTS.secondary + 9)
        for installer in self.installers:
            for stack, entry in ([(s, reset) for s in bad_stacks] + [(sp, r) for r in bad_entries]):
                with self.subTest(source=installer[2].path.name, stack=hex(stack), reset=hex(entry)):
                    self.transfer(installer, stack, entry, 64, reject_at=wire.BK_VERIFY)

    def test_changed_reset_rejected_at_commit(self):
        for installer in self.installers:
            with self.subTest(source=installer[2].path.name):
                self.transfer(installer, 0x23024580, SLOTS.primary + 0x21, 64, reject_at=wire.BK_INSTALL)
