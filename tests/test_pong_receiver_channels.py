"""Execute the exact exported PONG native generator with a private selection."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import Builder, _build_candidate_role
from superlamzu.config import protocol as p
from superlamzu.platforms.emulation import Arm
from superlamzu.radio import pong_receiver_channels as c, pong_receiver_native as native
from superlamzu.radio import pong_receiver_version as version
from superlamzu.radio.pong_receiver_queue_checks import verify_radio_ownership
from superlamzu.targets.pong_zero import MOUSE, RECEIVER_CPURAD
from superlamzu.updates.pong_ota_receiver import SPEC as OTA

from test_pong_builder import simulated_tail_builder


class PongReceiverChannelsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        role = RECEIVER_CPURAD.role
        b = simulated_tail_builder(role, size=0x1000)
        with TemporaryDirectory() as tmp:
            cls.metadata = c.install(b)
            cls.candidate, cls.original = Image(b.write(Path(tmp) / "pong-cpurad-channels.hex")), b.image
        assert cls.candidate.mem == b.output_mem()

    def test_exported_native_generation_rf_and_paired_decode(self):
        result = c.verify(self.candidate, self.original, metadata=self.metadata, mouse=Builder(MOUSE.role).image)
        self.assertEqual(result["result"], "PASS")
        self.assertTrue(result["paired_mouse"])
        self.assertFalse(result["public_operation"])

    def test_rf_owners_must_not_share_a_pad_or_a_native_record(self):
        owners = (*c._PADS, *range(OTA["pointer"], OTA["flag"] + 1))
        with Arm(self.candidate, layout=native.replay_layout()) as cpu:
            verify_radio_ownership(cpu, owners)
            for address, reason in ((c.PENDING[0], "overlapping"), (native.RADIO_QUEUE1 + 12, "outside")):
                with self.subTest(address=hex(address)), self.assertRaisesRegex(AssertionError, reason):
                    verify_radio_ownership(cpu, (*owners, address))

    def test_mode_guard_boundaries_and_fixed_preset_selector(self):
        choice = bytes((3, 25, 40, 55, 80))
        with Arm(self.candidate, layout=native.replay_layout()) as cpu:
            b = c._ChannelReplay(cpu, self.metadata)
            self.assertEqual(b.select(None), 255)
            for mode in range(c.SEARCH_MODES):
                for difference in (-3, -2, 2, 3):
                    with self.subTest(mode=mode, difference=difference):
                        pair = bytes((40 + difference, 14))
                        search = (b"\0\0" * mode + pair).ljust(2 * c.SEARCH_MODES, b"\0")
                        b.configure(mode, search)
                        self.assertEqual(b.select(choice), 0 if abs(difference) == 3 else 2)
                self.assertEqual(b.select(p.HOP_PRESET_TABLE), 4)
                self.assertEqual(b.select(p.HOP_PRESET_SELECTOR), 0)
                self.assertEqual(b.generate()[3], p.HOP_PRESET_TABLE)

    def test_requires_role_and_unchanged_native_generator(self):
        with self.assertRaisesRegex(ValueError, "requires the CPURAD"):
            c.install(simulated_tail_builder(MOUSE.role))
        b = simulated_tail_builder(RECEIVER_CPURAD.role)
        b.image.mem[c.GENERATOR] ^= 1
        with self.assertRaisesRegex(ValueError, f"{c.GENERATOR:#x}"):
            c.install(b)

    def test_public_channels_on_native_mram_and_radio(self):
        b = simulated_tail_builder(RECEIVER_CPURAD.role, size=0x2000)
        metadata = c.install(b, durable=True)
        version.install(b, channel_handler=metadata["command"])
        with TemporaryDirectory() as tmp:
            image = Image(b.write(Path(tmp) / "pong-cpurad-op17.hex"))
        result = c.verify_durable(image, b.image, metadata=metadata, mouse=Builder(MOUSE.role).image)
        self.assertEqual(result["result"], "PASS")
        self.assertTrue(result["paired_mouse"] and result["public_operation"])
        self.assertEqual((metadata["family"], result["guarded_storage_bytes"]), (2, 32))
        self.assertEqual((result["native_rotation_writes"], result["torn_writes"]), (20, 2))

    def test_exported_public_channels_restore_their_own_journal(self):
        mouse = Builder(MOUSE.role).image
        b, features, _ = _build_candidate_role(RECEIVER_CPURAD.role)
        metadata = features["channels"]["R-OP17"]
        with TemporaryDirectory() as tmp:
            image = Image(b.write(Path(tmp) / "pong-cpurad-journal.hex"))
        self.assertEqual(image.mem, b.output_mem())
        result = c.verify_durable(image, b.image, metadata=metadata, mouse=mouse)
        self.assertEqual(result["result"], "PASS")
        self.assertTrue(result["paired_mouse"] and result["public_operation"])
        self.assertTrue(result["cold_boot"])
        self.assertFalse(result["native_cold_a8"])
        self.assertFalse(result["port_policy_storage"])
        self.assertEqual(result["guarded_storage_bytes"], 32)


if __name__ == "__main__":
    unittest.main()
