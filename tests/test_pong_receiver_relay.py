"""Verify exact SLZ1 forwarding at a simulated PONG CPURAD APP tail."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import _build_candidate_role
from superlamzu.radio import pong_receiver_q5, pong_receiver_relay, pong_receiver_version
from superlamzu.targets.pong_zero import MOUSE, RECEIVER_CPURAD

from test_pong_builder import simulated_tail_builder


class PongReceiverRelayTests(unittest.TestCase):
    def test_sparse_guard_rejects_an_undefined_native_byte(self):
        for site in (pong_receiver_relay.HOOK, *pong_receiver_q5.SITES):
            with self.subTest(site=hex(site)):
                builder = simulated_tail_builder(RECEIVER_CPURAD.role)
                del builder.image.mem[site]
                with self.assertRaisesRegex(ValueError, "preimage changed"):
                    pong_receiver_relay.install(builder)
                self.assertIsNone(builder.extension_range)
                self.assertEqual(builder.changes, {})

    def test_target2_relay_and_receiver_local_version_coexist(self):
        builder = simulated_tail_builder(RECEIVER_CPURAD.role)
        pong_receiver_version.install(builder)
        relay = pong_receiver_relay.install(builder)
        with TemporaryDirectory() as temp:
            candidate = Image(builder.write(Path(temp) / "receiver-relay-simulation.hex"))
        self.assertEqual(candidate.mem, builder.output_mem())
        self.assertEqual(candidate.entry, builder.image.entry)
        forwarded = pong_receiver_relay.verify(
            candidate, builder.image, entry=relay["entry"], factory_mouse=Image(MOUSE.STOCK))
        self.assertEqual(forwarded["result"], "PASS")
        self.assertEqual(forwarded["lengths"], 114)
        self.assertEqual(forwarded["rejected"], 8)
        self.assertEqual(forwarded["interleaves"], 2)
        self.assertEqual(forwarded["native_lod_downlinks"], 3)
        self.assertEqual(forwarded["factory_mouse_reassembly"], 115)
        self.assertEqual(forwarded["q5"]["missing"], 5)
        self.assertTrue(forwarded["q5"]["new_request_reset"])
        # Keep the local R-OP23 checks isolated from the intentional target2
        # fix: that verifier's native-forwarding comparison is unlinked.
        version = pong_receiver_version.verify(
            candidate, builder.image, entry=builder.symbols["pong_receiver_product_version"])
        self.assertEqual(version["result"], "PASS")

    def test_paired_get_and_set_roundtrips_with_both_rf_receive_schedules(self):
        mouse, _, _ = _build_candidate_role(MOUSE.role)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            mouse_candidate = Image(mouse.write(root / "mouse-relay.hex"))
            receiver, _, checks = _build_candidate_role(RECEIVER_CPURAD.role,
                                                        paired_mouse=(mouse_candidate, mouse.slz1))
            receiver_candidate = Image(receiver.write(root / "receiver-relay.hex"))
        result = checks["P-SLZ1"](receiver_candidate, receiver.image)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual((result["paired_reads"], result["paired_writes"]), (13, 7))
        self.assertEqual(result["paired_wireless_retries"], 2)
        self.assertEqual(result["paired_saved"], dict(reads=3, writes=2, rejected_tail_zero=True,
                                                      readback_interleaves=2))
        self.assertEqual(result["paired_lod"], dict(result="PASS", reads=3, writes=3,
                                                    active_spi_writes=2, inactive_saved=True))


if __name__ == "__main__":
    unittest.main()
