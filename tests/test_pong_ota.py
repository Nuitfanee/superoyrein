"""Keep the PONG op24 and receiver transport adapters on the shared OTA path."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds import pong_mouse
from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import Builder
from superlamzu.radio import pong_receiver_q5, pong_receiver_q5_checks, pong_receiver_relay, pong_receiver_version
from superlamzu.sensors import pong_policy
from superlamzu.targets.pong_zero import MOUSE, RECEIVER_CPURAD
from superlamzu.updates import pong_ota, pong_ota_receiver, pong_ota_receiver_checks
from superlamzu.updates.ota_image import standard_app

from test_pong_builder import simulated_tail_builder


class PongOtaAdapterTests(unittest.TestCase):
    def test_op24_reports_the_final_export_span(self):
        from superlamzu.delivery import pong_session

        builder = Builder(MOUSE.role)
        session = pong_session.install(builder)
        query = pong_ota.install_query(builder)
        update = pong_ota.install_update(builder, query, session=session)
        metadata = pong_policy.install(builder, sensor_policy=False, allow_relay=True,
                                       ota_query=query, ota_update=update)
        builder.alloc("last_odd_tail_byte", b"\x5a")
        pong_ota.finalize_query(builder, query)
        with TemporaryDirectory() as temp:
            image = Image(builder.write(Path(temp) / "mouse-query.hex"))
        self.assertLess(image.end - image.base, query["image_len"])
        result = pong_ota.verify_query(image, builder.image, metadata=metadata)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["capabilities"], query["limit"] | 7)

    def test_op24_rejects_the_wrong_role(self):
        builder = simulated_tail_builder(RECEIVER_CPURAD.role)
        with self.assertRaisesRegex(ValueError, "Mouse APP"):
            pong_ota.install_query(builder)
        self.assertEqual(builder.changes, {})

    def receiver_export(self, directory):
        builder = simulated_tail_builder(RECEIVER_CPURAD.role)
        relay = pong_receiver_relay.install(builder)
        pong_receiver_q5.install_radio(builder, ingest=relay["q5"]["ingest"])
        command = pong_ota_receiver.install(builder)
        pong_receiver_version.install(builder, bulk_handler=command)
        candidate = Image(builder.write(directory / "cpurad-bulk-replay.hex"))
        self.assertEqual(candidate.mem, builder.output_mem())
        return candidate, builder.image, builder.symbols["pong_receiver_product_version"], \
            builder.symbols["receiver_slz1_relay"], command

    def test_receiver_numbered_transport_uses_native_feature_and_rf(self):
        with TemporaryDirectory() as temp:
            candidate, original, local_entry, relay_entry, bulk_entry = self.receiver_export(Path(temp))
        result = pong_ota_receiver_checks.verify_receiver(
            candidate, bulk_entry=bulk_entry, original=original, local_entry=local_entry,
            relay_entry=relay_entry)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual((result["queue_records"], result["sequence_wrap"], result["retry_us"]),
                         (32, 260, 1200))
        self.assertTrue(result["local_group6_dispatch"])
        self.assertGreater(result["bulk_handler_calls"], 0)
        self.assertTrue(result["native_irq_passthrough"])
        self.assertEqual(result["native_queue_padding"], 25)
        self.assertEqual(result["target2_relay"]["result"], "PASS")
        self.assertEqual(result["native_local_dispatch"]["result"], "PASS")

    def test_group6_requires_command_and_preserves_native_routes(self):
        from superlamzu.updates import ota_protocol as wire

        with TemporaryDirectory() as temp:
            candidate, original, local_entry, relay_entry, bulk_entry = self.receiver_export(Path(temp))

        with pong_ota_receiver_checks.PongReceiverEndpoint(candidate, bulk_entry=bulk_entry) as endpoint:
            request = bytearray(wire.receiver_request(wire.CAPABILITIES))
            request[5] = wire.RX_COMMAND - 1
            response = endpoint.command(bytes(request).ljust(64, b"\0"))
            self.assertEqual(response[0], 0xA3)
            self.assertEqual(endpoint.bulk_calls, 0)

        self.assertEqual(pong_receiver_version.verify(
            candidate, original, entry=local_entry)["result"], "PASS")
        self.assertEqual(pong_receiver_relay.verify(
            candidate, original, entry=relay_entry, factory_mouse=Image(MOUSE.STOCK))["result"], "PASS")

    def test_paired_ota_relays_through_native_irq_when_receive_ring_is_full(self):
        tx = Builder(MOUSE.role)
        pong_mouse.install(tx)
        query, installer = (tx.slz1[key] for key in ("ota_query", "ota_update"))
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            mouse = Image(tx.write(directory / "mouse-ota-pair.hex"))
            receiver, *_ = self.receiver_export(directory)
        app = standard_app(MOUSE.BASE, tx.image.end, MOUSE.BASE + query["image_len"], mouse.mem)
        result = pong_receiver_q5_checks.verify_radio(receiver, mouse, tx.image, query, installer, app)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["lost_acks"], 4)
        for key in ("native_downlink", "busy_stage", "first_pid_resync", "warm_reset"):
            self.assertTrue(result[key])
