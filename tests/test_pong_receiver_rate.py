"""Check the exported .04.11 CPURAD reconnect handoff at the USB endpoint."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import _build_candidate_role
from superlamzu.targets.pong_zero import RECEIVER_CPURAD


class PongReceiverRateTests(unittest.TestCase):
    def test_reconnect_while_usb_suspended_adopts_current_rate(self):
        builder, _, checks = _build_candidate_role(RECEIVER_CPURAD.role)
        with TemporaryDirectory() as directory:
            candidate = Image(builder.write(Path(directory) / "pong-rate.hex"))
        result = checks["R-USB-RATE"](candidate, builder.image)
        self.assertEqual(result["result"], "PASS")
        for branch in result["resume_branches"].values():
            self.assertEqual([row["synchronized"]["gap_us"] for row in branch], [1000, 500, 250, 125])
            self.assertEqual(branch[2]["factory"]["queue_peak"], 24)
        cases = result["pacer"]["cases"]
        self.assertEqual([case["factory_missing"]["interval_us"] for case in cases], [2000, 1000, 500, 125])
        self.assertEqual([case["fallback"]["interval_us"] for case in cases], [1000, 500, 250, 125])
        for case in cases:
            self.assertEqual(case["fallback"]["delivered"], 72)
            self.assertLessEqual(case["fallback"]["queue_peak"], 2)


if __name__ == "__main__":
    unittest.main()
