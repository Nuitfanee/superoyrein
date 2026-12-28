"""Replay native PONG LOD on the Builder-exported Mouse candidate."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import _build_candidate_role


class PongLodTests(unittest.TestCase):
    def test_native_lod_commands_and_recovery(self):
        builder, _, checks = _build_candidate_role("mouse")
        with TemporaryDirectory() as directory:
            candidate = Image(builder.write(Path(directory) / "mouse.hex"))
            result = checks["M-LOD"](candidate, builder.image)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["wire_values"], 256)
        self.assertEqual(result["cold_profiles"], 3)
        self.assertEqual(result["quality_restores"], 2)
