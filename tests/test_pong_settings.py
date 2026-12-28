"""Replay Mouse SLZ2 on the exported PONG_ZERO candidate."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from superlamzu.builds.hexfile import Image
from superlamzu.builds.pong_zero import _build_candidate_role
from superlamzu.config.pong_settings_checks import verify


class PongSettingsTests(unittest.TestCase):
    def test_exported_mouse_slz2(self):
        builder, _, _ = _build_candidate_role("mouse")
        with TemporaryDirectory() as directory:
            candidate = Image(builder.write(Path(directory) / "mouse.hex"))
            result = verify(candidate, builder.image, metadata=builder.slz1)
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["cold_cases"], 10)
        self.assertEqual(result["interleaves"], 2)
        self.assertEqual(result["effect_cases"], 512)
