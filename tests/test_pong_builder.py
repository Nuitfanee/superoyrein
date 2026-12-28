from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from superlamzu.builds.common import Builder as SparseBuilder
from superlamzu.builds.hexfile import Image, data_records
from superlamzu.builds.pong_zero import BASE_MANIFEST, Builder, base_dir, build_base, verify_base
from superlamzu.targets.firmware_catalog import factory_directory, factory_path
from superlamzu.targets.pong_zero import IMAGES, PATCH_SITES, image_for_role


RECEIVER_DATA = (factory_directory("PONG_ZERO", "00.00.04.11")
                 / "PONG_ZERO_DM196_Dongle_54H_v00.00.04.11_20261216_2.hex")


def simulated_tail_builder(role, size=0x1000):
    """Grant only a simulated tail, never used by the real target catalog."""
    target = image_for_role(role)
    start = (target.base + target.span + 15) & ~15
    with patch.dict(IMAGES, {role: replace(target, app_extension=(start, start + size))}):
        return Builder(role)


class PongBuilderTests(unittest.TestCase):
    def test_exactly_one_result_per_installed_feature(self):
        from superlamzu.builds.pong_zero import _replay

        def unexpected(*args):
            self.fail("invalid coverage must be detected before replay")

        features = {"sampling": {"M-OP18": {}, "M-OP28": {}}}
        paired = {("M-OP18", "M-OP28"): unexpected}
        for declared, checks in (
                (features, {"M-OP18": unexpected}),
                (features, {**paired, "M-OP28": unexpected}),
                ({**features, "wired": {"M-OP28": {}}}, paired)):
            with self.assertRaisesRegex(ValueError, "Thumb coverage"):
                _replay("mouse", declared, checks, None, None)

    def test_factory_role_identity_and_vectors(self):
        self.assertEqual(set(IMAGES), {"mouse", "receiver_cpurad"})
        for role, target in IMAGES.items():
            with self.subTest(role=role):
                builder = Builder(role)
                self.assertEqual(builder.target, target)
                self.assertEqual(builder.image.base, target.base)
                self.assertEqual(builder.image.end, target.base + target.span)
                self.assertEqual(builder.image.u32(target.base), target.sp)
                self.assertEqual(builder.image.u32(target.base + 4), target.reset)
                self.assertEqual(builder.output_mem(), builder.image.mem)
                self.assertEqual(builder.output_image(), builder.image.data)

    def test_unregistered_roles_are_rejected(self):
        for role in ("receiver_cpuapp", "receiver_data"):
            with self.subTest(role=role), self.assertRaisesRegex(
                    ValueError, "unsupported PONG_ZERO image role"):
                image_for_role(role)

    def test_patch_allowlists_match_defined_factory_bytes(self):
        for role, patches in PATCH_SITES.items():
            native = Builder(role).image
            for site, preimage in patches.items():
                with self.subTest(role=role, site=hex(site)):
                    self.assertEqual(bytes(native.mem[site + i] for i in range(len(preimage))),
                                     preimage)

    def test_unproven_app_extension_is_rejected(self):
        for role, target in IMAGES.items():
            with self.subTest(role=role), patch.dict(IMAGES, {role: replace(target, app_extension=None)}):
                builder = Builder(role)
                self.assertIsNone(builder.target.app_extension)
                with self.assertRaisesRegex(ValueError, "extension range has not been registered"):
                    builder.prepare()
                with self.assertRaisesRegex(ValueError, "extension range has not been registered"):
                    builder.add_extension(builder.image.end, builder.image.end + 0x100)

    def test_offline_app_tails_and_record_extents_protect_factory_data(self):
        for role, offset, size in (("mouse", 0x1A72B0, 16), ("receiver_cpurad", 0x114060, 32)):
            with self.subTest(role=role):
                builder = Builder(role)
                start, stop = builder.target.app_extension
                self.assertEqual(start, (builder.image.end + 15) & ~15)
                self.assertFalse(any(start <= address < stop for address in builder.image.mem))
                builder.prepare()
                builder.check_mram_record(offset, size)
                with self.assertRaisesRegex(ValueError, "overlaps factory data"):
                    builder.check_mram_record(offset - 16, size)
                with self.assertRaisesRegex(ValueError, "overlaps the APP"):
                    builder.check_mram_record(start - 0x0E000000, 16)
                with self.assertRaisesRegex(ValueError, "aligned, bounded"):
                    builder.check_mram_record(offset + 1, size)
                with self.assertRaisesRegex(ValueError, "aligned, bounded"):
                    builder.check_mram_record(0x1FFFF0, 32)

    @unittest.skipUnless(RECEIVER_DATA.is_file(), "optional factory receiver data page is not present")
    def test_receiver_non_app_page_is_preserved(self):
        data = Image(RECEIVER_DATA)
        self.assertEqual((data.base, data.end, data.entry), (0x0E1FE000, 0x0E1FF000, None))
        with self.assertRaisesRegex(ValueError, "input is not the supplied"):
            Builder("receiver_cpurad", RECEIVER_DATA)
        with self.assertRaisesRegex(ValueError, "overlaps factory data"):
            Builder("receiver_cpurad").check_mram_record(0x1FE000, 16)

    def test_allocation_waits_for_a_proven_code_pool(self):
        builder = Builder("mouse")
        with self.assertRaisesRegex(ValueError, "code allocation requires a registered APP tail"):
            builder.add_pool(builder.image.base, builder.image.base + 0x100)
        with self.assertRaisesRegex(ValueError, "no proven code pool fits"):
            builder.code("test_helper", ["bx lr"])

    def test_tail_registration_is_exact_aligned_and_role_specific(self):
        mouse = simulated_tail_builder("mouse")
        receiver = simulated_tail_builder("receiver_cpurad")
        start, limit = mouse.target.app_extension
        for invalid in ((start, limit + 16), (start + 16, limit), receiver.target.app_extension):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "must match the registered role range"):
                    mouse.add_extension(*invalid)
                self.assertEqual(mouse.pools, [])
        for invalid in ((mouse.image.base, limit), (start + 2, limit),
                        (start + 16, limit), (start, limit - 2)):
            with self.subTest(invalid=invalid):
                with patch.dict(IMAGES, mouse=replace(mouse.target, app_extension=invalid)):
                    with self.assertRaisesRegex(ValueError, "aligned range after the original HEX"):
                        Builder("mouse").prepare()
        mouse.prepare()
        with self.assertRaisesRegex(ValueError, "requires a fresh role builder"):
            mouse.prepare()
        with self.assertRaisesRegex(ValueError, "code allocation requires a registered APP tail"):
            mouse.add_pool(mouse.image.base, mouse.image.base + 16)

    def test_simulated_tail_roundtrips_sparse_hex_and_executes_thumb(self):
        from superlamzu.platforms.emulation import Arm, MemoryLayout

        layout = MemoryLayout(((0x23000000, 0x2000),), 0x23000800, 0x23001000)
        with TemporaryDirectory() as tmp:
            for role in IMAGES:
                with self.subTest(role=role):
                    builder = simulated_tail_builder(role, 16)
                    start, limit = builder.target.app_extension
                    builder.prepare()
                    entry = builder.code("tail_probe", ["movs r0,#42", "bx lr"])
                    self.assertEqual(entry, start)
                    builder.alloc("tail_constant", b"\xa6" * 12)
                    with self.assertRaisesRegex(ValueError, "no proven pool fits"):
                        builder.alloc("overflow", b"\x00")
                    self.assertEqual(builder.image_layout(), dict(
                        stock_end=hex(builder.image.end), end=hex(limit), appended_defined_bytes=16,
                        extension_start=hex(start), extension_limit=hex(limit)))
                    exported = Image(builder.write(Path(tmp) / f"{role}.hex"))
                    self.assertEqual(exported.entry, builder.image.entry)
                    self.assertEqual(exported.mem, builder.image.mem | {
                        a: builder.changes[a] for a in range(start, limit)
                    })
                    with Arm(exported, layout=layout) as cpu:
                        self.assertEqual(cpu.run(entry), 42)

    def test_only_allowlisted_native_hooks_may_be_written(self):
        builder = simulated_tail_builder("receiver_cpurad")
        site, original = next(iter(PATCH_SITES[builder.target.role].items()))
        new = bytes([original[0] ^ 1]) + original[1:]
        with self.assertRaisesRegex(ValueError, "patch site has not been registered"):
            builder.patch(site, original, new, "test")
        builder.prepare()
        with self.assertRaisesRegex(ValueError, "patch site has not been registered"):
            builder.patch(builder.image.base, None, new, "test")
        with self.assertRaisesRegex(ValueError, "preimage or size changed"):
            builder.patch(site, original, new[:-1], "test")
        del builder.image.mem[site]
        with self.assertRaisesRegex(ValueError, "preimage or size changed"):
            builder.patch(site, original, new, "test")
        self.assertEqual(builder.changes, {})
        builder.image.mem[site] = original[0]
        builder.patch(site, original, new, "test")
        self.assertEqual(builder.changes, {site: new[0]})
        with self.assertRaisesRegex(ValueError, "conflicts with an existing edit"):
            builder.patch(site, original, original, "test")

    def test_factory_image_for_another_role_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "input is not the supplied"):
            Builder("mouse", IMAGES["receiver_cpurad"].stock)

    def test_modified_canonical_hex_is_rejected_even_when_sparse_content_is_the_same(self):
        target = IMAGES["mouse"]
        with TemporaryDirectory() as tmp:
            changed = Path(tmp) / target.stock.name
            changed.write_bytes(target.stock.read_bytes().swapcase())
            with patch.dict(IMAGES, mouse=replace(target, stock=changed)):
                with self.assertRaisesRegex(ValueError, "original HEX SHA-256 mismatch"):
                    Builder("mouse")

    def test_factory_input_with_previously_undefined_byte_is_rejected(self):
        stock = Builder("mouse")
        gap = next(address for address in range(stock.image.base, stock.image.end)
                   if address not in stock.image.mem)
        lines = stock.source.read_bytes().splitlines()
        fill = [b":" + row for row in data_records({gap: 0xff})]
        with TemporaryDirectory() as tmp:
            changed = Path(tmp) / "filled-gap.hex"
            changed.write_bytes(b"\n".join([*lines[:-1], *fill, lines[-1], b""]))
            with self.assertRaisesRegex(ValueError, "input is not the supplied"):
                Builder("mouse", changed)

    def test_unregistered_patch_sites_are_rejected(self):
        builder = Builder("mouse")
        with self.assertRaisesRegex(ValueError, "patch sites have not been registered"):
            builder.edit(builder.image.base, b"\x00", "test")

    def test_factory_input_cannot_be_overwritten(self):
        for role in IMAGES:
            builder = Builder(role)
            for protected in IMAGES.values():
                with self.subTest(role=role, protected=protected.role):
                    with self.assertRaisesRegex(ValueError, "refusing to overwrite original firmware"):
                        builder.write(protected.stock)

    @unittest.skipUnless(RECEIVER_DATA.is_file() and factory_path("PONG_ZERO", "mouse", "00.00.04.00").is_file(),
                         "optional historical factory inputs are not present")
    def test_historical_and_data_originals_are_protected_from_direct_and_linked_output(self):
        historical = factory_path("PONG_ZERO", "mouse", "00.00.04.00")
        builder = Builder("receiver_cpurad")
        with TemporaryDirectory() as tmp, patch.object(SparseBuilder, "write") as emit:
            for original in (historical, RECEIVER_DATA):
                alias = Path(tmp) / original.name
                os.link(original, alias)
                for destination in (original, alias, original.with_suffix(".output.hex")):
                    with self.subTest(destination=destination):
                        with self.assertRaisesRegex(ValueError, "refusing to overwrite original firmware"):
                            builder.write(destination)
            emit.assert_not_called()

    def test_cross_role_hardlink_does_not_overwrite_original(self):
        receiver = IMAGES["receiver_cpurad"]
        with TemporaryDirectory() as tmp:
            original, alias = Path(tmp) / "receiver.hex", Path(tmp) / "alias.hex"
            original.write_bytes(receiver.stock.read_bytes())
            os.link(original, alias)
            with patch.dict(IMAGES, receiver_cpurad=replace(receiver, stock=original)):
                with self.assertRaisesRegex(ValueError, "refusing to overwrite original firmware"):
                    Builder("mouse").write(alias)
            self.assertEqual(original.read_bytes(), receiver.stock.read_bytes())

    def test_verify_rejects_tampered_role_manifest_and_swapped_image(self):
        with TemporaryDirectory() as tmp:
            built = build_base(tmp)
            directory = base_dir(tmp)
            path = directory / BASE_MANIFEST
            expected = path.read_bytes()
            changed = json.loads(expected)
            changed["roles"].pop()
            path.write_text(json.dumps(changed), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "manifest differs"):
                verify_base(tmp)
            path.write_bytes(expected)
            mouse, receiver = (directory / row["hex"] for row in built["artifacts"])
            receiver.write_bytes(mouse.read_bytes())
            with self.assertRaisesRegex(ValueError, "base HEX SHA-256 mismatch: receiver_cpurad"):
                verify_base(tmp)


if __name__ == "__main__":
    unittest.main()
