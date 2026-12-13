#!/usr/bin/env python3
"""Unit tests for the reconstructed appledt/nvram probe modules (synthetic data only)."""
from __future__ import annotations

import struct
import sys
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import appledt  # noqa: E402
import nvram  # noqa: E402


def _node(name: str, props: list[tuple[str, bytes, int]], children: list[bytes]) -> bytes:
    all_props = [("name", name.encode() + b"\x00", 0)] + props
    out = [struct.pack("<II", len(all_props), len(children))]
    for pname, value, flags in all_props:
        out.append(pname.encode().ljust(32, b"\x00"))
        out.append(struct.pack("<I", len(value) | flags))
        out.append(value.ljust((len(value) + 3) & ~3, b"\x00"))
    out.extend(children)
    return b"".join(out)


def _sample_tree() -> bytes:
    chosen = _node("chosen", [
        ("serial", b"syscfg/SrNm/0x20,zeroes/0x20\x00", 0x80000000),
        ("country", b"syscfg/Coor\x00", 0x80000000),
        ("mac", b"macaddr/wifiaddr,syscfg/WMac/6\x00", 0x80000000),
        ("plain", b"hello\x00", 0),
    ], [_node("memory-map", [], [])])
    root = _node("device-tree", [("clock-frequency", struct.pack("<I", 1000), 0)], [chosen])
    return root


class TestAppleDt(unittest.TestCase):
    def test_round_trip_byte_identical(self) -> None:
        blob = _sample_tree()
        self.assertEqual(appledt.DeviceTree(blob).serialize(), blob)

    def test_resolve_placeholders(self) -> None:
        dt = appledt.DeviceTree(_sample_tree())
        dt.resolve_placeholders()
        chosen = dt.nodes["/device-tree/chosen"]
        self.assertEqual(chosen["serial"].value, bytes(0x20))
        self.assertEqual(chosen["serial"].flags, 0)
        self.assertNotIn("country", chosen)
        self.assertEqual(chosen["mac"].value, bytes(6))
        self.assertEqual(chosen["plain"].value, b"hello\x00")

    def test_set_requires_existing_put_upserts(self) -> None:
        dt = appledt.DeviceTree(_sample_tree())
        dt.set("/device-tree", "clock-frequency", struct.pack("<I", 54000000))
        with self.assertRaises(KeyError):
            dt.set("/device-tree", "dram-base", struct.pack("<Q", 0))
        with self.assertRaises(KeyError):
            dt.set("/device-tree/nope", "x", b"y")
        dt.put("/device-tree/chosen", "dram-base", struct.pack("<Q", 0x40000000))
        dt.put_u64("/device-tree/chosen", "dram-size", 0x80000000)
        dt.set_u32("/device-tree", "clock-frequency", 27000000)
        again = appledt.DeviceTree(dt.serialize())
        self.assertEqual(struct.unpack("<Q", again.nodes["/device-tree/chosen"]["dram-base"].value)[0], 0x40000000)
        self.assertEqual(struct.unpack("<I", again.nodes["/device-tree"]["clock-frequency"].value)[0], 27000000)

    def test_truncated_blob_rejected(self) -> None:
        with self.assertRaises(ValueError):
            appledt.DeviceTree(_sample_tree()[:-1])
        with self.assertRaises(ValueError):
            appledt.DeviceTree(b"\x01\x00")


class TestNvram(unittest.TestCase):
    def _partitions(self, img: bytes) -> list[tuple[int, int, str, int]]:
        parts = []
        off = 0
        while off < len(img):
            sig, cksum, length = struct.unpack_from("<BBH", img, off)
            name = img[off + 4:off + 16].split(b"\x00", 1)[0].decode()
            size = length * 16
            expect = sig + (length & 0xFF) + (length >> 8) + sum(img[off + 4:off + 16])
            while expect >> 8:
                expect = (expect & 0xFF) + (expect >> 8)
            self.assertEqual(cksum, expect, f"checksum mismatch for partition {name!r}")
            parts.append((off, sig, name, size))
            off += size
        self.assertEqual(off, len(img))
        return parts

    def test_chrp_v2_layout(self) -> None:
        spec = nvram.NVRAMBootSpec(format="chrp-v2", bank_size=0x4000, bank_count=1, common_end=0x2000)
        img = nvram.empty_bank(spec)
        self.assertEqual(len(img), 0x4000)
        parts = self._partitions(img)
        self.assertEqual([(sig, name) for _, sig, name, _ in parts],
                         [(0x5A, "nvram"), (0x70, "2common"), (0x7F, "wwwwwwwwwwww")])
        self.assertEqual(parts[1][0] + parts[1][3], 0x2000)
        self.assertEqual(struct.unpack_from("<I", img, 0x14)[0], 1)
        self.assertEqual(struct.unpack_from("<I", img, 0x10)[0], zlib.adler32(img[0x14:]) & 0xFFFFFFFF)

    def test_chrp_v1_name_and_bank_count(self) -> None:
        spec = nvram.NVRAMBootSpec(format="chrp-v1", bank_size=0x1000, bank_count=2, common_end=0x800)
        img = nvram.empty_bank(spec)
        self.assertEqual(len(img), 0x2000)
        self.assertEqual(img[:0x1000], img[0x1000:])
        self.assertIn((0x70, "common"), [(sig, name) for _, sig, name, _ in self._partitions(img[:0x1000])])

    def test_invalid_specs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            nvram.NVRAMBootSpec(format="bogus", bank_size=0x4000, bank_count=1, common_end=0x2000)
        with self.assertRaises(ValueError):
            nvram.NVRAMBootSpec(format="chrp-v2", bank_size=0x4000, bank_count=1, common_end=0x2001)
        with self.assertRaises(ValueError):
            nvram.NVRAMBootSpec(format="chrp-v2", bank_size=0x4000, bank_count=0, common_end=0x2000)


if __name__ == "__main__":
    unittest.main()
