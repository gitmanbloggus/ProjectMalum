#!/usr/bin/env python3
"""Unit tests for malum-xlate/wrap_apfs_gpt.py (synthetic APFS container)."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import wrap_apfs_gpt  # noqa: E402


class TestWrapApfsGpt(unittest.TestCase):
    def test_gpt_layout_and_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "container.raw"
            payload = bytearray(5000)
            payload[32:36] = b"NXSB"
            payload[100:110] = b"payload-mk"
            src.write_bytes(bytes(payload))
            dst = Path(td) / "disk.raw"
            wrap_apfs_gpt.wrap_apfs_gpt(src, dst)
            data = dst.read_bytes()
            self.assertEqual(data[510:512], b"\x55\xaa")
            self.assertEqual(data[512:520], b"EFI PART")
            hdr_crc = struct.unpack_from("<I", data, 512 + 16)[0]
            saved = bytearray(data[512:512 + 92])
            struct.pack_into("<I", saved, 16, 0)
            self.assertEqual(hdr_crc, zlib.crc32(bytes(saved)) & 0xFFFFFFFF)
            entry = data[1024:1024 + 128]
            self.assertEqual(entry[0:16], wrap_apfs_gpt.APFS_TYPE_GUID.bytes_le)
            self.assertEqual(uuid.UUID(bytes_le=entry[0:16]), wrap_apfs_gpt.APFS_TYPE_GUID)
            first, last = struct.unpack_from("<QQ", entry, 32)
            self.assertEqual(first, 2048)
            self.assertEqual(data[first * 512:first * 512 + len(payload)], bytes(payload))
            self.assertEqual(last - first + 1, (len(payload) + 511) // 512)
            # Backup header at the final LBA mirrors the primary fields.
            total_sectors = len(data) // 512
            bhdr = data[(total_sectors - 1) * 512:(total_sectors - 1) * 512 + 92]
            self.assertEqual(bhdr[:8], b"EFI PART")
            self.assertEqual(struct.unpack_from("<Q", bhdr, 24)[0], total_sectors - 1)

    def test_non_apfs_source_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "not-apfs.img"
            src.write_bytes(bytes(4096))
            with self.assertRaises(ValueError):
                wrap_apfs_gpt.wrap_apfs_gpt(src, Path(td) / "out.raw")


if __name__ == "__main__":
    unittest.main()
