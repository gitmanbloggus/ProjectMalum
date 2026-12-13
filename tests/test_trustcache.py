#!/usr/bin/env python3
"""Unit tests for malum-xlate/trustcache.py (synthetic modules only)."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import trustcache  # noqa: E402


def _tcv2(entries: list[bytes], uuid: bytes = bytes(16)) -> bytes:
    return struct.pack("<I", 2) + uuid + struct.pack("<I", len(entries)) + b"".join(entries)


def _entry(hash20: bytes, constraint: bytes = b"\x07\x00") -> bytes:
    return hash20 + bytes([2, 0]) + constraint


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _im4p(payload: bytes) -> bytes:
    elems = b""
    for tag, val in [(0x16, b"IM4P"), (0x16, b"trst"), (0x16, b"1"), (0x04, payload)]:
        elems += bytes([tag]) + _der_len(len(val)) + val
    return b"\x30" + _der_len(len(elems)) + elems


class TestTrustcache(unittest.TestCase):
    def test_merge_v2_dedupes_sorts_and_clears_constraints(self) -> None:
        h1, h2, h3 = b"\x11" * 20, b"\x22" * 20, b"\x33" * 20
        m1 = _tcv2([_entry(h2), _entry(h1)])
        m2 = _tcv2([_entry(h2), _entry(h3)])
        blob = trustcache.build_external_tc([m1, _im4p(m2)], [b"\x44" * 20])
        count, off = struct.unpack_from("<II", blob, 0)
        self.assertEqual((count, off), (1, 8))
        mod = blob[off:]
        self.assertEqual(struct.unpack_from("<I", mod, 20)[0], 4)
        got = [mod[24 + i * 24:24 + i * 24 + 20] for i in range(4)]
        self.assertEqual(got, [h1, h2, h3, b"\x44" * 20])
        self.assertEqual(mod[24 + 22:24 + 24], b"\x00\x00")

    def test_mixed_v1_v2_packs_two_modules(self) -> None:
        # XNU loads only module indices 0 and 1: v2 inputs merge into module 0
        # and v1 inputs combine into module 1, however many files are given.
        v2a = _tcv2([_entry(b"\x11" * 20)])
        v2b = _tcv2([_entry(b"\x33" * 20)])
        v1 = struct.pack("<I", 1) + bytes(16) + struct.pack("<I", 1) + b"\x22" * 20 + b"\x00\x00"
        blob = trustcache.build_external_tc([v2a, v1, v2b], [b"\x44" * 20])
        count, off0, off1 = struct.unpack_from("<III", blob, 0)
        self.assertEqual(count, 2)
        self.assertEqual(off0 % 16, 0)
        self.assertEqual(off1 % 16, 0)
        merged = blob[off0:off1].rstrip(b"\x00")
        self.assertEqual(struct.unpack_from("<I", merged, 20)[0], 3)
        self.assertEqual(blob[off1:off1 + len(v1)], v1)

    def test_unwrap_im4p_and_raw_passthrough(self) -> None:
        payload = _tcv2([_entry(b"\x11" * 20)])
        self.assertEqual(trustcache.unwrap_im4p(_im4p(payload)), payload)
        self.assertEqual(trustcache.unwrap_im4p(payload), payload)

    def test_invalid_inputs_rejected(self) -> None:
        v2 = _tcv2([_entry(b"\x11" * 20)])
        with self.assertRaises(ValueError):
            trustcache.build_external_tc([v2], [b"short"])
        v1 = struct.pack("<I", 1) + bytes(16) + struct.pack("<I", 0)
        with self.assertRaises(ValueError):
            trustcache.build_external_tc([v1], [b"\x44" * 20])


if __name__ == "__main__":
    unittest.main()
