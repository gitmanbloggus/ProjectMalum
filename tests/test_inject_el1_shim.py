#!/usr/bin/env python3
"""Unit tests for the _hw_crypt replacement assembled by inject_el1_shim.py."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import inject_el1_shim as shim  # noqa: E402


class HwCryptPatchTests(unittest.TestCase):
    def test_slot_layout_and_branches(self) -> None:
        code = shim.assemble_hw_crypt()
        self.assertEqual(len(code), shim.SZ_HW_CRYPT)
        self.assertEqual(struct.unpack_from("<II", code, 0), (0xD503245F, 0xD503237F))

        targets = set()
        for i in range(0, len(code), 4):
            insn = struct.unpack_from("<I", code, i)[0]
            if (insn & 0xFC000000) != 0x94000000:
                continue
            imm = insn & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            targets.add(shim.VA_HW_CRYPT + i + imm * 4)

        self.assertTrue({
            shim.VA_AES_ENC_KEY256,
            shim.VA_AES_DEC_KEY256,
            shim.VA_AES_ENC_CBC,
            shim.VA_AES_DEC_CBC,
        }.issubset(targets))


if __name__ == "__main__":
    unittest.main()
