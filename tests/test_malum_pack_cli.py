#!/usr/bin/env python3
"""CLI validation tests for malum-xlate/malum_pack.py argument checks.

Only the argument validation runs; no Apple inputs are read.
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "malum-xlate" / "malum_pack.py"


class RandomSeedValidationTests(unittest.TestCase):
    def _run(self, seed: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), "--random-seed", seed],
                              capture_output=True, text=True)

    def test_non_hex_seed_is_rejected(self) -> None:
        res = self._run("not-hex")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("must be hexadecimal", res.stderr)

    def test_short_seed_is_rejected(self) -> None:
        res = self._run("00" * 8)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("256 bytes", res.stderr)

    def _run_pb(self, uuid: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), "--preboot-uuid", uuid],
                              capture_output=True, text=True)

    def test_bad_preboot_uuid_is_rejected(self) -> None:
        for bad in ("not-a-uuid", "12345678-1234-1234-1234-12345678901", "ZZZZZZZZ-1234-1234-1234-123456789012"):
            res = self._run_pb(bad)
            self.assertNotEqual(res.returncode, 0, bad)
            self.assertIn("--preboot-uuid must be a UUID", res.stderr)


if __name__ == "__main__":
    unittest.main()
