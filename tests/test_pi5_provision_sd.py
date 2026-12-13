#!/usr/bin/env python3
"""Unit tests for malum-bmc/host/pi5_provision_sd.py (no real devices touched)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-bmc" / "host"))

import pi5_provision_sd as prov  # noqa: E402

SCRIPT = REPO_ROOT / "malum-bmc" / "host" / "pi5_provision_sd.py"
CAPACITY = 256_000_000_000


def _src(size: int, magic: bool = True, gpt: tuple[int, int] | None = None) -> prov.SourceInfo:
    return prov.SourceInfo(
        Path("dummy.img"), size, magic,
        gpt[0] if gpt else None, gpt[1] if gpt else None,
    )


def _sources() -> dict[str, prov.SourceInfo]:
    return {
        # BaseSystem GPT disk image: partition 1 is the APFS container slice.
        "base": _src(0, magic=False, gpt=(40, 3612672)),
        "os": _src(14 << 30),
        "cryptex": _src(3 << 30),
    }


class TestPlan(unittest.TestCase):
    def test_layout_offsets_and_remainder(self) -> None:
        plan = prov.build_plan(CAPACITY, _sources())
        self.assertEqual([p.name for p in plan],
                         ["EFI", "macOS27-Base", "macOS27-OS", "macOS27-Cryptex", "macOS27-Data"])
        self.assertEqual(plan[0].start_lba, 2048)
        for prev, cur in zip(plan, plan[1:]):
            self.assertEqual(cur.start_lba, prev.end_lba + 1)
        self.assertEqual(plan[2].size_bytes, 160 << 30)
        usable = (CAPACITY // prov.ALIGN_BYTES) * prov.ALIGN_BYTES - prov.ALIGN_BYTES
        fixed = sum(p.size_bytes for p in plan[:4]) + 2048 * prov.SECTOR
        self.assertEqual(plan[4].size_bytes, usable - fixed)
        self.assertEqual(plan[4].offset_bytes + plan[4].size_bytes, usable)

    def test_too_small_device_rejected(self) -> None:
        with self.assertRaises(ValueError):
            prov.build_plan(32_000_000_000, _sources())

    def test_oversized_and_non_apfs_sources_rejected(self) -> None:
        big = _sources(); big["os"] = _src(161 << 30)
        with self.assertRaises(ValueError):
            prov.build_plan(CAPACITY, big)
        bad = _sources(); bad["cryptex"] = _src(1 << 30, magic=False)
        with self.assertRaises(ValueError):
            prov.build_plan(CAPACITY, bad)

    def test_commands_use_plan_geometry(self) -> None:
        plan = prov.build_plan(CAPACITY, _sources())
        cmds = prov.build_commands(plan, "/dev/sdX", _sources(), [], None,
                                   REPO_ROOT / "malum-xlate" / "config.pi5.txt")
        sgdisk = cmds[0]
        self.assertIn(f"--new=3:{plan[2].start_lba}:{plan[2].end_lba}", sgdisk)
        self.assertIn(f"--typecode=3:{prov.APFS_GUID}", sgdisk)
        self.assertIn(f"--typecode=1:{prov.EF00}", sgdisk)
        self.assertIn(["mkfs.vfat", "-F", "32", "-n", "EFI", "/dev/sdX1"], cmds)
        base_dd = [c for c in cmds if c[0] == "dd" and f"if={prov.Path('dummy.img')}" in c]
        self.assertTrue(any("skip=40" in c and "bs=512" in c for c in base_dd))
        self.assertTrue(any("bs=512" in c and f"seek={plan[1].offset_bytes // 512}" in c for c in base_dd))
        self.assertEqual(prov.partition_device("/dev/mmcblk0", 1), "/dev/mmcblk0p1")
        self.assertEqual(prov.partition_device("/dev/sdX", 2), "/dev/sdX2")

    def test_mounted_target_refused(self) -> None:
        mounts = "/dev/sdb1 /mnt/data vfat rw 0 0\n/dev/sda2 / ext4 rw 0 0\n"
        with self.assertRaises(ValueError):
            prov.assert_target_safe("/dev/sdb", mounts)
        prov.assert_target_safe("/dev/sdc", mounts)
        with self.assertRaises(ValueError):
            prov.assert_target_safe("/dev/sda", mounts)


class TestCli(unittest.TestCase):
    def _dummy_images(self, td: str) -> dict[str, Path]:
        out = {}
        for key in ("base", "os", "cryptex"):
            p = Path(td) / f"{key}.img"
            data = bytearray(4096)
            data[32:36] = b"NXSB"
            p.write_bytes(bytes(data))
            with p.open("r+b") as f:
                f.truncate(1 << 20)
            out[key] = p
        return out

    def test_dry_run_prints_plan_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            imgs = self._dummy_images(td)
            proc = subprocess.run(
                [sys.executable, str(SCRIPT),
                 "--base-image", str(imgs["base"]), "--os-image", str(imgs["os"]),
                 "--cryptex-image", str(imgs["cryptex"]),
                 "--capacity-bytes", str(CAPACITY)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("DRY RUN", proc.stdout)
            self.assertIn("macOS27-OS", proc.stdout)
            self.assertIn("sgdisk", proc.stdout)

    def test_execute_requires_explicit_acknowledgement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            imgs = self._dummy_images(td)
            proc = subprocess.run(
                [sys.executable, str(SCRIPT),
                 "--base-image", str(imgs["base"]), "--os-image", str(imgs["os"]),
                 "--cryptex-image", str(imgs["cryptex"]),
                 "--capacity-bytes", str(CAPACITY), "--execute"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("i-understand-this-erases-target", proc.stderr)


if __name__ == "__main__":
    unittest.main()
