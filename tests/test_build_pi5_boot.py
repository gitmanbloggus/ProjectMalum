#!/usr/bin/env python3
"""Unit tests for malum-xlate/build_pi5_boot.py (no external tools executed)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import build_pi5_boot as bpb  # noqa: E402

SCRIPT = REPO_ROOT / "malum-xlate" / "build_pi5_boot.py"


def _plan(**overrides):
    kwargs = dict(
        kernelcache=Path("/in/kc.im4p"),
        device_tree=Path("/in/dt.im4p"),
        trustcaches=[Path("/in/a.tc"), Path("/in/b.tc")],
        out=Path("/out/kernel.img"),
        work=Path("/work"),
        downloads=Path("/dl"),
        root_dev="disk0s3",
        extra_args="ravyn_pi5=1",
        mem_gb=7,
        lzfse_so=None,
        build_dir=Path("/work/malum-kext"),
        python="/usr/bin/python3",
    )
    kwargs.update(overrides)
    return bpb.build_stages(**kwargs)


class StagePlanTests(unittest.TestCase):
    def test_stage_order_and_scripts(self) -> None:
        names = [Path(s.argv[1]).name for s in _plan()]
        self.assertEqual(names, [
            "ipsw_unwrap.py", "ipsw_unwrap.py", "malum_xlate.py",
            "inject_el1_shim.py", "build_malum_kext.py", "malum_pack.py",
        ])

    def test_unwrap_stage_arguments(self) -> None:
        kc, dt, *_ = _plan()
        self.assertIn("--expect-type", kc.argv)
        self.assertEqual(kc.argv[kc.argv.index("--expect-type") + 1], "krnl")
        self.assertEqual(dt.argv[dt.argv.index("--expect-type") + 1], "dtre")
        self.assertNotIn("--lzfse-so", kc.argv)

        with_so = _plan(lzfse_so=Path("/lib/liblzfse.so.1"))[0]
        self.assertEqual(with_so.argv[with_so.argv.index("--lzfse-so") + 1],
                         "/lib/liblzfse.so.1")

    def test_pack_stage_carries_boot_options(self) -> None:
        pack = _plan(root_dev="disk0s2", extra_args="-s ravyn_sdhci_rw=1", mem_gb=3)[-1]
        self.assertEqual(pack.argv[pack.argv.index("--trustcaches") + 1], "/in/a.tc,/in/b.tc")
        self.assertEqual(pack.argv[pack.argv.index("--root-dev") + 1], "disk0s2")
        self.assertEqual(pack.argv[pack.argv.index("--extra-args") + 1], "-s ravyn_sdhci_rw=1")
        self.assertEqual(pack.argv[pack.argv.index("--mem-gb") + 1], "3")
        self.assertEqual(pack.argv[pack.argv.index("--out") + 1], "/out/kernel.img")

    def test_random_seed_is_only_forwarded_when_fixed(self) -> None:
        self.assertNotIn("--random-seed", _plan()[-1].argv)
        seed = "ab" * 256
        pack = _plan(random_seed=seed)[-1]
        self.assertEqual(pack.argv[pack.argv.index("--random-seed") + 1], seed)

    def test_kernelcache_paths_flow_between_stages(self) -> None:
        unwrap, _, xlate, shim, kext, _ = _plan()
        self.assertEqual(unwrap.argv[unwrap.argv.index("--out") + 1], "/work/vma2_raw.img")
        self.assertEqual(xlate.argv[xlate.argv.index("--in") + 1], "/work/vma2_raw.img")
        self.assertEqual(xlate.argv[xlate.argv.index("--out") + 1], "/work/vma2_arm64.img")
        self.assertEqual(shim.argv[shim.argv.index("--kc-in") + 1], "/work/vma2_arm64.img")
        self.assertEqual(kext.argv[kext.argv.index("--kc-ref") + 1], "/work/vma2_arm64.img")
        self.assertEqual(kext.argv[kext.argv.index("--kc-in") + 1], "/work/vma2_arm64_e.img")


class CliTests(unittest.TestCase):
    def _inputs(self, tmp: Path) -> list[str]:
        kc = tmp / "kc.im4p"
        dt = tmp / "dt.im4p"
        tc = tmp / "a.tc"
        for p in (kc, dt, tc):
            p.write_bytes(b"x")
        return ["--kernelcache-im4p", str(kc), "--device-tree-im4p", str(dt),
                "--trustcaches", str(tc), "--out", str(tmp / "out.img"),
                "--work-dir", str(tmp / "work"), "--downloads-dir", str(tmp / "dl")]

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args],
                              capture_output=True, text=True)

    def test_dry_run_prints_plan_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            res = self._run(*self._inputs(tmp), "--dry-run")
            self.assertEqual(res.returncode, 0, res.stderr)
            for i in range(1, 7):
                self.assertIn(f"{i}/6", res.stdout)
            self.assertFalse((tmp / "out.img").exists())
            self.assertFalse((tmp / "work" / "vma2_raw.img").exists())

    def test_missing_input_is_rejected_before_any_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            args = self._inputs(tmp)
            Path(args[1]).unlink()
            res = self._run(*args)
            self.assertEqual(res.returncode, 2)
            self.assertIn("missing or empty kernelcache", res.stderr)

    def _write_version(self, tmp: Path, build: str) -> Path:
        sv = tmp / "SystemVersion.plist"
        import plistlib
        sv.write_bytes(plistlib.dumps({"ProductBuildVersion": build,
                                       "ProductUserVisibleVersion": "27.2.1"}))
        return sv

    def test_expect_build_accepts_matching_ipsw(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sv = self._write_version(tmp, "26B131")
            res = self._run(*self._inputs(tmp), "--system-version", str(sv),
                            "--expect-build", "26B131", "--dry-run")
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_expect_build_rejects_mismatched_ipsw(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sv = self._write_version(tmp, "25A1234")
            res = self._run(*self._inputs(tmp), "--system-version", str(sv),
                            "--expect-build", "26B131")
            self.assertEqual(res.returncode, 2)
            self.assertIn("expected '26B131'", res.stderr)

    def test_empty_trustcache_list_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            args = self._inputs(tmp)
            args[args.index("--trustcaches") + 1] = ","
            res = self._run(*args)
            self.assertEqual(res.returncode, 2)
            self.assertIn("--trustcaches is empty", res.stderr)


if __name__ == "__main__":
    unittest.main()
