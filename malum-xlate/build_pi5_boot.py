#!/usr/bin/env python3
"""Build a Pi 5 boot image from Apple IPSW members in one reproducible command.

This replaces the manual sequence documented in docs/TAKEOVER-PROGRESS.md
("Chain steps verified"). Stages:

  1. unwrap the kernelcache IM4P  -> <work>/vma2_raw.img
  2. unwrap the DeviceTree IM4P   -> <downloads>/DeviceTree.vma2macosap.bin
  3. translate arm64e -> ARMv8.2-A -> <work>/vma2_arm64.img
  4. inject the EL1 shim + one-time patches -> <work>/vma2_arm64_e.img
  5. build and inject the C++20 kext        (in place on vma2_arm64_e.img)
  6. pack the Pi 5 boot image (stage-1 + EL2 + TrustCache + DT + boot-args + kernelcache)

Every stage is a subprocess with an explicit argv (no shell), inherits the
caller's environment plus MALUM_WORK_DIR/MALUM_DOWNLOADS_DIR, and a stage
failure aborts the build with its exit status.

Examples:
    build_pi5_boot.py --kernelcache-im4p kc.im4p --device-tree-im4p dt.im4p \\
        --trustcaches a.tc,b.tc,... --root-dev disk0s3 --out build/work/kernel_2712.img
    build_pi5_boot.py ... --dry-run        # print the stage plan without running
"""

from __future__ import annotations

import argparse
import os
import plistlib
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_WORK = Path(os.environ.get("MALUM_WORK_DIR", "build/work"))
DEFAULT_DOWNLOADS = Path(
    os.environ.get("MALUM_DOWNLOADS_DIR", "build/downloads/macos27-27.2.1-26B131")
)
PYTHON = sys.executable or "python3"


@dataclass(frozen=True)
class Stage:
    name: str
    argv: tuple[str, ...]


def build_stages(
    *,
    kernelcache: Path,
    device_tree: Path,
    trustcaches: list[Path],
    out: Path,
    work: Path,
    downloads: Path,
    root_dev: str,
    extra_args: str,
    mem_gb: int,
    lzfse_so: Path | None,
    build_dir: Path,
    random_seed: str | None = None,
    python: str = PYTHON,
) -> list[Stage]:
    """Return the ordered stage plan. Pure function: no side effects."""
    raw = work / "vma2_raw.img"
    translated = work / "vma2_arm64.img"
    injected = work / "vma2_arm64_e.img"
    dt_bin = downloads / "DeviceTree.vma2macosap.bin"

    def unwrap(src: Path, dst: Path, expect: str) -> Stage:
        argv = [python, str(REPO / "malum-xlate" / "ipsw_unwrap.py"),
                "--in", str(src), "--out", str(dst), "--expect-type", expect]
        if lzfse_so is not None:
            argv += ["--lzfse-so", str(lzfse_so)]
        return Stage(f"unwrap {dst.name}", tuple(argv))

    pack_argv = [
        python, str(REPO / "malum-xlate" / "malum_pack.py"),
        "--trustcaches", ",".join(str(p) for p in trustcaches),
        "--root-dev", root_dev, "--extra-args", extra_args,
        "--mem-gb", str(mem_gb), "--out", str(out),
    ]
    if random_seed is not None:
        pack_argv += ["--random-seed", random_seed]

    stages = [
        unwrap(kernelcache, raw, "krnl"),
        unwrap(device_tree, dt_bin, "dtre"),
        Stage("translate arm64e -> ARMv8.2-A", (
            python, str(REPO / "malum-xlate" / "malum_xlate.py"),
            "--in", str(raw), "--out", str(translated),
        )),
        Stage("inject EL1 shim + one-time patches", (
            python, str(REPO / "malum-xlate" / "inject_el1_shim.py"),
            "--kc-in", str(translated), "--kc-out", str(injected), "--work-dir", str(work),
        )),
        Stage("build + inject C++20 kext", (
            python, str(REPO / "malum-kext" / "build_malum_kext.py"),
            "--kc-ref", str(translated), "--kc-in", str(injected),
            "--kc-out", str(injected), "--build-dir", str(build_dir),
        )),
        Stage("pack Pi 5 boot image", tuple(pack_argv)),
    ]
    return stages


def _fail(msg: str) -> int:
    print(f"[BUILD] error: {msg}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kernelcache-im4p", type=Path, required=True,
                    help="kernelcache.release.vma2 (IM4P)")
    ap.add_argument("--device-tree-im4p", type=Path, required=True,
                    help="DeviceTree.vma2macosap.im4p")
    ap.add_argument("--trustcaches", required=True,
                    help="comma-separated TrustCache files to merge into the External TrustCache")
    ap.add_argument("--out", type=Path, required=True, help="output boot image")
    ap.add_argument("--root-dev", default="disk0s3", help="XNU rd= device")
    ap.add_argument("--extra-args", default="ravyn_pi5=1", help="extra XNU boot-args")
    ap.add_argument("--mem-gb", type=int, default=7, choices=[3, 7])
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--downloads-dir", type=Path, default=DEFAULT_DOWNLOADS,
                    help="where DeviceTree.vma2macosap.bin is written for the packer")
    ap.add_argument("--build-dir", type=Path, default=None,
                    help="kext build directory (default: <work>/malum-kext)")
    ap.add_argument("--lzfse-so", type=Path, default=None,
                    help="liblzfse path for the unwrap stage (default: MALUM_LZFSE_SO or build/lzfse/liblzfse.so)")
    ap.add_argument("--random-seed", default=None,
                    help="512 hex chars fixing the DT random-seed for byte-identical rebuilds; "
                         "test/reproducibility use only (default: fresh entropy per image)")
    ap.add_argument("--system-version", type=Path, default=None,
                    help="SystemVersion.plist to validate (default: <downloads>/SystemVersion.plist if present)")
    ap.add_argument("--expect-build", default=None,
                    help="required ProductBuildVersion, e.g. 26B131; refuses mismatched inputs")
    ap.add_argument("--dry-run", action="store_true", help="print the stage plan and exit")
    args = ap.parse_args(argv)

    tcs = [Path(p) for p in args.trustcaches.split(",") if p]
    if not tcs:
        return _fail("--trustcaches is empty")

    for label, path in [("kernelcache", args.kernelcache_im4p),
                        ("device tree", args.device_tree_im4p),
                        *[(f"trustcache {p.name}", p) for p in tcs]]:
        if not path.is_file() or path.stat().st_size == 0:
            return _fail(f"missing or empty {label}: {path}")

    if args.expect_build is not None:
        sv = args.system_version or (args.downloads_dir / "SystemVersion.plist")
        if not sv.is_file():
            return _fail(f"--expect-build given but {sv} is missing")
        try:
            with sv.open("rb") as fh:
                build = str(plistlib.load(fh).get("ProductBuildVersion", ""))
        except (plistlib.InvalidFileException, OSError) as exc:
            return _fail(f"cannot read {sv}: {exc}")
        if build != args.expect_build:
            return _fail(f"IPSW build is {build or 'unknown'!r}, expected {args.expect_build!r}")

    build_dir = args.build_dir or (args.work_dir / "malum-kext")
    stages = build_stages(
        kernelcache=args.kernelcache_im4p,
        device_tree=args.device_tree_im4p,
        trustcaches=tcs,
        out=args.out,
        work=args.work_dir,
        downloads=args.downloads_dir,
        root_dev=args.root_dev,
        extra_args=args.extra_args,
        mem_gb=args.mem_gb,
        lzfse_so=args.lzfse_so,
        build_dir=build_dir,
        random_seed=args.random_seed,
    )

    env = dict(os.environ)
    env["MALUM_WORK_DIR"] = str(args.work_dir)
    env["MALUM_DOWNLOADS_DIR"] = str(args.downloads_dir)

    if args.dry_run:
        for i, stage in enumerate(stages, 1):
            print(f"[BUILD] {i}/{len(stages)} {stage.name}")
            print("        " + " ".join(stage.argv))
        print(f"[BUILD] dry run only; output would be {args.out}")
        return 0

    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.downloads_dir.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    build_dir.mkdir(parents=True, exist_ok=True)

    for i, stage in enumerate(stages, 1):
        print(f"[BUILD] {i}/{len(stages)} {stage.name}", flush=True)
        proc = subprocess.run(list(stage.argv), env=env)
        if proc.returncode != 0:
            print(f"[BUILD] stage failed ({proc.returncode}): {stage.name}", file=sys.stderr)
            return proc.returncode

    if not args.out.is_file() or args.out.stat().st_size == 0:
        return _fail(f"pack reported success but {args.out} is missing")
    print(f"[BUILD] done: {args.out} ({args.out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
