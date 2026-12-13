#!/usr/bin/env python3
"""Provision a blank microSD card with the Project Malum Pi 5 GPT layout.

Layout (docs/MACOS-27-PI5-PORTING-GUIDE.md milestone 11): p1 EFI 512 MiB,
p2 macOS27-Base 3 GiB, p3 macOS27-OS 160 GiB (boot root, disk0s3),
p4 macOS27-Cryptex 8 GiB, p5 macOS27-Data (fills the card). APFS sources are
raw container images (NXSB); the BaseSystem GPT disk image is sliced at its
first partition. Online APFS expansion/volume-group steps that require a
booted system (apfs_grow) are printed as next steps, never run from here.

Dry-run by default: prints the plan and exact commands, writes nothing.
Execution requires --execute plus --i-understand-this-erases-target, a
block-device target with nothing mounted from it, and verifies every
source image (size, APFS magic) before the first write.
"""

from __future__ import annotations

import argparse
import shlex
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SECTOR = 512
ALIGN_BYTES = 1 << 20
FIRST_LBA = 2048
EF00 = "EF00"
APFS_GUID = "7C3457EF-0000-11AA-AA11-00306543ECAC"
FIRMWARE_REQUIRED = ("start4.elf", "fixup4.dat", "bootcode.bin")
FIXED_LAYOUT = [
    # name, size_bytes (None = fills remainder), sgdisk type, source key, fs kind
    ("EFI", 512 << 20, EF00, None, "vfat"),
    ("macOS27-Base", 3 << 30, APFS_GUID, "base", "apfs"),
    ("macOS27-OS", 160 << 30, APFS_GUID, "os", "apfs"),
    ("macOS27-Cryptex", 8 << 30, APFS_GUID, "cryptex", "apfs"),
    ("macOS27-Data", None, APFS_GUID, None, "blank"),
]
MIN_DATA_BYTES = 16 << 30


@dataclass(frozen=True)
class Partition:
    index: int
    name: str
    type_guid: str
    start_lba: int
    sectors: int
    source_key: str | None
    fs_kind: str

    @property
    def offset_bytes(self) -> int:
        return self.start_lba * SECTOR

    @property
    def size_bytes(self) -> int:
        return self.sectors * SECTOR

    @property
    def end_lba(self) -> int:
        return self.start_lba + self.sectors - 1


@dataclass(frozen=True)
class SourceInfo:
    path: Path
    size: int
    apfs_magic: bool
    gpt_first_lba: int | None = None
    gpt_sectors: int | None = None


def gpt_first_partition(data: bytes) -> tuple[int, int] | None:
    """(first_lba, sector_count) of GPT entry 1, or None if data is not GPT."""
    if len(data) < 1024 or data[512:520] != b"EFI PART":
        return None
    entry_lba, _n, entry_size = struct.unpack_from("<QII", data, 512 + 72)
    off = entry_lba * SECTOR
    if entry_size < 80 or off + entry_size > len(data):
        raise ValueError("truncated GPT partition entry")
    if data[off:off + 16] == bytes(16):
        return None
    first, last = struct.unpack_from("<QQ", data, off + 32)
    return first, last - first + 1


def inspect_source(path: Path) -> SourceInfo:
    if not path.is_file():
        raise ValueError(f"source image missing: {path}")
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(4096)
    gpt = gpt_first_partition(head)
    return SourceInfo(path, size, head[32:36] == b"NXSB",
                      gpt[0] if gpt else None, gpt[1] if gpt else None)


def build_plan(capacity_bytes: int, sources: dict[str, SourceInfo]) -> list[Partition]:
    usable = (capacity_bytes // ALIGN_BYTES) * ALIGN_BYTES - ALIGN_BYTES
    fixed = sum(size for _n, size, _t, _s, _f in FIXED_LAYOUT if size is not None)
    data_size = usable - fixed - FIRST_LBA * SECTOR
    if data_size < MIN_DATA_BYTES:
        raise ValueError(
            f"device too small: {capacity_bytes} B leaves {data_size} B for macOS27-Data "
            f"(need >= {MIN_DATA_BYTES} B)"
        )
    plan: list[Partition] = []
    lba = FIRST_LBA
    for idx, (name, size, type_guid, source_key, fs_kind) in enumerate(FIXED_LAYOUT, start=1):
        size_bytes = data_size if size is None else size
        sectors = size_bytes // SECTOR
        part = Partition(idx, name, type_guid, lba, sectors, source_key, fs_kind)
        if source_key is not None:
            if source_key not in sources:
                raise ValueError(f"missing source image for {name} (key {source_key!r})")
            src = sources[source_key]
            src_bytes = src.gpt_sectors * SECTOR if src.gpt_first_lba is not None else src.size
            if src_bytes > size_bytes:
                raise ValueError(
                    f"source for {name} is {src_bytes} B but partition is {size_bytes} B"
                )
            if not src.apfs_magic and src.gpt_first_lba is None:
                raise ValueError(f"source for {name} is not an APFS container (no NXSB magic): {src.path}")
        plan.append(part)
        lba += sectors
    return plan


def partition_device(target: str, index: int) -> str:
    base = Path(target).name
    sep = "p" if base[-1].isdigit() else ""
    return str(Path(target).parent / f"{base}{sep}{index}")


def build_commands(
    plan: list[Partition],
    target: str,
    sources: dict[str, SourceInfo],
    firmware_files: list[Path],
    kernel_image: Path | None,
    config_txt: Path,
    skip_data_zeroing: bool = False,
) -> list[list[str]]:
    cmds: list[list[str]] = []
    sgdisk = ["sgdisk", "-g", "-o"]  # -g: permit replacing an MBR table whose entries overlap the new backup GPT
    for part in plan:
        sgdisk += [
            f"--new={part.index}:{part.start_lba}:{part.end_lba}",
            f"--typecode={part.index}:{part.type_guid}",
            f"--change-name={part.index}:{part.name}",
        ]
    sgdisk.append(target)
    cmds.append(sgdisk)
    cmds.append(["partprobe", target])
    efi_dev = partition_device(target, plan[0].index)
    cmds.append(["mkfs.vfat", "-F", "32", "-n", "EFI", efi_dev])
    mnt = "/tmp/malum-efi-mnt"
    cmds.append(["mkdir", "-p", mnt])
    cmds.append(["mount", efi_dev, mnt])
    for f in firmware_files:
        cmds.append(["cp", str(f), mnt + "/"])
    cmds.append(["cp", str(config_txt), mnt + "/config.txt"])
    if kernel_image is not None:
        cmds.append(["cp", str(kernel_image), mnt + "/kernel_2712.img"])
    cmds.append(["umount", mnt])
    for part in plan[1:]:
        if part.source_key is None:
            if part.fs_kind == "blank" and not skip_data_zeroing:
                cmds.append([
                    "dd", "if=/dev/zero", f"of={target}", "bs=1M",
                    f"seek={part.offset_bytes // ALIGN_BYTES}",
                    f"count={part.size_bytes // ALIGN_BYTES}", "conv=notrunc", "status=progress",
                ])
            continue
        src = sources[part.source_key]
        if src.gpt_first_lba is not None:
            # Slice partition 1 out of a GPT disk image, sector-exact.
            dd = ["dd", f"if={src.path}", f"of={target}", "bs=512",
                  f"seek={part.offset_bytes // SECTOR}", f"skip={src.gpt_first_lba}",
                  f"count={src.gpt_sectors}", "conv=notrunc", "status=progress"]
        else:
            dd = ["dd", f"if={src.path}", f"of={target}", "bs=1M",
                  f"seek={part.offset_bytes // ALIGN_BYTES}", "conv=notrunc", "status=progress"]
        cmds.append(dd)
    return cmds


def assert_target_safe(target: str, mounts_text: str) -> None:
    for line in mounts_text.splitlines():
        src = line.split()[0] if line.split() else ""
        if src == target or src.startswith(target):
            raise ValueError(f"refusing to erase {target}: {src} is mounted ({line.strip()})")


NEXT_STEPS = """\
Next on-device steps (not run by this script):
  1. Boot BaseSystem from p2 (rd=disk0s2 variant, see malum-xlate/patch_boot12_tc.py).
  2. Expand p3 online and create Preboot/VM/Data volumes plus the APFS volume
     group with malum-xlate/apfs_grow.c (guide milestone 11), and populate
     Preboot/Cryptexes/OS from the SystemOS image on p4.
  3. Repack the kernel for the OS root (malum-xlate/malum_pack.py --root-dev disk0s3
     --trustcaches <all modules>) and copy kernel_2712.img onto the EFI partition."""


def block_device_size(path: str) -> int:
    import os
    fd = os.open(path, os.O_RDONLY)
    try:
        return os.lseek(fd, 0, os.SEEK_END)
    finally:
        os.close(fd)


def main() -> None:
    ap = argparse.ArgumentParser(description="Provision a blank SD card with the Project Malum GPT layout (dry-run by default)")
    ap.add_argument("--target", default="/dev/sdX", help="whole-disk block device (dry-run placeholder allowed)")
    ap.add_argument("--capacity-bytes", type=int, default=None, help="override device capacity (dry-run with placeholder target)")
    ap.add_argument("--base-image", type=Path, required=True, help="BaseSystem GPT disk image or raw APFS container")
    ap.add_argument("--os-image", type=Path, required=True, help="raw APFS OS container image (141-12228)")
    ap.add_argument("--cryptex-image", type=Path, required=True, help="raw APFS Cryptex1,SystemOS image (141-12293)")
    ap.add_argument("--firmware-dir", type=Path, default=None, help="Pi firmware files (start4.elf, fixup4.dat, bootcode.bin, ...)")
    ap.add_argument("--kernel-image", type=Path, default=None, help="kernel_2712.img packed by malum_pack.py")
    ap.add_argument("--config", type=Path, default=Path(__file__).resolve().parents[2] / "malum-xlate" / "config.pi5.txt")
    ap.add_argument("--execute", action="store_true", help="actually write to the target (requires --i-understand-this-erases-target)")
    ap.add_argument("--i-understand-this-erases-target", action="store_true")
    ap.add_argument("--skip-data-zeroing", action="store_true", help="leave the Data partition contents untouched instead of zeroing it")
    args = ap.parse_args()

    try:
        sources = {
            "base": inspect_source(args.base_image),
            "os": inspect_source(args.os_image),
            "cryptex": inspect_source(args.cryptex_image),
        }
        firmware_files: list[Path] = []
        if args.firmware_dir is not None:
            missing = [n for n in FIRMWARE_REQUIRED if not (args.firmware_dir / n).is_file()]
            if missing:
                raise ValueError(f"firmware dir {args.firmware_dir} is missing: {', '.join(missing)}")
            firmware_files = sorted(p for p in args.firmware_dir.iterdir() if p.is_file())
        if args.kernel_image is not None and not args.kernel_image.is_file():
            raise ValueError(f"kernel image missing: {args.kernel_image}")
        if not args.config.is_file():
            raise ValueError(f"config.txt missing: {args.config}")
        capacity = args.capacity_bytes
        if capacity is None and not args.execute and not Path(args.target).exists():
            capacity = 256_000_000_000  # dry-run placeholder: nominal 256 GB card
        if capacity is None:
            capacity = block_device_size(args.target)
        plan = build_plan(capacity, sources)
    except (ValueError, OSError) as exc:
        raise SystemExit(f"ERROR: {exc}") from exc

    commands = build_commands(plan, args.target, sources, firmware_files,
                              args.kernel_image, args.config, args.skip_data_zeroing)
    print(f"Target: {args.target} ({capacity} B)")
    for part in plan:
        src = sources[part.source_key].path if part.source_key else "-"
        print(f"  p{part.index} {part.name:<16s} {part.type_guid} "
              f"LBA {part.start_lba}..{part.end_lba} ({part.size_bytes / 2**30:.2f} GiB) src={src}")
    if not args.execute:
        print("\nDRY RUN — commands that --execute would run:")
        for cmd in commands:
            print("  " + shlex.join(cmd))
        print("\n" + NEXT_STEPS)
        return

    if not args.i_understand_this_erases_target:
        raise SystemExit("ERROR: --execute requires --i-understand-this-erases-target")
    if args.firmware_dir is None:
        raise SystemExit("ERROR: --execute requires --firmware-dir with Pi firmware files")
    if args.kernel_image is None:
        raise SystemExit("ERROR: --execute requires --kernel-image (kernel_2712.img from malum_pack.py)")
    for tool in ("sgdisk", "partprobe", "mkfs.vfat", "mount", "umount", "dd"):
        if shutil.which(tool) is None:
            raise SystemExit(f"ERROR: required tool not found in PATH: {tool}")
    import os, stat
    if not stat.S_ISBLK(os.stat(args.target).st_mode):
        raise SystemExit(f"ERROR: target is not a block device: {args.target}")
    try:
        assert_target_safe(args.target, Path("/proc/mounts").read_text())
    except ValueError as exc:
        raise SystemExit(f"ERROR: {exc}") from exc
    for cmd in commands:
        print("+ " + shlex.join(cmd), flush=True)
        subprocess.run(cmd, check=True)


if __name__ == "__main__":
    main()
