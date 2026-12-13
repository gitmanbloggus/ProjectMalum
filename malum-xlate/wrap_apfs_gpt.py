#!/usr/bin/env python3
"""Wrap a raw APFS container image (NXSB) in a single-partition GPT disk image.

The partition carries the APFS type GUID (7C3457EF-0000-11AA-AA11-00306543ECAC,
stored mixed-endian per UEFI GUID encoding) so XNU's GPT scheme claims it as
an APFS container (AppleAPFSMedia) instead of an unknown partition.
"""

from __future__ import annotations

import argparse
import struct
import uuid
import zlib
from pathlib import Path

SECTOR = 512
APFS_TYPE_GUID = uuid.UUID("7C3457EF-0000-11AA-AA11-00306543ECAC")
ENTRY_COUNT = 128
ENTRY_SIZE = 128


def _header(current_lba: int, backup_lba: int, entries_lba: int,
            disk_guid: uuid.UUID, last_usable: int, entries_crc: int) -> bytes:
    h = bytearray(SECTOR)
    struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0,
                     b"EFI PART", 0x00010000, 92, 0, 0,
                     current_lba, backup_lba, 34, last_usable,
                     disk_guid.bytes_le, entries_lba, ENTRY_COUNT, ENTRY_SIZE, entries_crc)
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h[:92])) & 0xFFFFFFFF)
    return bytes(h)


def wrap_apfs_gpt(src: Path, dst: Path, name: str = "macOS27-OS", first_lba: int = 2048) -> None:
    size = src.stat().st_size
    with src.open("rb") as f:
        magic = f.read(36)[32:36]
    if magic != b"NXSB":
        raise ValueError(f"{src}: not a raw APFS container image (no NXSB magic)")
    sectors = (size + SECTOR - 1) // SECTOR
    last_lba = first_lba + sectors - 1
    total_lbas = last_lba + 34
    entry = bytearray(ENTRY_SIZE)
    entry[0:16] = APFS_TYPE_GUID.bytes_le
    entry[16:32] = uuid.uuid4().bytes_le
    struct.pack_into("<QQQ", entry, 32, first_lba, last_lba, 0)
    entry[56:56 + len(name.encode("utf-16-le"))] = name.encode("utf-16-le")
    entries = bytes(entry) + bytes(ENTRY_SIZE * (ENTRY_COUNT - 1))
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = uuid.uuid4()
    with dst.open("wb") as out:
        out.truncate(total_lbas * SECTOR)
        mbr = bytearray(SECTOR)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, min(total_lbas - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xaa"
        out.seek(0)
        out.write(bytes(mbr))
        out.seek(SECTOR)
        out.write(_header(1, total_lbas - 1, 2, disk_guid, total_lbas - 34, entries_crc))
        out.seek(2 * SECTOR)
        out.write(entries)
        out.seek(first_lba * SECTOR)
        with src.open("rb") as f:
            while chunk := f.read(8 << 20):
                out.write(chunk)
        out.seek((total_lbas - 33) * SECTOR)
        out.write(entries)
        out.seek((total_lbas - 1) * SECTOR)
        out.write(_header(total_lbas - 1, 1, total_lbas - 33, disk_guid, total_lbas - 34, entries_crc))
    print(f"[WRAP-GPT] {src.name} ({size} B) -> {dst} ({total_lbas * SECTOR} B), "
          f"partition LBA {first_lba}..{last_lba}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Wrap a raw APFS container image in a GPT disk image")
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--name", default="macOS27-OS")
    ap.add_argument("--first-lba", type=int, default=2048)
    args = ap.parse_args()
    wrap_apfs_gpt(args.src, args.dst, args.name, args.first_lba)


if __name__ == "__main__":
    main()
