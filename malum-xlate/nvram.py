#!/usr/bin/env python3
"""Empty CHRP-v2 NVRAM bank image for the nvram-proxy-data DT property.

Layout per bank (partition header: sig, checksum, u16le length in 16-byte
blocks, 12-byte name — the folded-sum checksum and field semantics follow
XNU's IONVRAM.cpp / the CHRP spec):

  [0x00,0x20)            Apple header partition (sig 0x5a, name "nvram",
                         generation=1 at +0x14, adler32 at +0x10 over [0x14:])
  [0x20,common_end)      common partition (sig 0x70, "common"/"2common")
  [common_end,bank_size) free partition (sig 0x7f, "wwwwwwwwwwww")

XNU's proxy path walks partitions by name/length and requires a sane common
partition; an all-zero bank is rejected by that walk, hence the headers.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

_APPLE_SIG = 0x5A
_SYSTEM_SIG = 0x70
_FREE_SIG = 0x7F
_APPLE_HEADER_SIZE = 0x20


@dataclass(frozen=True)
class NVRAMBootSpec:
    format: str
    bank_size: int
    bank_count: int
    common_end: int

    def __post_init__(self) -> None:
        if self.format not in ("chrp-v1", "chrp-v2"):
            raise ValueError(f"unsupported NVRAM format: {self.format!r}")
        if self.bank_size % 16 or self.bank_size == 0:
            raise ValueError(f"bank_size must be a non-zero multiple of 16: {self.bank_size}")
        if self.bank_count < 1:
            raise ValueError(f"bank_count must be >= 1: {self.bank_count}")
        if self.common_end % 16 or not (_APPLE_HEADER_SIZE + 16 <= self.common_end <= self.bank_size - 16):
            raise ValueError(
                f"common_end must be a multiple of 16 within [{_APPLE_HEADER_SIZE + 16}, "
                f"{self.bank_size - 16}]: {self.common_end}"
            )


def _partition(sig: int, name: str, size: int) -> bytes:
    if size % 16 or size < 16 or len(name) > 12:
        raise ValueError(f"invalid CHRP partition {name!r} size {size}")
    length = size // 16
    header = struct.pack("<BBH12s", sig, 0, length, name.encode("latin1"))
    cksum = sig + (length & 0xFF) + (length >> 8) + sum(header[4:])
    while cksum >> 8:
        cksum = (cksum & 0xFF) + (cksum >> 8)
    return header[:1] + bytes([cksum]) + header[2:] + bytes(size - 16)


def _empty_bank(spec: NVRAMBootSpec) -> bytes:
    common_name = "2common" if spec.format == "chrp-v2" else "common"
    bank = bytearray(
        _partition(_APPLE_SIG, "nvram", _APPLE_HEADER_SIZE)
        + _partition(_SYSTEM_SIG, common_name, spec.common_end - _APPLE_HEADER_SIZE)
        + _partition(_FREE_SIG, "wwwwwwwwwwww", spec.bank_size - spec.common_end)
    )
    struct.pack_into("<I", bank, 0x14, 1)  # generation
    struct.pack_into("<I", bank, 0x10, zlib.adler32(bytes(bank[0x14:])) & 0xFFFFFFFF)
    return bytes(bank)


def empty_bank(spec: NVRAMBootSpec) -> bytes:
    """Return bank_count concatenated empty CHRP banks (bank_size each)."""
    return _empty_bank(spec) * spec.bank_count
