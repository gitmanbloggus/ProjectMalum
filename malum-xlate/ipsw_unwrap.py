#!/usr/bin/env python3
"""Decode an IM4P member extracted from an Apple IPSW.

This is the executable form of INSTALL-TRACE Q2/Q3: Apple ships the vma2
kernelcache and DeviceTree as DER IM4P containers whose OCTET STRING payload is
LZFSE-compressed. This tool parses the DER (strictly, with bounds checks),
returns the declared type/description/uncompressed size, decodes the LZFSE
payload when present, and writes the result atomically.

Examples:
    ipsw_unwrap.py --in kernelcache.release.vma2.im4p --out build/work/vma2_raw.img --expect-type krnl
    ipsw_unwrap.py --in DeviceTree.vma2macosap.im4p --out build/downloads/.../DeviceTree.vma2macosap.bin --expect-type dtre

LZFSE uses the system liblzfse through ctypes (override with --lzfse-so). It is
only loaded when the payload actually needs decompression, so host tests and
uncompressed inputs do not require the library.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

LZFSE_MAGICS = (b"bvx2", b"bvxn", b"bvx1", b"bvx-")
DEFAULT_LZFSE_SO = Path(os.environ.get("MALUM_LZFSE_SO", "build/lzfse/liblzfse.so"))

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_IA5_STRING = 0x16
TAG_SEQUENCE = 0x30


class Im4pError(ValueError):
    """Malformed or unsupported IM4P container."""


@dataclass(frozen=True)
class Im4p:
    type: bytes
    description: bytes
    payload: bytes
    uncompressed_size: int | None


def _tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end) for one DER TLV at off."""
    if off >= len(buf):
        raise Im4pError("truncated DER: tag past end")
    tag = buf[off]
    off += 1
    if off >= len(buf):
        raise Im4pError("truncated DER: length past end")
    length = buf[off]
    off += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4:
            raise Im4pError(f"unsupported DER length encoding ({nbytes} bytes)")
        if off + nbytes > len(buf):
            raise Im4pError("truncated DER: long length past end")
        length = int.from_bytes(buf[off:off + nbytes], "big")
        off += nbytes
    end = off + length
    if end > len(buf):
        raise Im4pError(f"truncated DER value: need {length} bytes at {off}, have {len(buf) - off}")
    return tag, off, end


def _integers(seq_value: bytes) -> list[int]:
    """Parse the children of a DER SEQUENCE that are all INTEGERs."""
    values: list[int] = []
    pos = 0
    while pos < len(seq_value):
        tag, vstart, vend = _tlv(seq_value, pos)
        if tag != TAG_INTEGER:
            raise Im4pError(f"compression info contains tag {tag:#x}, expected INTEGER")
        if vend == vstart:
            raise Im4pError("empty INTEGER in compression info")
        values.append(int.from_bytes(seq_value[vstart:vend], "big", signed=False))
        pos = vend
    return values


def parse_im4p(raw: bytes) -> Im4p:
    """Parse a DER IM4P container. Raises Im4pError on malformed input."""
    tag, pos, end = _tlv(raw, 0)
    if tag != TAG_SEQUENCE:
        raise Im4pError(f"not a DER SEQUENCE (tag {tag:#x}); is this IM4P?")
    fields: list[tuple[int, bytes]] = []
    while pos < end:
        tag, vstart, vend = _tlv(raw, pos)
        fields.append((tag, raw[vstart:vend]))
        pos = vend
    if len(fields) < 4:
        raise Im4pError(f"IM4P has {len(fields)} fields, expected at least 4")
    if fields[0][0] != TAG_IA5_STRING or fields[0][1] != b"IM4P":
        raise Im4pError("first IM4P field is not the 'IM4P' magic")
    if fields[1][0] != TAG_IA5_STRING:
        raise Im4pError("IM4P type field is not an IA5String")
    if fields[2][0] != TAG_IA5_STRING:
        raise Im4pError("IM4P description field is not an IA5String")
    if fields[3][0] != TAG_OCTET_STRING:
        raise Im4pError("IM4P payload field is not an OCTET STRING")

    uncompressed: int | None = None
    for tag, value in fields[4:]:
        if tag == TAG_SEQUENCE:
            # Compression info: (compression type, uncompressed size, ...).
            ints = _integers(value)
            if len(ints) >= 2:
                uncompressed = ints[1]
            break
    return Im4p(fields[1][1], fields[2][1], fields[3][1], uncompressed)


class LzfseDecoder:
    """Minimal ctypes binding to liblzfse (loaded lazily)."""

    def __init__(self, so_path: Path) -> None:
        if not so_path.exists():
            raise Im4pError(
                f"liblzfse not found at {so_path}; set MALUM_LZFSE_SO or pass --lzfse-so"
            )
        lib = ctypes.CDLL(str(so_path))
        lib.lzfse_decode_scratch_size.restype = ctypes.c_size_t
        lib.lzfse_decode_buffer.restype = ctypes.c_size_t
        lib.lzfse_decode_buffer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        self._lib = lib
        self._scratch = ctypes.create_string_buffer(lib.lzfse_decode_scratch_size())

    def decode(self, src: bytes, expected_len: int) -> bytes:
        if expected_len <= 0:
            raise Im4pError("LZFSE payload needs a positive declared uncompressed size")
        dst = ctypes.create_string_buffer(expected_len + 1)
        out_n = self._lib.lzfse_decode_buffer(dst, expected_len + 1, src, len(src), self._scratch)
        if out_n != expected_len:
            raise Im4pError(f"LZFSE decode produced {out_n} bytes, expected {expected_len}")
        return dst.raw[:expected_len]


def decode(im4p: Im4p, lzfse_so: Path | None = None) -> bytes:
    """Return the decompressed payload, or the payload itself if uncompressed."""
    if im4p.payload[:4] in LZFSE_MAGICS:
        if im4p.uncompressed_size is None:
            raise Im4pError("LZFSE payload has no declared uncompressed size")
        return LzfseDecoder(lzfse_so or DEFAULT_LZFSE_SO).decode(
            im4p.payload, im4p.uncompressed_size
        )
    if im4p.uncompressed_size is not None and len(im4p.payload) != im4p.uncompressed_size:
        raise Im4pError(
            f"payload is {len(im4p.payload)} bytes but declares {im4p.uncompressed_size}"
        )
    return im4p.payload


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--in", dest="src", type=Path, required=True, help="IM4P file")
    ap.add_argument("--out", dest="dst", type=Path, required=True, help="decoded output file")
    ap.add_argument("--expect-type", default=None,
                    help="required IM4P type, e.g. krnl or dtre")
    ap.add_argument("--lzfse-so", type=Path, default=None,
                    help=f"liblzfse path (default: {DEFAULT_LZFSE_SO})")
    args = ap.parse_args()

    try:
        im4p = parse_im4p(args.src.read_bytes())
        if args.expect_type and im4p.type != args.expect_type.encode():
            raise Im4pError(
                f"IM4P type is {im4p.type.decode(errors='replace')!r}, "
                f"expected {args.expect_type!r}"
            )
        out = decode(im4p, args.lzfse_so)
    except (Im4pError, OSError) as exc:
        print(f"[IM4P] error: {exc}", file=sys.stderr)
        return 1

    args.dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(args.dst.parent), prefix=args.dst.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(out)
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tmp, 0o666 & ~umask)
        os.replace(tmp, args.dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    magic = out[:4].decode("ascii") if all(32 <= b < 127 for b in out[:4]) else ""
    print(
        f"[IM4P] {args.src.name}: type={im4p.type.decode(errors='replace')} "
        f"desc={im4p.description.decode(errors='replace')} "
        f"payload={len(im4p.payload)} B -> {len(out)} B "
        f"({'lzfse' if im4p.payload[:4] in LZFSE_MAGICS else 'raw'}"
        f"{', magic ' + magic if magic else ''}) -> {args.dst}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
