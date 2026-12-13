#!/usr/bin/env python3
"""External TrustCache container construction for XNU (kern_trustcache).

Container format: u32 module_count, u32 module_offsets[], then modules,
each 16-byte aligned. A module is a raw TrustCache v1/v2 payload, optionally
DER/IM4P-wrapped on input. When every module is v2 they are merged into a
single sorted module (duplicate CDHashes dropped, constraint category
cleared) as in malum_pack.py's historical behavior; mixed v1/v2 inputs are
packed as separate raw modules instead of being silently altered.
"""

from __future__ import annotations

import struct


def unwrap_im4p(raw: bytes) -> bytes:
    """Return the OCTET STRING payload of a DER IM4P container, else raw unchanged."""
    if len(raw) >= 4 and struct.unpack_from("<I", raw, 0)[0] in (1, 2):
        return raw
    if raw[:1] != b"\x30":
        return raw

    def tlv(b: bytes, o: int) -> tuple[int, int, int]:
        tag = b[o]
        o += 1
        length = b[o]
        o += 1
        if length & 0x80:
            nb = length & 0x7F
            length = int.from_bytes(b[o:o + nb], "big")
            o += nb
        return tag, o, o + length

    _, pos, end = tlv(raw, 0)
    elems = []
    while pos < end:
        tag, vstart, vend = tlv(raw, pos)
        elems.append((tag, raw[vstart:vend]))
        pos = vend
    if len(elems) < 4 or elems[0][1] != b"IM4P" or elems[3][0] != 0x04:
        raise ValueError("not an IM4P trustcache container")
    return elems[3][1]


def is_tc_v2(module: bytes) -> bool:
    return len(module) >= 24 and struct.unpack_from("<I", module, 0)[0] == 2


def merge_tc_v2(modules: list[bytes], extra_cdhashes: list[bytes] = ()) -> bytes:
    """Merge TCv2 modules into one sorted module (one entry per CDHash)."""
    if not modules or not all(is_tc_v2(m) for m in modules):
        raise ValueError("merge_tc_v2 requires at least one TCv2 module")
    by_hash: dict[bytes, bytes] = {}
    base_uuid = modules[0][4:20]
    for module in modules:
        count = struct.unpack_from("<I", module, 20)[0]
        if len(module) != 24 + count * 24:
            raise ValueError(f"unexpected TCv2 size {len(module)} for {count} entries")
        for i in range(count):
            entry = module[24 + i * 24:24 + (i + 1) * 24]
            # Clear constraint_category so unsealed binaries do not hit
            # launch-constraint violations, keeping platform trust.
            by_hash.setdefault(entry[:20], entry[:22] + b"\x00\x00")
    for cdhash in extra_cdhashes:
        if len(cdhash) != 20:
            raise ValueError(f"extra CDHash must be 20 bytes: {cdhash.hex()}")
        by_hash[cdhash] = cdhash + bytes([2, 0, 0, 0])
    entries = [by_hash[k] for k in sorted(by_hash)]
    return struct.pack("<I", 2) + base_uuid + struct.pack("<I", len(entries)) + b"".join(entries)


def merge_tc_v1(modules: list[bytes]) -> bytes:
    """Merge TCv1 modules (24-byte header, 22-byte entries) into one module."""
    if not modules:
        raise ValueError("merge_tc_v1 requires at least one TCv1 module")
    entries: list[bytes] = []
    for module in modules:
        if len(module) < 24 or struct.unpack_from("<I", module, 0)[0] != 1:
            raise ValueError("not a TCv1 module")
        count = struct.unpack_from("<I", module, 20)[0]
        body = module[24:]
        if len(body) != count * 22:
            raise ValueError(f"unexpected TCv1 size {len(module)} for {count} entries")
        entries.extend(body[i * 22:(i + 1) * 22] for i in range(count))
    return struct.pack("<I", 1) + modules[0][4:20] + struct.pack("<I", len(entries)) + b"".join(entries)


def build_external_tc(modules: list[bytes], extra_cdhashes: list[bytes] = ()) -> bytes:
    """Build the wrapped external TrustCache container from raw/IM4P modules.

    XNU loads only module indices 0 and 1 (higher indices are skipped as
    engineering trustcaches), so the container holds at most two modules:
    all v2 inputs merged into module 0, all v1 inputs combined into module 1.
    """
    if not modules:
        raise ValueError("no trustcache modules given")
    unwrapped = [unwrap_im4p(m) for m in modules]
    v2 = [m for m in unwrapped if is_tc_v2(m)]
    v1 = [m for m in unwrapped if not is_tc_v2(m)]
    if extra_cdhashes and not v2:
        raise ValueError("extra CDHashes require at least one TCv2 module")
    final: list[bytes] = []
    if v2:
        final.append(merge_tc_v2(v2, extra_cdhashes))
    if v1:
        final.append(merge_tc_v1(v1))
    if len(final) == 1 and v2 and not v1:
        return struct.pack("<II", 1, 8) + final[0]
    header_size = 4 + 4 * len(final)
    offsets: list[int] = []
    blob = bytearray()
    for module in final:
        blob += bytes((-(header_size + len(blob))) % 16)
        offsets.append(header_size + len(blob))
        blob += module
    return struct.pack(f"<I{len(final)}I", len(final), *offsets) + bytes(blob)
