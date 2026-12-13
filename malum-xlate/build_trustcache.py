#!/usr/bin/env python3
"""Build a wrapped external TrustCache container from TC module files.

Usage: build_trustcache.py -o OUT [--extra-cdhashes HEX,...] MODULE...

Modules may be raw TrustCache v1/v2 payloads or DER IM4P containers.
All-v2 inputs are merged into one sorted module; mixed v1/v2 inputs are
packed as separate modules (see trustcache.build_external_tc).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from trustcache import build_external_tc  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="Build external TrustCache container")
    ap.add_argument("modules", nargs="+", type=Path)
    ap.add_argument("-o", "--out", type=Path, required=True)
    ap.add_argument("--extra-cdhashes", default="", help="Comma-separated 40-hex-char SHA-256 CDHashes (v2 merge only)")
    args = ap.parse_args()
    extra = [bytes.fromhex(x.strip()) for x in args.extra_cdhashes.split(",") if x.strip()]
    blob = build_external_tc([p.read_bytes() for p in args.modules], extra)
    args.out.write_bytes(blob)
    print(f"[TRUSTCACHE] Wrote {args.out} ({len(blob)} B) from {len(args.modules)} module(s)")


if __name__ == "__main__":
    main()
