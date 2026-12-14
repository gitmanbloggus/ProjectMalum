#!/usr/bin/env python3
"""Unit tests for malum-xlate/ipsw_unwrap.py (synthetic IM4P containers only)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "malum-xlate"))

import ipsw_unwrap  # noqa: E402

SCRIPT = REPO_ROOT / "malum-xlate" / "ipsw_unwrap.py"


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _ia5(text: bytes) -> bytes:
    return _tlv(0x16, text)


def _octets(value: bytes) -> bytes:
    return _tlv(0x04, value)


def _integer(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return _tlv(0x02, body)


def _im4p(payload: bytes, *, magic: bytes = b"IM4P", typ: bytes = b"krnl",
          desc: bytes = b"test", compression: tuple[int, int] | None = None) -> bytes:
    fields = [_ia5(magic), _ia5(typ), _ia5(desc), _octets(payload)]
    if compression is not None:
        fields.append(_tlv(0x30, _integer(compression[0]) + _integer(compression[1])))
    return _tlv(0x30, b"".join(fields))


class ParseIm4pTests(unittest.TestCase):
    def test_parses_all_fields_and_declared_size(self) -> None:
        payload = b"\x01\x02\x03" * 60  # > 127 bytes -> long-form DER length
        parsed = ipsw_unwrap.parse_im4p(_im4p(payload, compression=(3, len(payload))))
        self.assertEqual(parsed.type, b"krnl")
        self.assertEqual(parsed.description, b"test")
        self.assertEqual(parsed.payload, payload)
        self.assertEqual(parsed.uncompressed_size, len(payload))

    def test_compression_info_absent_leaves_size_none(self) -> None:
        parsed = ipsw_unwrap.parse_im4p(_im4p(b"abc"))
        self.assertIsNone(parsed.uncompressed_size)

    def test_rejects_non_im4p_magic(self) -> None:
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.parse_im4p(_im4p(b"abc", magic=b"XXXX"))

    def test_rejects_truncated_der(self) -> None:
        good = _im4p(b"abcdef", compression=(3, 6))
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.parse_im4p(good[:-3])

    def test_rejects_non_sequence(self) -> None:
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.parse_im4p(_octets(b"not a sequence"))

    def test_rejects_bad_compression_info(self) -> None:
        bad = _tlv(0x30, _ia5(b"IM4P") + _ia5(b"krnl") + _ia5(b"d")
                   + _octets(b"x") + _tlv(0x30, _ia5(b"not-an-integer")))
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.parse_im4p(bad)


class DecodeTests(unittest.TestCase):
    def test_uncompressed_payload_passes_through(self) -> None:
        payload = b"plain-data"
        parsed = ipsw_unwrap.parse_im4p(_im4p(payload, compression=(0, len(payload))))
        self.assertEqual(ipsw_unwrap.decode(parsed), payload)

    def test_uncompressed_size_mismatch_is_rejected(self) -> None:
        parsed = ipsw_unwrap.parse_im4p(_im4p(b"abc", compression=(0, 99)))
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.decode(parsed)

    def test_lzfse_without_declared_size_is_rejected(self) -> None:
        # Does not load liblzfse: the declared size is validated first.
        parsed = ipsw_unwrap.parse_im4p(_im4p(b"bvx2" + b"\x00" * 32))
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.decode(parsed)

    def test_missing_lzfse_library_is_reported(self) -> None:
        payload = b"bvx2" + b"\x00" * 32
        parsed = ipsw_unwrap.parse_im4p(_im4p(payload, compression=(3, 128)))
        with self.assertRaises(ipsw_unwrap.Im4pError):
            ipsw_unwrap.decode(parsed, Path("/nonexistent/liblzfse.so"))


class CliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), *args],
                              capture_output=True, text=True)

    def test_writes_output_and_enforces_type(self) -> None:
        payload = b"dt-payload" * 20
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "dt.im4p"
            dst = Path(tmp) / "dt.bin"
            src.write_bytes(_im4p(payload, typ=b"dtre", compression=(0, len(payload))))
            ok = self._run("--in", str(src), "--out", str(dst), "--expect-type", "dtre")
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(dst.read_bytes(), payload)
            self.assertIn("type=dtre", ok.stdout)

            bad = self._run("--in", str(src), "--out", str(Path(tmp) / "x.bin"),
                            "--expect-type", "krnl")
            self.assertEqual(bad.returncode, 1)
            self.assertIn("expected 'krnl'", bad.stderr)

    def test_malformed_input_fails_without_writing_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "bad.im4p"
            dst = Path(tmp) / "out.bin"
            src.write_bytes(b"\x30\x03\x16\x01A")
            res = self._run("--in", str(src), "--out", str(dst))
            self.assertEqual(res.returncode, 1)
            self.assertFalse(dst.exists())


if __name__ == "__main__":
    unittest.main()
