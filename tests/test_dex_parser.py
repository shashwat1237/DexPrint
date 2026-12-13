"""Unit tests for the pure-Python DEX binary parser."""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from engine.dex_parser import compute_obfuscation_ratio, parse_dex, read_uleb128
from engine.models import ParseWarning


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def build_minimal_dex(
    strings: list[str],
    type_indices: list[int],
    class_type_indices: list[int],
    version: str = "035",
) -> bytes:
    """Programmatically construct a valid minimal binary DEX buffer."""
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    class_defs_off = type_ids_off + len(type_indices) * 4
    data_off = class_defs_off + len(class_type_indices) * 32

    string_data_parts: list[bytes] = []
    string_offsets: list[int] = []
    cur_off = data_off
    for s in strings:
        string_offsets.append(cur_off)
        utf8_bytes = s.encode("utf-8")
        entry = _encode_uleb128(len(s)) + utf8_bytes + b"\x00"
        string_data_parts.append(entry)
        cur_off += len(entry)

    data_blob = b"".join(string_data_parts)
    file_size = data_off + len(data_blob)

    string_ids_blob = struct.pack(f"<{len(string_offsets)}I", *string_offsets) if string_offsets else b""
    type_ids_blob = struct.pack(f"<{len(type_indices)}I", *type_indices) if type_indices else b""
    class_defs_blob = b"".join(
        struct.pack("<8I", c_idx, 0x0001, 0xFFFFFFFF, 0, 0, 0, 0, 0)
        for c_idx in class_type_indices
    )

    magic = f"dex\n{version}\x00".encode("ascii")
    # Build header with placeholder checksum/sig
    body_without_magic_csum_sig = (
        struct.pack(
            "<20I",
            file_size,
            header_size,
            0x12345678,
            0,
            0,
            0,
            len(strings),
            string_ids_off if strings else 0,
            len(type_indices),
            type_ids_off if type_indices else 0,
            0,
            0,
            0,
            0,
            0,
            0,
            len(class_type_indices),
            class_defs_off if class_type_indices else 0,
            len(data_blob),
            data_off,
        )
        + string_ids_blob
        + type_ids_blob
        + class_defs_blob
        + data_blob
    )

    sig = hashlib.sha1(body_without_magic_csum_sig).digest()
    checksum = zlib.adler32(sig + body_without_magic_csum_sig) & 0xFFFFFFFF
    return magic + struct.pack("<I", checksum) + sig + body_without_magic_csum_sig


def test_read_uleb128_roundtrip() -> None:
    for val in (0, 1, 127, 128, 16384, 2_097_151):
        enc = _encode_uleb128(val)
        decoded, next_off = read_uleb128(enc + b"\xff", 0)
        assert decoded == val
        assert next_off == len(enc)


def test_parse_minimal_dex_v035_and_v039() -> None:
    strings = [
        "Ljava/lang/Object;",
        "Lcom/example/app/MainActivity;",
        "Lio/sentry/Sentry;",
        "Lcom/app/a;",
        "https://sentry.io/api/123/store/",
    ]
    type_indices = [0, 1, 2, 3]
    class_type_indices = [0, 1, 2, 3]

    for ver in ("035", "039"):
        dex_bytes = build_minimal_dex(strings, type_indices, class_type_indices, version=ver)
        warnings: list[ParseWarning] = []
        stats = parse_dex(dex_bytes, filename="classes.dex", warnings=warnings)

        assert stats.version == ver
        assert stats.string_count == len(strings)
        assert stats.type_count == len(type_indices)
        assert stats.class_count == len(class_type_indices)
        assert stats.strings == strings
        assert "Lcom/example/app/MainActivity;" in stats.class_descriptors
        assert "https://sentry.io/api/123/store/" in stats.strings
        # Non-stdlib classes: MainActivity (clean), Sentry (clean; root 'io' ignored), Lcom/app/a; (obfuscated) -> 1/3
        assert abs(stats.obfuscation_ratio - (1.0 / 3.0)) < 1e-6
        assert warnings == []


def test_obfuscation_ratio_rules() -> None:
    descs = [
        "Ljava/lang/String;",  # excluded stdlib
        "Landroidx/core/app/ActivityCompat;",  # excluded stdlib
        "Lio/sentry/Sentry;",  # clean (root TLD 'io' is allowed)
        "Lcom/example/a/Helper;",  # obfuscated (non-root segment 'a' len <= 2)
        "La/b/c;",  # obfuscated (simple name 'c' len <= 2)
        "Lcom/myapp/LoginActivity$1;",  # clean (outer class LoginActivity > 2)
    ]
    ratio = compute_obfuscation_ratio(descs)
    assert abs(ratio - 0.5) < 1e-6


def test_corrupt_dex_handling() -> None:
    with pytest.raises(ValueError):
        parse_dex(b"dex\n035\x00short")

    with pytest.raises(ValueError):
        parse_dex(b"BADMAGIC" + b"\x00" * 120)

    # Wrong endianness
    bad_endian = bytearray(build_minimal_dex(["La;"], [0], [0]))
    struct.pack_into("<I", bad_endian, 40, 0x78563412)
    with pytest.raises(ValueError):
        parse_dex(bytes(bad_endian))

    # Malformed huge string_ids_size is clamped safely with warning
    clamped = bytearray(build_minimal_dex(["La;"], [0], [0]))
    struct.pack_into("<I", clamped, 56, 999_999)
    warnings: list[ParseWarning] = []
    stats = parse_dex(bytes(clamped), warnings=warnings)
    assert stats.string_count >= 1
    assert any(w.warning_code == "DEX_STRING_TABLE_CLAMPED" for w in warnings)
