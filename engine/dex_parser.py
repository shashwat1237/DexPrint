"""Pure-Python Dalvik Executable (DEX v035-v041) binary parser."""

from __future__ import annotations

import hashlib
import struct
from typing import Iterable

from engine.models import DexStats, ParseWarning

DEX_HEADER_FORMAT = "<8sI20s20I"
DEX_HEADER_SIZE = 112
DEX_ENDIAN_CONSTANT = 0x12345678
SUPPORTED_DEX_VERSIONS = frozenset({"035", "036", "037", "038", "039", "040", "041"})

MAX_STRING_IDS = 1_500_000
MAX_TYPE_IDS = 500_000
MAX_CLASS_DEFS = 500_000

_UNPACK_UINT32_ITER = struct.Struct("<I").iter_unpack
_UNPACK_CLASS_DEF_IDX_ITER = struct.Struct("<I28x").iter_unpack

STDLIB_PREFIXES = (
    "Ljava/",
    "Ljavax/",
    "Landroid/",
    "Landroidx/",
    "Lkotlin/",
    "Ldalvik/",
)


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """Read an unsigned LEB128 integer from `data` starting at `offset`.

    Returns `(value, next_offset)`. Raises `ValueError` on EOF or overflow (>5 bytes).
    """
    n = len(data)
    if offset < n:
        b0 = data[offset]
        if b0 < 0x80:
            return b0, offset + 1

    result = 0
    shift = 0
    for _ in range(5):
        if offset >= n:
            raise ValueError(f"Unexpected EOF reading ULEB128 at offset {offset}")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
    raise ValueError(f"ULEB128 overflow (>5 bytes) near offset {offset}")


def decode_mutf8(raw: bytes) -> str:
    """Decode Android Modified UTF-8 bytes into a Python str safely."""
    if b"\xc0" in raw and b"\xc0\x80" in raw:
        raw = raw.replace(b"\xc0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return (
                raw.decode("utf-8", errors="surrogatepass")
                .encode("utf-16-le", errors="surrogatepass")
                .decode("utf-16-le", errors="replace")
            )
        except Exception:
            return raw.decode("utf-8", errors="replace")


def compute_obfuscation_ratio(class_descriptors: Iterable[str]) -> float:
    """Compute fraction of non-stdlib classes with short (<=2 char) class or non-root package names."""
    total = 0
    obfuscated = 0
    for desc in class_descriptors:
        if not desc or desc[0] != "L" or desc[-1] != ";":
            continue
        if desc.startswith(STDLIB_PREFIXES):
            continue
        total += 1
        body = desc[1:-1]
        if not body:
            continue
        slash_idx = body.rfind("/")
        if slash_idx == -1:
            simple_outer = body.split("$", 1)[0] if "$" in body else body
            if len(simple_outer) <= 2:
                obfuscated += 1
            continue

        simple = body[slash_idx + 1 :]
        simple_outer = simple.split("$", 1)[0] if "$" in simple else simple
        if len(simple_outer) <= 2:
            obfuscated += 1
            continue

        # Check non-root package segments
        first_slash = body.find("/")
        if first_slash < slash_idx:
            pkg_middle = body[first_slash + 1 : slash_idx]
            if any(len(seg) <= 2 for seg in pkg_middle.split("/")):
                obfuscated += 1

    return (obfuscated / total) if total > 0 else 0.0


def parse_dex(
    data: bytes,
    filename: str = "classes.dex",
    warnings: list[ParseWarning] | None = None,
) -> DexStats:
    """Parse a DEX binary buffer into structured header, string pool, type, and class data."""
    if warnings is None:
        warnings = []

    data_len = len(data)
    if data_len < DEX_HEADER_SIZE:
        raise ValueError(f"DEX buffer too small: {data_len} bytes (< {DEX_HEADER_SIZE})")

    if data[:4] != b"dex\n" or data[7:8] != b"\x00":
        raise ValueError(f"Invalid DEX magic bytes: {data[:8]!r}")

    version = data[4:7].decode("ascii", errors="replace")
    if version not in SUPPORTED_DEX_VERSIONS:
        warnings.append(
            ParseWarning(
                file_entry=filename,
                warning_code="DEX_UNUSUAL_VERSION",
                message=f"Unsupported or experimental DEX version '{version}'",
            )
        )

    header = struct.unpack_from(DEX_HEADER_FORMAT, data, 0)
    (
        _magic,
        _checksum,
        _signature,
        file_size,
        header_size,
        endian_tag,
        _link_size,
        _link_off,
        _map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        _proto_ids_off,
        field_ids_size,
        _field_ids_off,
        method_ids_size,
        _method_ids_off,
        class_defs_size,
        class_defs_off,
        _data_size,
        _data_off,
    ) = header

    if endian_tag != DEX_ENDIAN_CONSTANT:
        raise ValueError(f"Invalid DEX endian_tag: 0x{endian_tag:08x}")

    if header_size != DEX_HEADER_SIZE:
        warnings.append(
            ParseWarning(
                file_entry=filename,
                warning_code="DEX_HEADER_SIZE_MISMATCH",
                message=f"Expected header_size 112, got {header_size}",
            )
        )

    if file_size > data_len:
        warnings.append(
            ParseWarning(
                file_entry=filename,
                warning_code="DEX_TRUNCATED",
                message=f"Header declares {file_size} bytes, buffer has {data_len}",
            )
        )

    mv = memoryview(data)
    data_find = data.find

    # Parse string_ids table via memoryview + C-level iter_unpack + data.find(b"\x00")
    strings: list[str] = []
    if string_ids_size > 0 and 0 < string_ids_off < data_len:
        max_possible_strings = (data_len - string_ids_off) // 4
        safe_string_count = min(string_ids_size, MAX_STRING_IDS, max_possible_strings)
        if safe_string_count < string_ids_size:
            warnings.append(
                ParseWarning(
                    file_entry=filename,
                    warning_code="DEX_STRING_TABLE_CLAMPED",
                    message=f"Clamped string_ids_size from {string_ids_size} to {safe_string_count}",
                )
            )
        str_table_slice = mv[string_ids_off : string_ids_off + safe_string_count * 4]
        malformed_strings = 0
        append_str = strings.append

        for (str_off,) in _UNPACK_UINT32_ITER(str_table_slice):
            if str_off >= data_len:
                append_str("")
                malformed_strings += 1
                continue
            # Fast inline ULEB128 path (1-byte length handles >99% of DEX strings)
            b0 = data[str_off]
            if b0 < 0x80:
                pos = str_off + 1
            else:
                try:
                    _utf16_len, pos = read_uleb128(data, str_off)
                except ValueError:
                    append_str("")
                    malformed_strings += 1
                    continue
            end_pos = data_find(b"\x00", pos)
            if end_pos == -1:
                end_pos = min(data_len, pos + 4096)
                malformed_strings += 1
            raw = data[pos:end_pos]
            if b"\xc0" not in raw:
                try:
                    append_str(raw.decode("utf-8"))
                    continue
                except UnicodeDecodeError:
                    pass
            append_str(decode_mutf8(raw))

        if malformed_strings > 0:
            warnings.append(
                ParseWarning(
                    file_entry=filename,
                    warning_code="DEX_MALFORMED_STRINGS",
                    message=f"{malformed_strings} string entries had invalid offsets or missing terminators",
                )
            )

    # Parse type_ids table
    type_descriptors: list[str] = []
    if type_ids_size > 0 and 0 < type_ids_off < data_len:
        max_possible_types = (data_len - type_ids_off) // 4
        safe_type_count = min(type_ids_size, MAX_TYPE_IDS, max_possible_types)
        if safe_type_count < type_ids_size:
            warnings.append(
                ParseWarning(
                    file_entry=filename,
                    warning_code="DEX_TYPE_TABLE_CLAMPED",
                    message=f"Clamped type_ids_size from {type_ids_size} to {safe_type_count}",
                )
            )
        num_strings = len(strings)
        type_slice = mv[type_ids_off : type_ids_off + safe_type_count * 4]
        type_descriptors = [
            strings[s_idx] if s_idx < num_strings else ""
            for (s_idx,) in _UNPACK_UINT32_ITER(type_slice)
        ]

    # Parse class_defs table (32 bytes per record; first uint32 is class_idx into type_ids)
    class_descriptors: list[str] = []
    if class_defs_size > 0 and 0 < class_defs_off < data_len:
        max_possible_classes = (data_len - class_defs_off) // 32
        safe_class_count = min(class_defs_size, MAX_CLASS_DEFS, max_possible_classes)
        if safe_class_count < class_defs_size:
            warnings.append(
                ParseWarning(
                    file_entry=filename,
                    warning_code="DEX_CLASS_TABLE_CLAMPED",
                    message=f"Clamped class_defs_size from {class_defs_size} to {safe_class_count}",
                )
            )
        num_types = len(type_descriptors)
        class_slice = mv[class_defs_off : class_defs_off + safe_class_count * 32]
        class_descriptors = [
            type_descriptors[c_idx]
            for (c_idx,) in _UNPACK_CLASS_DEF_IDX_ITER(class_slice)
            if c_idx < num_types and type_descriptors[c_idx]
        ]

    obf_ratio = compute_obfuscation_ratio(class_descriptors)
    dex_sha256 = hashlib.sha256(data).hexdigest()

    return DexStats(
        filename=filename,
        version=version,
        file_size=data_len,
        string_count=len(strings),
        type_count=len(type_descriptors),
        proto_count=proto_ids_size,
        field_count=field_ids_size,
        method_count=method_ids_size,
        class_count=len(class_descriptors),
        obfuscation_ratio=obf_ratio,
        sha256=dex_sha256,
        strings=strings,
        class_descriptors=class_descriptors,
    )
