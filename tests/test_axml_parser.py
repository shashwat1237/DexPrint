"""Unit tests for the pure-Python Android Binary XML (AXML) parser."""

from __future__ import annotations

import struct

from engine.axml_parser import (
    RES_STRING_POOL_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_TYPE,
    TYPE_INT_DEC,
    TYPE_STRING,
    parse_axml,
)
from engine.models import ParseWarning


def _encode_string_pool_chunk(strings: list[str], utf8: bool) -> bytes:
    flags = (1 << 8) if utf8 else 0
    offsets: list[int] = []
    pool_data = bytearray()

    for s in strings:
        offsets.append(len(pool_data))
        if utf8:
            utf8_bytes = s.encode("utf-8")
            u16_len = len(s.encode("utf-16-le")) // 2
            # Encode 1 or 2 byte lengths
            for val in (u16_len, len(utf8_bytes)):
                if val >= 0x80:
                    pool_data.append(((val >> 8) & 0x7F) | 0x80)
                    pool_data.append(val & 0xFF)
                else:
                    pool_data.append(val)
            pool_data.extend(utf8_bytes)
            pool_data.append(0)
        else:
            u16_bytes = s.encode("utf-16-le")
            u16_len = len(u16_bytes) // 2
            if u16_len >= 0x8000:
                pool_data.extend(struct.pack("<HH", ((u16_len >> 16) & 0x7FFF) | 0x8000, u16_len & 0xFFFF))
            else:
                pool_data.extend(struct.pack("<H", u16_len))
            pool_data.extend(u16_bytes)
            pool_data.extend(b"\x00\x00")

    while len(pool_data) % 4 != 0:
        pool_data.append(0)

    hdr_size = 28
    strings_start = hdr_size + len(offsets) * 4
    chunk_size = strings_start + len(pool_data)
    header = struct.pack(
        "<HHI5I",
        RES_STRING_POOL_TYPE,
        hdr_size,
        chunk_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    offsets_blob = struct.pack(f"<{len(offsets)}I", *offsets)
    return header + offsets_blob + bytes(pool_data)


def _start_element_chunk(
    tag_idx: int,
    attrs: list[tuple[int, int, int, int]],  # (name_idx, raw_val_idx, data_type, data)
) -> bytes:
    hdr_size = 16
    attr_ext_size = 20
    attr_size = 20
    chunk_size = hdr_size + attr_ext_size + len(attrs) * attr_size
    node_hdr = struct.pack("<HHIII", RES_XML_START_ELEMENT_TYPE, hdr_size, chunk_size, 1, 0xFFFFFFFF)
    elem_hdr = struct.pack(
        "<iiHHHHHH",
        -1,
        tag_idx,
        attr_ext_size,
        attr_size,
        len(attrs),
        0,
        0,
        0,
    )
    attr_blobs = b"".join(
        struct.pack("<iiiHBBi", -1, name_idx, raw_val_idx, 8, 0, data_type, data)
        for name_idx, raw_val_idx, data_type, data in attrs
    )
    return node_hdr + elem_hdr + attr_blobs


def _end_element_chunk(tag_idx: int) -> bytes:
    return struct.pack("<HHIIIii", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF, -1, tag_idx)


def build_sample_axml(utf8: bool = True) -> bytes:
    pool_strings = [
        "manifest",  # 0
        "package",  # 1
        "com.dexprint.sample",  # 2
        "versionCode",  # 3
        "versionName",  # 4
        "2.4.1",  # 5
        "uses-sdk",  # 6
        "minSdkVersion",  # 7
        "targetSdkVersion",  # 8
        "uses-permission",  # 9
        "name",  # 10
        "android.permission.INTERNET",  # 11
        "provider",  # 12
        "authorities",  # 13
        "io.sentry.android.core.SentryInitProvider",  # 14
        "com.dexprint.sample.SentryInitProvider",  # 15
        "service",  # 16
        ".SyncService",  # 17
        "meta-data",  # 18
        "value",  # 19
        "io.sentry.dsn",  # 20
        "https://public@sentry.example.com/1",  # 21
    ]
    sp_chunk = _encode_string_pool_chunk(pool_strings, utf8=utf8)

    res_ids = [0] * len(pool_strings)
    res_map_chunk = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + 4 * len(res_ids)) + struct.pack(
        f"<{len(res_ids)}I", *res_ids
    )

    chunks = [
        sp_chunk,
        res_map_chunk,
        _start_element_chunk(
            0,
            [
                (1, 2, TYPE_STRING, 2),
                (3, -1, TYPE_INT_DEC, 42),
                (4, 5, TYPE_STRING, 5),
            ],
        ),
        _start_element_chunk(
            6,
            [
                (7, -1, TYPE_INT_DEC, 24),
                (8, -1, TYPE_INT_DEC, 34),
            ],
        ),
        _end_element_chunk(6),
        _start_element_chunk(9, [(10, 11, TYPE_STRING, 11)]),
        _end_element_chunk(9),
        _start_element_chunk(
            12,
            [
                (10, 14, TYPE_STRING, 14),
                (13, 15, TYPE_STRING, 15),
            ],
        ),
        _end_element_chunk(12),
        _start_element_chunk(16, [(10, 17, TYPE_STRING, 17)]),
        _end_element_chunk(16),
        _start_element_chunk(
            18,
            [
                (10, 20, TYPE_STRING, 20),
                (19, 21, TYPE_STRING, 21),
            ],
        ),
        _end_element_chunk(18),
        _end_element_chunk(0),
    ]
    body = b"".join(chunks)
    root = struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body))
    return root + body


def test_parse_axml_utf8_and_utf16() -> None:
    for utf8 in (True, False):
        axml_bytes = build_sample_axml(utf8=utf8)
        warnings: list[ParseWarning] = []
        info = parse_axml(axml_bytes, warnings=warnings)

        assert warnings == []
        assert info.package_name == "com.dexprint.sample"
        assert info.version_code == 42
        assert info.version_name == "2.4.1"
        assert info.min_sdk == 24
        assert info.target_sdk == 34
        assert info.permissions == ["android.permission.INTERNET"]
        assert info.providers == [
            {
                "name": "io.sentry.android.core.SentryInitProvider",
                "authorities": "com.dexprint.sample.SentryInitProvider",
            }
        ]
        assert info.services == ["com.dexprint.sample.SyncService"]
        assert info.meta_data == {"io.sentry.dsn": "https://public@sentry.example.com/1"}
        assert info.string_pool_count == 22


def test_axml_partial_parse_preserves_string_pool() -> None:
    valid = build_sample_axml(utf8=True)
    # Truncate right after string pool and append garbage chunk header
    sp_size = struct.unpack_from("<I", valid, 12)[0]
    corrupted = bytearray(valid[: 8 + sp_size])
    corrupted.extend(struct.pack("<HHI", RES_XML_START_ELEMENT_TYPE, 16, 4))  # invalid chunk_size < 8
    struct.pack_into("<I", corrupted, 4, len(corrupted))

    warnings: list[ParseWarning] = []
    info = parse_axml(bytes(corrupted), warnings=warnings)
    assert info.string_pool_count == 22
    assert "com.dexprint.sample" in info.raw_strings
    assert any(w.warning_code == "AXML_PARTIAL_PARSE" for w in warnings)
