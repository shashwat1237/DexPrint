"""Pure-Python Android Binary XML (AXML) chunk & string-pool parser."""

from __future__ import annotations

import struct

from engine.models import ManifestInfo, ParseWarning

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_ATTR_RESOURCE_NAMES: dict[int, str] = {
    0x01010003: "name",
    0x0101000F: "resource",
    0x01010018: "authorities",
    0x01010024: "value",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
}


def _decode_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    b0 = data[pos]
    pos += 1
    if b0 & 0x80:
        b1 = data[pos]
        pos += 1
        return ((b0 & 0x7F) << 8) | b1, pos
    return b0, pos


def _decode_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    (u16,) = struct.unpack_from("<H", data, pos)
    pos += 2
    if u16 & 0x8000:
        (low,) = struct.unpack_from("<H", data, pos)
        pos += 2
        return ((u16 & 0x7FFF) << 16) | low, pos
    return u16, pos


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    if chunk_start + 28 > len(data):
        raise ValueError("Truncated RES_STRING_POOL_TYPE header")

    _ctype, hdr_size, _size, string_count, _style_count, flags, strings_start, _styles_start = (
        struct.unpack_from("<HHI5I", data, chunk_start)
    )
    is_utf8 = bool(flags & (1 << 8))
    chunk_end = min(len(data), chunk_start + chunk_size)
    offsets_pos = chunk_start + hdr_size
    max_strings = max(0, (chunk_end - offsets_pos) // 4)
    safe_count = min(string_count, max_strings, 500_000)

    offsets = struct.unpack_from(f"<{safe_count}I", data, offsets_pos)
    pool_base = chunk_start + strings_start
    strings: list[str] = []

    for rel_off in offsets:
        pos = pool_base + rel_off
        if pos < pool_base or pos >= chunk_end:
            strings.append("")
            continue
        try:
            if is_utf8:
                _utf16_len, pos = _decode_utf8_len(data, pos)
                utf8_len, pos = _decode_utf8_len(data, pos)
                end_pos = min(chunk_end, pos + utf8_len)
                strings.append(data[pos:end_pos].decode("utf-8", errors="replace"))
            else:
                u16_len, pos = _decode_utf16_len(data, pos)
                end_pos = min(chunk_end, pos + u16_len * 2)
                strings.append(data[pos:end_pos].decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")

    return strings


def _resolve_component_name(raw_name: str, package_name: str) -> str:
    if not raw_name:
        return ""
    if raw_name.startswith(".") and package_name:
        return f"{package_name}{raw_name}"
    return raw_name


def parse_axml(
    data: bytes,
    warnings: list[ParseWarning] | None = None,
    file_entry: str = "AndroidManifest.xml",
) -> ManifestInfo:
    """Parse compiled Android Binary XML (AXML) into structured ManifestInfo."""
    if warnings is None:
        warnings = []

    info = ManifestInfo()
    data_len = len(data)
    if data_len < 8:
        warnings.append(
            ParseWarning(
                file_entry=file_entry,
                warning_code="AXML_PARTIAL_PARSE",
                message=f"AXML too small ({data_len} bytes)",
            )
        )
        return info

    root_type, root_hdr_size, root_chunk_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE:
        warnings.append(
            ParseWarning(
                file_entry=file_entry,
                warning_code="AXML_PARTIAL_PARSE",
                message=f"Unexpected root chunk type 0x{root_type:04x} (expected 0x0003)",
            )
        )
        return info

    offset = root_hdr_size if root_hdr_size >= 8 else 8
    limit = min(data_len, root_chunk_size) if root_chunk_size >= 8 else data_len

    strings: list[str] = []
    resource_ids: list[int] = []

    while offset + 8 <= limit:
        chunk_type, hdr_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > data_len + 4:
            warnings.append(
                ParseWarning(
                    file_entry=file_entry,
                    warning_code="AXML_PARTIAL_PARSE",
                    message=f"Invalid chunk_size={chunk_size} at offset {offset}",
                )
            )
            break

        try:
            if chunk_type == RES_STRING_POOL_TYPE:
                strings = _parse_string_pool(data, offset, chunk_size)
                info.string_pool_count = len(strings)
                info.raw_strings = strings
            elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
                payload_start = offset + hdr_size
                payload_end = min(data_len, offset + chunk_size)
                count = max(0, (payload_end - payload_start) // 4)
                resource_ids = list(struct.unpack_from(f"<{count}I", data, payload_start))
            elif chunk_type == RES_XML_START_ELEMENT_TYPE:
                if offset + hdr_size + 20 > data_len:
                    raise ValueError("Truncated START_ELEMENT header")

                (
                    _ns_idx,
                    name_idx,
                    attr_start,
                    attr_size,
                    attr_count,
                    _id_idx,
                    _class_idx,
                    _style_idx,
                ) = struct.unpack_from("<iiHHHHHH", data, offset + hdr_size)

                tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                attr_step = attr_size if attr_size >= 20 else 20
                attr_pos = offset + hdr_size + attr_start

                attrs: dict[str, str | int | bool] = {}
                chunk_end = min(data_len, offset + chunk_size)

                for _ in range(attr_count):
                    if attr_pos + 20 > chunk_end:
                        break
                    (
                        _a_ns_idx,
                        a_name_idx,
                        raw_val_idx,
                        _typed_size,
                        _res0,
                        data_type,
                        a_data,
                    ) = struct.unpack_from("<iiiHBBi", data, attr_pos)
                    attr_pos += attr_step

                    attr_name = ""
                    if 0 <= a_name_idx < len(strings):
                        attr_name = strings[a_name_idx]
                    if not attr_name and 0 <= a_name_idx < len(resource_ids):
                        attr_name = ANDROID_ATTR_RESOURCE_NAMES.get(resource_ids[a_name_idx], "")
                    if not attr_name:
                        continue

                    val: str | int | bool | None = None
                    if data_type == TYPE_STRING:
                        s_idx = a_data if 0 <= a_data < len(strings) else raw_val_idx
                        if 0 <= s_idx < len(strings):
                            val = strings[s_idx]
                    elif 0 <= raw_val_idx < len(strings):
                        val = strings[raw_val_idx]
                    elif data_type == TYPE_INT_DEC:
                        val = int(a_data)
                    elif data_type == TYPE_INT_HEX:
                        val = int(a_data & 0xFFFFFFFF)
                    elif data_type == TYPE_INT_BOOLEAN:
                        val = bool(a_data != 0)

                    if val is not None:
                        attrs[attr_name] = val

                if tag_name == "manifest":
                    pkg = attrs.get("package")
                    if isinstance(pkg, str):
                        info.package_name = pkg
                    vc = attrs.get("versionCode")
                    if isinstance(vc, int):
                        info.version_code = vc
                    elif isinstance(vc, str) and vc.isdigit():
                        info.version_code = int(vc)
                    vn = attrs.get("versionName")
                    if vn is not None:
                        info.version_name = str(vn)

                elif tag_name == "uses-sdk":
                    min_sdk = attrs.get("minSdkVersion")
                    if isinstance(min_sdk, int):
                        info.min_sdk = min_sdk
                    target_sdk = attrs.get("targetSdkVersion")
                    if isinstance(target_sdk, int):
                        info.target_sdk = target_sdk

                elif tag_name == "uses-permission":
                    perm = attrs.get("name")
                    if isinstance(perm, str) and perm and perm not in info.permissions:
                        info.permissions.append(perm)

                elif tag_name == "provider":
                    pname = _resolve_component_name(str(attrs.get("name", "")), info.package_name)
                    auth = str(attrs.get("authorities", ""))
                    if pname or auth:
                        info.providers.append({"name": pname, "authorities": auth})

                elif tag_name == "receiver":
                    rname = _resolve_component_name(str(attrs.get("name", "")), info.package_name)
                    if rname and rname not in info.receivers:
                        info.receivers.append(rname)

                elif tag_name == "service":
                    sname = _resolve_component_name(str(attrs.get("name", "")), info.package_name)
                    if sname and sname not in info.services:
                        info.services.append(sname)

                elif tag_name in ("activity", "activity-alias"):
                    aname = _resolve_component_name(str(attrs.get("name", "")), info.package_name)
                    if aname and aname not in info.activities:
                        info.activities.append(aname)

                elif tag_name == "meta-data":
                    mname = str(attrs.get("name", ""))
                    if mname:
                        mval = attrs.get("value", attrs.get("resource", ""))
                        info.meta_data[mname] = str(mval)

        except Exception as exc:
            warnings.append(
                ParseWarning(
                    file_entry=file_entry,
                    warning_code="AXML_PARTIAL_PARSE",
                    message=f"Chunk 0x{chunk_type:04x} parse error at {offset}: {exc}",
                )
            )
            break

        offset += chunk_size

    return info
