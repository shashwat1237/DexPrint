"""Pure-Python bounded ELF32/ELF64 native shared library (.so) inspector."""

from __future__ import annotations

import re
import struct

from engine.models import NativeLibInfo

ELF_MAGIC = b"\x7fELF"
SHT_STRTAB = 3
ASCII_SYMBOL_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_.$]{4,100}")

SDK_SYMBOL_HINTS = (
    "JNI_OnLoad",
    "sentry",
    "flutter",
    "sqlcipher",
    "sqlite3",
    "fbjni",
    "react",
    "hermes",
    "jsc",
    "unity",
    "il2cpp",
    "realm",
    "mapbox",
    "crashlytics",
    "firebase",
    "onesignal",
    "adjust",
    "appsflyer",
    "stripe",
)


def _extract_null_terminated_strings(buf: bytes, max_items: int = 5000) -> list[str]:
    items: list[str] = []
    for raw in buf.split(b"\x00"):
        if len(raw) < 4 or len(raw) > 160:
            continue
        try:
            s = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if s.isprintable():
            items.append(s)
            if len(items) >= max_items:
                break
    return items


def _parse_elf_strtab_symbols(data: bytes) -> tuple[str, list[str]]:
    """Parse ELF32/ELF64 section headers for SHT_STRTAB (.dynstr/.strtab) strings."""
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return "", []

    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian:
        return "", []

    symbols: list[str] = []

    if ei_class == 1 and len(data) >= 52:
        elf_class = "ELF32"
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 46)
        if e_shoff > 0 and e_shentsize >= 40 and 0 < e_shnum <= 256:
            for idx in range(e_shnum):
                sh_off = e_shoff + idx * e_shentsize
                if sh_off + 40 > len(data):
                    break
                _sh_name, sh_type, _flags, _addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}6I", data, sh_off
                )
                if sh_type == SHT_STRTAB and sh_offset > 0 and sh_size > 0:
                    end = min(len(data), sh_offset + min(sh_size, 512_000))
                    if sh_offset < end:
                        symbols.extend(_extract_null_terminated_strings(data[sh_offset:end]))
    elif ei_class == 2 and len(data) >= 64:
        elf_class = "ELF64"
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)
        if e_shoff > 0 and e_shentsize >= 64 and 0 < e_shnum <= 256:
            for idx in range(e_shnum):
                sh_off = e_shoff + idx * e_shentsize
                if sh_off + 64 > len(data):
                    break
                _sh_name, sh_type = struct.unpack_from(f"{endian}2I", data, sh_off)
                sh_offset, sh_size = struct.unpack_from(f"{endian}2Q", data, sh_off + 24)
                if sh_type == SHT_STRTAB and sh_offset > 0 and sh_size > 0:
                    end = min(len(data), sh_offset + min(sh_size, 512_000))
                    if sh_offset < end:
                        symbols.extend(_extract_null_terminated_strings(data[sh_offset:end]))
    else:
        return "", []

    return elf_class, symbols


def inspect_native_lib(
    data: bytes | None,
    filename: str,
    abi: str,
    path: str,
    file_size: int,
) -> NativeLibInfo:
    """Inspect a native .so library buffer (or metadata-only if skipped due to size cap)."""
    if data is None:
        return NativeLibInfo(
            filename=filename,
            abi=abi,
            path=path,
            file_size=file_size,
            is_elf=False,
            elf_class="",
            inspected=False,
            exported_symbols=[],
        )

    is_elf = len(data) >= 4 and data[:4] == ELF_MAGIC
    elf_class = ""
    raw_symbols: list[str] = []

    if is_elf:
        elf_class, raw_symbols = _parse_elf_strtab_symbols(data)

    if not raw_symbols:
        # Stripped section headers or truncated buffer: bounded ASCII symbol scan
        for match in ASCII_SYMBOL_RE.finditer(data[:1_500_000]):
            raw_symbols.append(match.group(0).decode("ascii", errors="ignore"))
            if len(raw_symbols) >= 3000:
                break

    # Prioritize recognizable SDK symbols and JNI exports, keep bounded list
    seen: set[str] = set()
    prioritized: list[str] = []
    other: list[str] = []
    for sym in raw_symbols:
        if sym in seen:
            continue
        seen.add(sym)
        lower = sym.lower()
        if any(hint in lower for hint in SDK_SYMBOL_HINTS) or sym.startswith("Java_"):
            prioritized.append(sym)
        elif len(other) < 40:
            other.append(sym)

    combined = (prioritized + other)[:120]
    return NativeLibInfo(
        filename=filename,
        abi=abi,
        path=path,
        file_size=file_size,
        is_elf=is_elf,
        elf_class=elf_class,
        inspected=True,
        exported_symbols=combined,
    )
