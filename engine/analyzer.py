"""Streaming APK orchestrator with ZIP-bomb guards, bounded memory, and split stage timings."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import re
import socket
import tempfile
import time
import zipfile
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urljoin, urlparse

import httpx

from engine.axml_parser import parse_axml
from engine.dex_parser import parse_dex
from engine.elf_inspector import inspect_native_lib
from engine.fingerprinter import match_sdks
from engine.minhash import (
    compute_minhash_from_hashes,
    filter_dex_strings,
    hash_filtered_strings,
    to_pg_prefix,
)
from engine.models import (
    DexStats,
    IoStats,
    ManifestInfo,
    NativeLibInfo,
    ParseResult,
    ParseWarning,
)

MAX_COMPRESSED_APK_BYTES = 35 * 1024 * 1024  # 35 MB
MAX_ENTRY_DECOMPRESSED_BYTES = 30_000_000  # 30 MB
MAX_TOTAL_DECOMPRESSED_BYTES = 80_000_000  # 80 MB
MAX_COMPRESSION_RATIO = 100.0
MAX_SO_INSPECT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_SO_INSPECT_COUNT = 10
MAX_URL_REDIRECTS = 5

DEX_ENTRY_RE = re.compile(r"^classes\d*\.dex$")
NATIVE_LIB_RE = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")


def _get_peak_rss_mb() -> float:
    """Return process peak/current RSS in MB with sub-millisecond OS call (no tracemalloc overhead)."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            k32.K32GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
                wintypes.DWORD,
            ]
            k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            handle = k32.GetCurrentProcess()
            if k32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return counters.PeakWorkingSetSize / (1024.0 * 1024.0)
        except Exception:
            return 0.0
        return 0.0
    else:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            # Linux reports ru_maxrss in KB; macOS reports bytes
            if os.uname().sysname == "Darwin":
                return ru.ru_maxrss / (1024.0 * 1024.0)
            return ru.ru_maxrss / 1024.0
        except Exception:
            return 0.0


def validate_public_url(url: str, require_https: bool = False) -> None:
    """Reject non-HTTP(S) URLs and private/loopback/link-local/metadata targets (SSRF guard)."""
    parsed = urlparse(url)
    allowed_schemes = ("https",) if require_https else ("http", "https")
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'; allowed: {allowed_schemes}")
    host = parsed.hostname
    if not host:
        raise ValueError("URL missing hostname")
    if host.lower() in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "metadata.google.internal"):
        raise ValueError(f"Blocked restricted host: {host}")

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc

    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Blocked non-public IP {ip_str} for host {host}")


def _stream_url_to_buffer(
    url: str,
    max_bytes: int = MAX_COMPRESSED_APK_BYTES,
    require_https: bool = False,
) -> tuple[BinaryIO, int, str]:
    """Stream an APK from URL into a bounded SpooledTemporaryFile, validating every redirect hop."""
    current_url = url
    buf = tempfile.SpooledTemporaryFile(max_size=max_bytes)
    hasher = hashlib.sha256()
    total = 0

    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(30.0, connect=10.0),
        ) as client:
            for _hop in range(MAX_URL_REDIRECTS + 1):
                validate_public_url(current_url, require_https=require_https)
                with client.stream("GET", current_url, headers={"User-Agent": "DexPrint/1.0"}) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            raise ValueError(f"Redirect {resp.status_code} missing Location header")
                        current_url = urljoin(current_url, location)
                        continue

                    resp.raise_for_status()
                    content_len = resp.headers.get("content-length")
                    if content_len and content_len.isdigit() and int(content_len) > max_bytes:
                        raise ValueError(
                            f"Remote APK size {int(content_len)} bytes exceeds {max_bytes} byte cap"
                        )
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > max_bytes:
                            raise ValueError(f"Remote APK stream exceeded {max_bytes} byte cap")
                        hasher.update(chunk)
                        buf.write(chunk)
                    buf.seek(0)
                    return buf, total, hasher.hexdigest()

            raise ValueError(f"Exceeded max redirect hops ({MAX_URL_REDIRECTS})")
    except Exception:
        buf.close()
        raise


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int,
    remaining_total: int,
) -> tuple[bytes | None, ParseWarning | None]:
    """Safely stream-read a single ZIP entry enforcing per-entry and total decompression caps."""
    if info.file_size > MAX_ENTRY_DECOMPRESSED_BYTES:
        return None, ParseWarning(
            file_entry=info.filename,
            warning_code="ZIP_BOMB_ENTRY_SIZE",
            message=f"Declared size {info.file_size} exceeds {MAX_ENTRY_DECOMPRESSED_BYTES} bytes",
        )

    ratio = info.file_size / max(info.compress_size, 1)
    if ratio > MAX_COMPRESSION_RATIO:
        return None, ParseWarning(
            file_entry=info.filename,
            warning_code="ZIP_BOMB_RATIO",
            message=f"Compression ratio {ratio:.1f}x exceeds {MAX_COMPRESSION_RATIO:.0f}x cap",
        )

    if info.file_size > remaining_total:
        return None, ParseWarning(
            file_entry=info.filename,
            warning_code="ZIP_BOMB_TOTAL_SIZE",
            message=f"Entry size {info.file_size} exceeds remaining {remaining_total} byte APK budget",
        )

    hard_limit = min(max_bytes, remaining_total)
    chunks: list[bytes] = []
    read_so_far = 0
    with zf.open(info, "r") as zstream:
        while True:
            to_read = min(65536, hard_limit - read_so_far + 1)
            chunk = zstream.read(to_read)
            if not chunk:
                break
            read_so_far += len(chunk)
            if read_so_far > hard_limit:
                if max_bytes == MAX_SO_INSPECT_BYTES:
                    overflow = read_so_far - hard_limit
                    chunks.append(chunk[:-overflow] if overflow < len(chunk) else b"")
                    break
                return None, ParseWarning(
                    file_entry=info.filename,
                    warning_code="ZIP_BOMB_STREAM_LIMIT",
                    message=f"Decompressed stream exceeded {hard_limit} byte limit",
                )
            chunks.append(chunk)

    return b"".join(chunks), None


def _hash_stream(fh: BinaryIO) -> tuple[int, str]:
    fh.seek(0)
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = fh.read(65536)
        if not chunk:
            break
        total += len(chunk)
        hasher.update(chunk)
    fh.seek(0)
    return total, hasher.hexdigest()


def analyze_apk(
    source: str | Path | bytes,
    simulate_r8: bool = False,
    source_label: str | None = None,
    require_https_url: bool = False,
) -> ParseResult:
    """Analyze an APK from local path, raw bytes, or HTTP(S) URL using bounded streaming."""
    temp_buf: BinaryIO | None = None
    owns_buf = False
    download_ms = 0.0

    try:
        if isinstance(source, (bytes, bytearray)):
            raw_bytes = bytes(source)
            if len(raw_bytes) > MAX_COMPRESSED_APK_BYTES:
                raise ValueError(
                    f"APK payload {len(raw_bytes)} bytes exceeds {MAX_COMPRESSED_APK_BYTES} byte cap"
                )
            apk_size_bytes = len(raw_bytes)
            apk_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            temp_buf = io.BytesIO(raw_bytes)
            owns_buf = True
            label = source_label or "upload.apk"
        elif isinstance(source, Path) or (
            isinstance(source, str) and not source.startswith(("http://", "https://"))
        ):
            path = Path(source)
            if not path.is_file():
                raise FileNotFoundError(f"APK file not found: {path}")
            fsize = path.stat().st_size
            if fsize > MAX_COMPRESSED_APK_BYTES:
                raise ValueError(
                    f"APK file {fsize} bytes exceeds {MAX_COMPRESSED_APK_BYTES} byte cap"
                )
            temp_buf = path.open("rb")
            owns_buf = True
            apk_size_bytes, apk_sha256 = _hash_stream(temp_buf)
            label = source_label or path.name
        elif isinstance(source, str) and source.startswith(("http://", "https://")):
            t_dl_start = time.perf_counter()
            temp_buf, apk_size_bytes, apk_sha256 = _stream_url_to_buffer(
                source, max_bytes=MAX_COMPRESSED_APK_BYTES, require_https=require_https_url
            )
            download_ms = (time.perf_counter() - t_dl_start) * 1000.0
            owns_buf = True
            label = source_label or source
        else:
            raise TypeError(f"Unsupported APK source type: {type(source)!r}")

        t_parse_start = time.perf_counter()

        warnings: list[ParseWarning] = []
        manifest = ManifestInfo()
        dex_stats_list: list[DexStats] = []
        native_libs: list[NativeLibInfo] = []

        compressed_read_bytes = 0
        uncompressed_read_bytes = 0
        total_entries = 0
        inspected_entries = 0
        so_inspected_count = 0

        with zipfile.ZipFile(temp_buf, "r") as zf:
            infos = zf.infolist()
            total_entries = len(infos)

            manifest_info_entry: zipfile.ZipInfo | None = None
            dex_entries: list[zipfile.ZipInfo] = []
            so_entries: list[tuple[zipfile.ZipInfo, str, str]] = []

            for info in infos:
                name = info.filename
                if name == "AndroidManifest.xml":
                    manifest_info_entry = info
                elif DEX_ENTRY_RE.match(name):
                    dex_entries.append(info)
                else:
                    m = NATIVE_LIB_RE.match(name)
                    if m:
                        so_entries.append((info, m.group(1), m.group(2)))

            dex_entries.sort(key=lambda i: i.filename)

            # 1. AndroidManifest.xml
            if manifest_info_entry is not None:
                rem = MAX_TOTAL_DECOMPRESSED_BYTES - uncompressed_read_bytes
                raw_xml, warn = _read_zip_entry_bounded(
                    zf, manifest_info_entry, MAX_ENTRY_DECOMPRESSED_BYTES, rem
                )
                if warn:
                    warnings.append(warn)
                if raw_xml is not None:
                    inspected_entries += 1
                    compressed_read_bytes += manifest_info_entry.compress_size
                    uncompressed_read_bytes += len(raw_xml)
                    manifest = parse_axml(raw_xml, warnings=warnings, file_entry="AndroidManifest.xml")
            else:
                warnings.append(
                    ParseWarning(
                        file_entry="AndroidManifest.xml",
                        warning_code="MISSING_MANIFEST",
                        message="AndroidManifest.xml not found in APK archive",
                    )
                )

            # 2. DEX files (classes.dex, classes2.dex, ...)
            for dex_info in dex_entries:
                rem = MAX_TOTAL_DECOMPRESSED_BYTES - uncompressed_read_bytes
                raw_dex, warn = _read_zip_entry_bounded(
                    zf, dex_info, MAX_ENTRY_DECOMPRESSED_BYTES, rem
                )
                if warn:
                    warnings.append(warn)
                if raw_dex is None:
                    continue
                inspected_entries += 1
                compressed_read_bytes += dex_info.compress_size
                uncompressed_read_bytes += len(raw_dex)
                try:
                    dstats = parse_dex(raw_dex, filename=dex_info.filename, warnings=warnings)
                    dex_stats_list.append(dstats)
                except Exception as exc:
                    warnings.append(
                        ParseWarning(
                            file_entry=dex_info.filename,
                            warning_code="DEX_PARSE_ERROR",
                            message=str(exc),
                        )
                    )

            # 3. Native .so libraries (record all, inspect bytes <= 2MB for max 10 .so files)
            for so_info, abi, so_name in so_entries:
                raw_so: bytes | None = None
                if so_inspected_count < MAX_SO_INSPECT_COUNT:
                    rem = MAX_TOTAL_DECOMPRESSED_BYTES - uncompressed_read_bytes
                    if rem > 0 and so_info.file_size <= MAX_ENTRY_DECOMPRESSED_BYTES:
                        ratio = so_info.file_size / max(so_info.compress_size, 1)
                        if ratio <= MAX_COMPRESSION_RATIO:
                            raw_so, warn = _read_zip_entry_bounded(
                                zf, so_info, MAX_SO_INSPECT_BYTES, rem
                            )
                            if warn:
                                warnings.append(warn)
                            if raw_so is not None:
                                so_inspected_count += 1
                                inspected_entries += 1
                                compressed_read_bytes += min(so_info.compress_size, len(raw_so))
                                uncompressed_read_bytes += len(raw_so)

                native_libs.append(
                    inspect_native_lib(
                        data=raw_so,
                        filename=so_name,
                        abi=abi,
                        path=so_info.filename,
                        file_size=so_info.file_size,
                    )
                )

        parse_ms = (time.perf_counter() - t_parse_start) * 1000.0

        # Stage 2: MinHash + Multi-Signal SDK Fingerprinting
        t_fp_start = time.perf_counter()

        total_classes = 0
        total_strings = 0
        pre_filtered_by_dex: list[tuple[str, list[str]]] = []
        all_filtered_strings: list[str] = []

        for d in dex_stats_list:
            total_classes += d.class_count
            total_strings += d.string_count
            filtered = filter_dex_strings(d.strings)
            pre_filtered_by_dex.append((d.filename, filtered))
            all_filtered_strings.extend(filtered)

        if dex_stats_list:
            weighted_sum = sum(d.obfuscation_ratio * max(d.class_count, 1) for d in dex_stats_list)
            denom = sum(max(d.class_count, 1) for d in dex_stats_list)
            overall_obf_ratio = weighted_sum / denom if denom > 0 else 0.0
        else:
            overall_obf_ratio = 0.0

        elem_hashes = hash_filtered_strings(all_filtered_strings)
        minhash_sig = compute_minhash_from_hashes(elem_hashes)
        minhash_prefix = to_pg_prefix(minhash_sig, prefix_len=16)

        detections, naive_detections = match_sdks(
            manifest=manifest,
            dex_stats_list=dex_stats_list,
            native_libs=native_libs,
            apk_minhash_sig=minhash_sig,
            simulate_r8=simulate_r8,
            pre_filtered_by_dex=pre_filtered_by_dex,
        )

        fingerprint_ms = (time.perf_counter() - t_fp_start) * 1000.0
        total_ms = download_ms + parse_ms + fingerprint_ms

        bytes_read_clamped = min(compressed_read_bytes, apk_size_bytes)
        bytes_skipped = max(0, apk_size_bytes - bytes_read_clamped)
        io_savings_pct = (bytes_skipped / apk_size_bytes * 100.0) if apk_size_bytes > 0 else 0.0

        io_stats = IoStats(
            apk_size_bytes=apk_size_bytes,
            bytes_read_bytes=bytes_read_clamped,
            uncompressed_read_bytes=uncompressed_read_bytes,
            bytes_skipped_bytes=bytes_skipped,
            io_savings_pct=io_savings_pct,
            total_entries=total_entries,
            inspected_entries=inspected_entries,
        )

        peak_mem_mb = _get_peak_rss_mb()

        return ParseResult(
            apk_sha256=apk_sha256,
            source_label=label,
            manifest=manifest,
            dex_stats=dex_stats_list,
            native_libs=native_libs,
            total_classes=total_classes,
            total_strings=total_strings,
            obfuscation_ratio=overall_obf_ratio,
            minhash_signature=minhash_sig,
            minhash_prefix=minhash_prefix,
            detections=detections,
            naive_detections=naive_detections,
            warnings=warnings,
            io_stats=io_stats,
            download_ms=download_ms,
            parse_ms=parse_ms,
            fingerprint_ms=fingerprint_ms,
            total_ms=total_ms,
            peak_mem_mb=peak_mem_mb,
            simulate_r8=simulate_r8,
        )
    finally:
        if owns_buf and temp_buf is not None:
            temp_buf.close()
