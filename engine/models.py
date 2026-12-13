"""Structured dataclasses for DexPrint binary parsing and SDK fingerprinting results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class ParseWarning:
    file_entry: str
    warning_code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DexStats:
    filename: str
    version: str
    file_size: int
    string_count: int
    type_count: int
    proto_count: int
    field_count: int
    method_count: int
    class_count: int
    obfuscation_ratio: float
    sha256: str
    strings: list[str] = field(default_factory=list, repr=False)
    class_descriptors: list[str] = field(default_factory=list, repr=False)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "version": self.version,
            "file_size": self.file_size,
            "string_count": self.string_count,
            "type_count": self.type_count,
            "proto_count": self.proto_count,
            "field_count": self.field_count,
            "method_count": self.method_count,
            "class_count": self.class_count,
            "obfuscation_ratio": round(self.obfuscation_ratio, 4),
            "sha256": self.sha256,
        }


@dataclass(slots=True)
class ManifestInfo:
    package_name: str = ""
    version_code: int | None = None
    version_name: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    providers: list[dict[str, str]] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    meta_data: dict[str, str] = field(default_factory=dict)
    string_pool_count: int = 0
    raw_strings: list[str] = field(default_factory=list, repr=False)

    def to_dict(self, include_raw_strings: bool = False) -> dict[str, Any]:
        data = {
            "package_name": self.package_name,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "permissions": self.permissions,
            "providers": self.providers,
            "receivers": self.receivers,
            "services": self.services,
            "activities": self.activities,
            "meta_data": self.meta_data,
            "string_pool_count": self.string_pool_count,
        }
        if include_raw_strings:
            data["raw_strings"] = self.raw_strings
        return data


@dataclass(slots=True)
class NativeLibInfo:
    filename: str
    abi: str
    path: str
    file_size: int
    is_elf: bool = False
    elf_class: str = ""
    inspected: bool = False
    exported_symbols: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "abi": self.abi,
            "path": self.path,
            "file_size": self.file_size,
            "is_elf": self.is_elf,
            "elf_class": self.elf_class,
            "inspected": self.inspected,
            "exported_symbols": self.exported_symbols[:30],
        }


@dataclass(slots=True)
class EvidenceItem:
    signal: str  # "dex_string" | "manifest" | "native_so" | "package"
    value: str
    source: str

    def to_dict(self) -> dict[str, str]:
        return {
            "signal": self.signal,
            "value": self.value,
            "source": self.source,
        }


@dataclass(slots=True)
class SdkMatch:
    slug: str
    name: str
    category: str
    confidence: float
    detection_mode: str  # "obfuscation_resilient" | "multi_signal" | "package_only"
    matched_by_package: bool
    matched_by_resilient: bool
    minhash_jaccard: float
    evidence: list[EvidenceItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "category": self.category,
            "confidence": round(self.confidence, 4),
            "detection_mode": self.detection_mode,
            "matched_by_package": self.matched_by_package,
            "matched_by_resilient": self.matched_by_resilient,
            "minhash_jaccard": round(self.minhash_jaccard, 4),
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass(slots=True)
class IoStats:
    apk_size_bytes: int
    bytes_read_bytes: int
    uncompressed_read_bytes: int
    bytes_skipped_bytes: int
    io_savings_pct: float
    total_entries: int
    inspected_entries: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "apk_size_bytes": self.apk_size_bytes,
            "bytes_read_bytes": self.bytes_read_bytes,
            "uncompressed_read_bytes": self.uncompressed_read_bytes,
            "bytes_skipped_bytes": self.bytes_skipped_bytes,
            "io_savings_pct": round(self.io_savings_pct, 2),
            "total_entries": self.total_entries,
            "inspected_entries": self.inspected_entries,
        }


@dataclass(slots=True)
class ParseResult:
    apk_sha256: str
    source_label: str
    manifest: ManifestInfo
    dex_stats: list[DexStats]
    native_libs: list[NativeLibInfo]
    total_classes: int
    total_strings: int
    obfuscation_ratio: float
    minhash_signature: list[int]
    minhash_prefix: list[int]
    detections: list[SdkMatch]
    naive_detections: list[SdkMatch]
    warnings: list[ParseWarning]
    io_stats: IoStats
    download_ms: float
    parse_ms: float
    fingerprint_ms: float
    total_ms: float
    peak_mem_mb: float
    simulate_r8: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "apk_sha256": self.apk_sha256,
            "source_label": self.source_label,
            "simulate_r8": self.simulate_r8,
            "manifest": self.manifest.to_dict(),
            "dex_stats": [d.to_summary_dict() for d in self.dex_stats],
            "native_libs": [n.to_dict() for n in self.native_libs],
            "total_classes": self.total_classes,
            "total_strings": self.total_strings,
            "obfuscation_ratio": round(self.obfuscation_ratio, 4),
            "minhash_prefix": self.minhash_prefix,
            "detections": [m.to_dict() for m in self.detections],
            "naive_detections": [m.to_dict() for m in self.naive_detections],
            "warnings": [w.to_dict() for w in self.warnings],
            "io_stats": self.io_stats.to_dict(),
            "download_ms": round(self.download_ms, 2),
            "parse_ms": round(self.parse_ms, 2),
            "fingerprint_ms": round(self.fingerprint_ms, 2),
            "total_ms": round(self.total_ms, 2),
            "peak_mem_mb": round(self.peak_mem_mb, 3),
        }
