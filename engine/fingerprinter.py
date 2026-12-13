"""Multi-signal weighted SDK fingerprinter with pre-compiled master index and R8 simulation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from engine.minhash import (
    compute_minhash,
    filter_dex_strings,
    minhash_jaccard,
    shingle_strings,
)
from engine.models import DexStats, EvidenceItem, ManifestInfo, NativeLibInfo, SdkMatch

SIGNATURES_PATH = Path(__file__).with_name("signatures.json")

SCORE_NATIVE_SO = 0.60
SCORE_MANIFEST = 0.50
SCORE_PACKAGE_PREFIX = 0.35
CONFIDENCE_THRESHOLD = 0.45
MAX_CONFIDENCE = 0.99
MAX_EVIDENCE_ITEMS = 8


class SdkSignature:
    """Compiled signature definition for a single Android SDK."""

    __slots__ = (
        "slug",
        "name",
        "category",
        "package_prefixes",
        "native_filenames",
        "native_symbols",
        "manifest_components",
        "resilient_strings",
        "resilient_patterns_lower",
        "resilient_regex",
        "minhash_sig",
    )

    def __init__(self, raw: dict[str, Any]) -> None:
        self.slug: str = raw["slug"]
        self.name: str = raw["name"]
        self.category: str = raw["category"]
        self.package_prefixes: tuple[str, ...] = tuple(raw.get("package_prefixes", []))
        native = raw.get("native_libs", {})
        self.native_filenames: tuple[str, ...] = tuple(
            f.lower() for f in native.get("filenames", [])
        )
        self.native_symbols: tuple[str, ...] = tuple(s.lower() for s in native.get("symbols", []))
        self.manifest_components: tuple[str, ...] = tuple(
            c.lower() for c in raw.get("manifest_components", [])
        )
        self.resilient_strings: tuple[str, ...] = tuple(raw.get("resilient_strings", []))
        self.resilient_patterns_lower: tuple[str, ...] = tuple(
            s.lower() for s in self.resilient_strings
        )
        if self.resilient_patterns_lower:
            escaped = [
                re.escape(p) for p in sorted(self.resilient_patterns_lower, key=len, reverse=True)
            ]
            self.resilient_regex: re.Pattern[str] | None = re.compile("|".join(escaped))
        else:
            self.resilient_regex = None

        shingles = shingle_strings(self.resilient_strings)
        self.minhash_sig: list[int] = compute_minhash(shingles)


class CompiledSignatureIndex:
    """Pre-compiled single-pass regex and prefix lookup across all SDK signatures."""

    __slots__ = (
        "signatures",
        "all_pkg_prefixes",
        "prefix_to_sdk_idxs",
        "pattern_to_sdk_idxs",
        "master_regex",
    )

    def __init__(self, signatures: list[SdkSignature]) -> None:
        self.signatures = signatures
        prefix_map: dict[str, list[int]] = {}
        pat_map: dict[str, list[int]] = {}

        for idx, sig in enumerate(signatures):
            for pfx in sig.package_prefixes:
                prefix_map.setdefault(pfx, []).append(idx)
            for pat in sig.resilient_patterns_lower:
                pat_map.setdefault(pat, []).append(idx)

        self.all_pkg_prefixes: tuple[str, ...] = tuple(prefix_map.keys())
        self.prefix_to_sdk_idxs = prefix_map
        self.pattern_to_sdk_idxs = pat_map
        if pat_map:
            sorted_pats = sorted(pat_map.keys(), key=len, reverse=True)
            self.master_regex: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(p) for p in sorted_pats)
            )
        else:
            self.master_regex = None


def load_signatures(path: Path = SIGNATURES_PATH) -> list[SdkSignature]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return [SdkSignature(entry) for entry in data]


DEFAULT_SIGNATURES: list[SdkSignature] = load_signatures()
DEFAULT_INDEX = CompiledSignatureIndex(DEFAULT_SIGNATURES)


def _resilient_string_score(hits: list[str]) -> float:
    """Scale resilient string score up to 0.55; require >=2 hits or 1 URL/endpoint marker."""
    if not hits:
        return 0.0
    has_url_marker = any("://" in h for h in hits)
    n = len(hits)
    if n == 1 and not has_url_marker:
        return 0.0
    if n == 1 and has_url_marker:
        return 0.45
    if n == 2:
        return 0.45
    if n == 3:
        return 0.50
    return 0.55


def _collect_manifest_haystack(manifest: ManifestInfo) -> list[tuple[str, str]]:
    """Return `(value, source)` pairs for manifest components."""
    items: list[tuple[str, str]] = []
    for prov in manifest.providers:
        if prov.get("name"):
            items.append((prov["name"], "AndroidManifest.xml:provider"))
        if prov.get("authorities"):
            items.append((prov["authorities"], "AndroidManifest.xml:provider_auth"))
    for svc in manifest.services:
        items.append((svc, "AndroidManifest.xml:service"))
    for rcv in manifest.receivers:
        items.append((rcv, "AndroidManifest.xml:receiver"))
    for act in manifest.activities:
        items.append((act, "AndroidManifest.xml:activity"))
    for k, v in manifest.meta_data.items():
        if v and v.strip().lower() in ("false", "0"):
            continue
        items.append((k, "AndroidManifest.xml:meta-data"))
        if v:
            items.append((v, "AndroidManifest.xml:meta-data"))
    return items


def match_sdks(
    manifest: ManifestInfo,
    dex_stats_list: list[DexStats],
    native_libs: list[NativeLibInfo],
    apk_minhash_sig: list[int] | None = None,
    simulate_r8: bool = False,
    signatures: list[SdkSignature] | None = None,
    pre_filtered_by_dex: list[tuple[str, list[str]]] | None = None,
) -> tuple[list[SdkMatch], list[SdkMatch]]:
    """Run multi-signal resilient SDK matching and naive package-only baseline.

    Returns `(resilient_detections, naive_package_detections)`.
    """
    if signatures is None:
        index = DEFAULT_INDEX
        sigs = DEFAULT_INDEX.signatures
    else:
        sigs = signatures
        index = CompiledSignatureIndex(sigs)

    num_sigs = len(sigs)

    # 1. Single-pass package prefix scan across all class descriptors (skipped when simulate_r8=True)
    pkg_hits_by_sdk: list[list[tuple[str, str]]] = [[] for _ in range(num_sigs)]
    if not simulate_r8 and index.all_pkg_prefixes:
        all_prefixes = index.all_pkg_prefixes
        pfx_map = index.prefix_to_sdk_idxs
        for dex in dex_stats_list:
            dex_name = dex.filename
            for cls_desc in dex.class_descriptors:
                if cls_desc.startswith(all_prefixes):
                    for pfx, sdk_idxs in pfx_map.items():
                        if cls_desc.startswith(pfx):
                            for s_idx in sdk_idxs:
                                lst = pkg_hits_by_sdk[s_idx]
                                if len(lst) < 3:
                                    lst.append((cls_desc, dex_name))

    # 2. Build per-DEX joined lowercase haystack ONCE & scan via C-speed str.__contains__
    dex_joined_sources: list[tuple[str, str]] = []
    if pre_filtered_by_dex is not None:
        all_filtered_for_mh: list[str] = []
        for fname, flist in pre_filtered_by_dex:
            all_filtered_for_mh.extend(flist)
            dex_joined_sources.append((fname, "\n".join(flist).lower()))
    else:
        all_filtered_for_mh = []
        for dex in dex_stats_list:
            filtered = filter_dex_strings(dex.strings)
            all_filtered_for_mh.extend(filtered)
            dex_joined_sources.append((dex.filename, "\n".join(filtered).lower()))

    if apk_minhash_sig is None:
        apk_shingles = shingle_strings(all_filtered_for_mh)
        apk_minhash_sig = compute_minhash(apk_shingles)

    str_hits_by_sdk: list[list[tuple[str, str, str]]] = [[] for _ in range(num_sigs)]
    joined_all = "\n".join(j for _, j in dex_joined_sources if j)
    if joined_all:
        for pat, sdk_idxs in index.pattern_to_sdk_idxs.items():
            if pat not in joined_all:
                continue
            # Resolve exact DEX source & line sample ONLY for matched patterns
            for dex_name, joined in dex_joined_sources:
                pos = joined.find(pat)
                if pos == -1:
                    continue
                line_start = joined.rfind("\n", 0, pos) + 1
                line_end = joined.find("\n", pos + len(pat))
                if line_end == -1:
                    line_end = len(joined)
                sample_val = joined[line_start:line_end][:120]
                for s_idx in sdk_idxs:
                    if len(str_hits_by_sdk[s_idx]) < 6:
                        str_hits_by_sdk[s_idx].append((pat, sample_val, dex_name))
                break

    manifest_items = _collect_manifest_haystack(manifest)
    manifest_lower = [(val.lower(), val, src) for val, src in manifest_items]

    resilient_matches: list[SdkMatch] = []
    naive_matches: list[SdkMatch] = []

    for idx, sig in enumerate(sigs):
        evidence: list[EvidenceItem] = []
        matched_by_package = False
        matched_by_resilient = False
        score = 0.0

        # Package prefix signal
        pkg_hits = pkg_hits_by_sdk[idx]
        if pkg_hits:
            matched_by_package = True
            score += SCORE_PACKAGE_PREFIX
            for cls_desc, dex_name in pkg_hits[:2]:
                evidence.append(EvidenceItem(signal="package", value=cls_desc, source=dex_name))
            naive_matches.append(
                SdkMatch(
                    slug=sig.slug,
                    name=sig.name,
                    category=sig.category,
                    confidence=SCORE_PACKAGE_PREFIX,
                    detection_mode="package_only",
                    matched_by_package=True,
                    matched_by_resilient=False,
                    minhash_jaccard=0.0,
                    evidence=[
                        EvidenceItem(signal="package", value=v, source=s) for v, s in pkg_hits[:3]
                    ],
                )
            )

        # Native .so signal
        native_hit = False
        if sig.native_filenames or sig.native_symbols:
            for nlib in native_libs:
                fname_lower = nlib.filename.lower()
                if fname_lower in sig.native_filenames:
                    native_hit = True
                    evidence.append(
                        EvidenceItem(signal="native_so", value=nlib.filename, source=nlib.path)
                    )
                    if len(evidence) >= MAX_EVIDENCE_ITEMS:
                        break
                if sig.native_symbols and nlib.exported_symbols:
                    for sym in nlib.exported_symbols:
                        sym_lower = sym.lower()
                        if any(pat in sym_lower for pat in sig.native_symbols):
                            native_hit = True
                            evidence.append(
                                EvidenceItem(signal="native_so", value=sym, source=nlib.path)
                            )
                            break
                if native_hit and len(evidence) >= MAX_EVIDENCE_ITEMS:
                    break
        if native_hit:
            matched_by_resilient = True
            score += SCORE_NATIVE_SO

        # Manifest component signal
        manifest_hit = False
        if sig.manifest_components:
            seen_manifest_vals: set[str] = set()
            for comp_pat in sig.manifest_components:
                for val_lower, val_orig, src in manifest_lower:
                    if comp_pat in val_lower and val_orig not in seen_manifest_vals:
                        seen_manifest_vals.add(val_orig)
                        manifest_hit = True
                        evidence.append(
                            EvidenceItem(signal="manifest", value=val_orig, source=src)
                        )
                        if len(seen_manifest_vals) >= 3:
                            break
                if len(seen_manifest_vals) >= 3:
                    break
        if manifest_hit:
            matched_by_resilient = True
            score += SCORE_MANIFEST

        # Resilient DEX string literals & MinHash
        matched_patterns = str_hits_by_sdk[idx]
        str_score = _resilient_string_score([p for p, _, _ in matched_patterns])
        mh_jaccard = minhash_jaccard(apk_minhash_sig, sig.minhash_sig)

        if str_score > 0.0:
            matched_by_resilient = True
            score += str_score
            for _pat, sample_val, dex_name in matched_patterns:
                if len(evidence) >= MAX_EVIDENCE_ITEMS:
                    break
                evidence.append(
                    EvidenceItem(signal="dex_string", value=sample_val, source=dex_name)
                )

        final_conf = min(MAX_CONFIDENCE, round(score, 4))
        if final_conf >= CONFIDENCE_THRESHOLD:
            if matched_by_resilient and not matched_by_package:
                mode = "obfuscation_resilient"
            elif matched_by_resilient and matched_by_package:
                mode = "multi_signal"
            else:
                mode = "package_only"

            resilient_matches.append(
                SdkMatch(
                    slug=sig.slug,
                    name=sig.name,
                    category=sig.category,
                    confidence=final_conf,
                    detection_mode=mode,
                    matched_by_package=matched_by_package,
                    matched_by_resilient=matched_by_resilient,
                    minhash_jaccard=mh_jaccard,
                    evidence=evidence[:MAX_EVIDENCE_ITEMS],
                )
            )

    resilient_matches.sort(key=lambda m: (-m.confidence, m.name))
    naive_matches.sort(key=lambda m: m.name)
    return resilient_matches, naive_matches
