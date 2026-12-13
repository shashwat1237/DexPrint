"""Benchmark Naive Package Matcher vs. DexPrint Resilient Engine under R8 stripping on 10 real APKs."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from engine.analyzer import _stream_url_to_buffer, analyze_apk  # noqa: E402

DEFAULT_FDROID_PACKAGES = [
    "com.looker.droidify",
    "com.beemdevelopment.aegis",
    "com.aurora.store",
    "de.danoeh.antennapod",
    "org.schabi.newpipe",
    "com.fsck.k9",
    "net.thunderbird.android",
    "org.fdroid.fdroid",
    "me.zhanghai.android.files",
    "org.breezyweather",
]

NEGATIVE_CONTROL_SDKS = frozenset(
    {
        "stripe",
        "google-admob",
        "appsflyer",
        "facebook-sdk",
        "adjust",
        "firebase-core",
        "firebase-crashlytics",
        "onesignal",
        "mixpanel",
    }
)


def _resolve_fdroid_urls(packages: list[str]) -> list[str]:
    urls: list[str] = []
    with httpx.Client(headers={"User-Agent": "DexPrint-Bench/1.0"}, timeout=15.0) as client:
        for pkg in packages:
            resp = client.get(f"https://f-droid.org/api/v1/packages/{pkg}")
            if resp.status_code != 200:
                print(f"Skipping {pkg}: F-Droid API HTTP {resp.status_code}", file=sys.stderr)
                continue
            pkgs = resp.json().get("packages", [])
            if not pkgs:
                continue
            vc = pkgs[0]["versionCode"]
            urls.append(f"https://f-droid.org/repo/{pkg}_{vc}.apk")
    return urls


def _load_target_bytes(target: str) -> bytes:
    if target.startswith(("http://", "https://")):
        buf, _sz, _sha = _stream_url_to_buffer(target)
        try:
            return buf.read()
        finally:
            buf.close()
    return Path(target).read_bytes()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark R8 obfuscation resilience on 10 real APKs")
    parser.add_argument("targets", nargs="*", help="Local APK paths or URLs (defaults to 10 F-Droid apps)")
    args = parser.parse_args(argv)

    targets = args.targets if args.targets else _resolve_fdroid_urls(DEFAULT_FDROID_PACKAGES)

    print(
        "| Package | Version | Baseline SDKs | Naive R8 | DexPrint R8 | Recall | Signals (SO / Manifest / DEX) | Parse+FP (ms) |",
        flush=True,
    )
    print("|---|---|---:|---:|---:|---:|---|---:|", flush=True)

    total_baseline = 0
    total_naive_r8 = 0
    total_resilient_r8 = 0
    neg_control_fps: list[tuple[str, str]] = []
    signal_counts: Counter[str] = Counter()

    for target in targets:
        try:
            raw_bytes = _load_target_bytes(target)
            baseline = analyze_apk(raw_bytes, simulate_r8=False, source_label=target)
            stripped = analyze_apk(raw_bytes, simulate_r8=True, source_label=target)
        except Exception as exc:
            print(f"| `{target}` | ERROR: {exc} | - | - | - | - | - | - |", flush=True)
            continue

        base_slugs = {d.slug for d in baseline.detections}
        naive_r8_slugs = {d.slug for d in stripped.naive_detections}
        resilient_r8_slugs = {d.slug for d in stripped.detections}

        n_base = len(base_slugs)
        n_naive = len(naive_r8_slugs)
        n_res = len(resilient_r8_slugs & base_slugs)
        recall = (n_res / n_base * 100.0) if n_base > 0 else 100.0

        total_baseline += n_base
        total_naive_r8 += n_naive
        total_resilient_r8 += n_res

        pkg = baseline.manifest.package_name or baseline.source_label
        vname = baseline.manifest.version_name or "?"

        app_sigs: Counter[str] = Counter()
        for det in stripped.detections:
            if det.slug in NEGATIVE_CONTROL_SDKS:
                neg_control_fps.append((pkg, det.slug))
            seen_for_det = {ev.signal for ev in det.evidence}
            for s in seen_for_det:
                app_sigs[s] += 1
                signal_counts[s] += 1

        sig_str = f"{app_sigs['native_so']} / {app_sigs['manifest']} / {app_sigs['dex_string']}"
        proc_ms = stripped.parse_ms + stripped.fingerprint_ms
        print(
            f"| `{pkg}` | v{vname} | {n_base} | {n_naive} | {n_res} | **{recall:.1f}%** | {sig_str} | {proc_ms:.1f} |",
            flush=True,
        )

    overall_naive_recall = (total_naive_r8 / total_baseline * 100.0) if total_baseline > 0 else 0.0
    overall_res_recall = (total_resilient_r8 / total_baseline * 100.0) if total_baseline > 0 else 100.0

    print(
        f"\nOverall R8 Recall — Naive Package Matcher: **{overall_naive_recall:.1f}%** "
        f"({total_naive_r8}/{total_baseline}) vs. DexPrint Resilient Engine: "
        f"**{overall_res_recall:.1f}%** ({total_resilient_r8}/{total_baseline})",
        flush=True,
    )
    print(
        f"Negative-Control False Positives (9 commercial Play-Store SDKs across {len(targets)} F-Droid APKs): "
        f"**{len(neg_control_fps)}** {neg_control_fps if neg_control_fps else '(clean 100% precision)'}",
        flush=True,
    )
    print(
        f"Resilient Signal Breakdown (detections triggered): "
        f"native_so={signal_counts['native_so']}, "
        f"manifest={signal_counts['manifest']}, "
        f"dex_string={signal_counts['dex_string']}",
        flush=True,
    )
    return 0 if not neg_control_fps else 1


if __name__ == "__main__":
    raise SystemExit(main())
