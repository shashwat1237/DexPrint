"""DexPrint CLI: `python cli.py scan <path-or-url> [--json] [--simulate-r8]`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.analyzer import analyze_apk


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dexprint",
        description="DexPrint: Obfuscation-Resilient Android APK Static Analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a local APK file or HTTP(S) APK URL")
    scan_cmd.add_argument("target", help="Local path to .apk or HTTP(S) URL")
    scan_cmd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    scan_cmd.add_argument(
        "--simulate-r8",
        action="store_true",
        help="Strip package prefixes & class names to simulate aggressive R8 obfuscation",
    )
    return parser


def _print_human(result_dict: dict) -> None:
    manifest = result_dict["manifest"]
    io = result_dict["io_stats"]
    print(f"=== DexPrint Analysis: {result_dict['source_label']} ===")
    print(f"SHA-256         : {result_dict['apk_sha256']}")
    print(
        f"Package         : {manifest['package_name'] or '(unknown)'} "
        f"v{manifest['version_name'] or '?'} (code={manifest['version_code']})"
    )
    print(
        f"SDK Levels      : minSdk={manifest['min_sdk']} targetSdk={manifest['target_sdk']} "
        f"| Permissions={len(manifest['permissions'])}"
    )
    print(
        f"DEX Files       : {len(result_dict['dex_stats'])} | "
        f"Classes={result_dict['total_classes']:,} | "
        f"Strings={result_dict['total_strings']:,} | "
        f"Obfuscation Ratio={result_dict['obfuscation_ratio']:.2%}"
    )
    print(
        f"I/O Streaming   : Read {io['bytes_read_bytes']:,} / {io['apk_size_bytes']:,} bytes "
        f"({io['io_savings_pct']:.1f}% archive skipped, {io['inspected_entries']}/{io['total_entries']} entries)"
    )
    print(
        f"Performance     : parse={result_dict['parse_ms']:.1f} ms | "
        f"fingerprint={result_dict['fingerprint_ms']:.1f} ms | "
        f"download={result_dict['download_ms']:.1f} ms | "
        f"total={result_dict['total_ms']:.1f} ms | "
        f"Peak RSS: {result_dict['peak_mem_mb']:.2f} MB | "
        f"Simulate R8: {result_dict['simulate_r8']}"
    )

    if result_dict["native_libs"]:
        abis = sorted({n["abi"] for n in result_dict["native_libs"]})
        print(f"Native Libs     : {len(result_dict['native_libs'])} .so files across ABIs {abis}")

    print("\n--- Detected SDKs (Resilient Engine) ---")
    if not result_dict["detections"]:
        print("  (none)")
    for det in result_dict["detections"]:
        print(
            f"  * {det['name']} [{det['category']}] "
            f"conf={det['confidence']:.2f} mode={det['detection_mode']} "
            f"minhash_j={det['minhash_jaccard']:.3f}"
        )
        for ev in det["evidence"][:4]:
            print(f"      - ({ev['signal']}) {ev['value']} @ {ev['source']}")

    if result_dict["simulate_r8"]:
        print(
            f"\n--- Naive Package-Only Baseline (simulate_r8=True): "
            f"{len(result_dict['naive_detections'])} detections ---"
        )

    if result_dict["warnings"]:
        print("\n--- Parse Warnings ---")
        for w in result_dict["warnings"]:
            print(f"  [{w['warning_code']}] {w['file_entry']}: {w['message']}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = args.target
        if not target.startswith(("http://", "https://")):
            target = str(Path(target))
        result = analyze_apk(target, simulate_r8=args.simulate_r8)
        payload = result.to_dict()
        if args.as_json:
            print(json.dumps(payload, indent=2))
        else:
            _print_human(payload)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
