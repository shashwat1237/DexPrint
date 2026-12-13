"""Unit tests for multi-signal SDK fingerprinting, R8 survival, and ZIP-bomb guards."""

from __future__ import annotations

import io
import socket
import zipfile

import httpx
import pytest

from engine.analyzer import _stream_url_to_buffer, analyze_apk
from engine.fingerprinter import DEFAULT_SIGNATURES, match_sdks
from engine.models import DexStats, ManifestInfo, NativeLibInfo
from tests.test_axml_parser import build_sample_axml
from tests.test_dex_parser import build_minimal_dex


def _make_apk_bytes(
    manifest_bytes: bytes,
    dex_bytes: bytes,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("res/drawable/icon.png", b"\x89PNG\r\n\x1a\n" + b"A" * 4096)
        if extra_entries:
            for name, payload in extra_entries.items():
                zf.writestr(name, payload)
    return buf.getvalue()


def test_r8_obfuscation_survival_end_to_end() -> None:
    axml = build_sample_axml(utf8=True)
    # Include un-obfuscated OkHttp/Sentry strings AND un-obfuscated class descriptors initially
    strings = [
        "Lio/sentry/Sentry;",
        "Lokhttp3/OkHttpClient;",
        "La/b/c;",
        "okhttp/4.12.0",
        "OkHttp-Selected-Protocol",
        "OkHttp ConnectionPool",
        "X-Sentry-Auth",
        "sentry.java.android",
        "https://sentry.io/api/1/store/",
    ]
    dex = build_minimal_dex(strings, [0, 1, 2], [0, 1, 2])
    # Add minimal ELF64 header for libflutter.so
    elf64_stub = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 56 + b"FlutterMain\x00Dart_Initialize\x00"
    apk_bytes = _make_apk_bytes(
        axml,
        dex,
        extra_entries={"lib/arm64-v8a/libflutter.so": elf64_stub},
    )

    # Normal scan: both resilient and naive match
    res_normal = analyze_apk(apk_bytes, simulate_r8=False)
    slugs_normal = {d.slug for d in res_normal.detections}
    assert {"sentry", "okhttp", "flutter"}.issubset(slugs_normal)
    assert len(res_normal.naive_detections) >= 2
    assert res_normal.io_stats.bytes_skipped_bytes > 0

    # Simulated R8 scan: package signals stripped -> naive_detections == 0, resilient survives 100%!
    res_r8 = analyze_apk(apk_bytes, simulate_r8=True)
    slugs_r8 = {d.slug for d in res_r8.detections}
    assert res_r8.naive_detections == []
    assert {"sentry", "okhttp", "flutter"}.issubset(slugs_r8)
    for det in res_r8.detections:
        assert det.detection_mode == "obfuscation_resilient"
        assert det.matched_by_resilient is True
        assert det.matched_by_package is False


def test_false_positive_rejection() -> None:
    manifest = ManifestInfo(package_name="com.clean.minimalapp")
    dex = DexStats(
        filename="classes.dex",
        version="035",
        file_size=1024,
        string_count=4,
        type_count=1,
        proto_count=0,
        field_count=0,
        method_count=0,
        class_count=1,
        obfuscation_ratio=0.0,
        sha256="0" * 64,
        strings=[
            "http/1.1",  # only 1 non-URL token from okhttp -> must NOT trigger
            "android.intent.action.MAIN",
            "Loading preferences...",
            "Lcom/clean/minimalapp/MainActivity;",
        ],
        class_descriptors=["Lcom/clean/minimalapp/MainActivity;"],
    )
    detections, naive = match_sdks(manifest, [dex], [])
    assert detections == []
    assert naive == []


def test_zip_bomb_rejection_via_ratio() -> None:
    axml = build_sample_axml(utf8=True)
    dex = build_minimal_dex(["Lcom/clean/App;"], [0], [0])
    # Create a highly compressible 5 MB zero payload inside classes2.dex (>100x compression ratio!)
    bomb_payload = b"\x00" * (5 * 1024 * 1024)
    apk_bytes = _make_apk_bytes(
        axml,
        dex,
        extra_entries={"classes2.dex": bomb_payload},
    )
    res = analyze_apk(apk_bytes)
    assert any(w.warning_code == "ZIP_BOMB_RATIO" and w.file_entry == "classes2.dex" for w in res.warnings)
    # Primary classes.dex still parsed safely
    assert len(res.dex_stats) == 1
    assert res.manifest.package_name == "com.dexprint.sample"
    assert res.download_ms == 0.0
    assert res.parse_ms >= 0.0
    assert res.fingerprint_ms >= 0.0
    assert res.total_ms >= res.parse_ms + res.fingerprint_ms


def test_expanded_signatures_and_split_timings() -> None:
    assert len(DEFAULT_SIGNATURES) == 30
    manifest = ManifestInfo(
        package_name="com.example.worker",
        services=["androidx.work.impl.background.systemjob.SystemJobService"],
    )
    dex = DexStats(
        filename="classes.dex",
        version="035",
        file_size=512,
        string_count=2,
        type_count=1,
        proto_count=0,
        field_count=0,
        method_count=0,
        class_count=1,
        obfuscation_ratio=0.9,
        sha256="1" * 64,
        strings=["WM-WorkSpec", "androidx.work.workdb"],
        class_descriptors=["La/b/c;"],
    )
    nlib = NativeLibInfo(
        filename="libconscrypt_jni.so",
        abi="arm64-v8a",
        path="lib/arm64-v8a/libconscrypt_jni.so",
        file_size=1024,
        is_elf=True,
        elf_class="ELF64",
        inspected=True,
        exported_symbols=["Java_org_conscrypt_NativeCrypto_clinit"],
    )
    resilient, naive = match_sdks(manifest, [dex], [nlib], simulate_r8=True)
    slugs = {d.slug for d in resilient}
    assert naive == []
    assert "androidx-workmanager" in slugs
    assert "conscrypt" in slugs


def test_ssrf_redirect_hop_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object) -> list[tuple[object, ...]]:
        if host == "public.example.org":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        if host == "169.254.169.254":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        raise socket.gaierror(f"Unexpected host {host}")

    class FakeResp:
        status_code = 302
        headers = {"location": "https://169.254.169.254/latest/meta-data/"}

        def __enter__(self) -> "FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def stream(self, method: str, url: str, **kwargs: object) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(httpx, "Client", FakeClient)

    with pytest.raises(ValueError, match="Blocked non-public IP"):
        _stream_url_to_buffer("https://public.example.org/app.apk", require_https=True)
