"""Seed Supabase/Neon PostgreSQL with 20+ real multi-version F-Droid APKs + 150k synthetic app_versions."""

from __future__ import annotations

import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psycopg
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from engine.analyzer import analyze_apk  # noqa: E402
from engine.fingerprinter import DEFAULT_SIGNATURES  # noqa: E402

# Curated open-source F-Droid packages; versions are resolved live via F-Droid v1 API
FDROID_CANDIDATES: list[tuple[str, str, str]] = [
    ("com.looker.droidify", "Droid-ify", "Utilities"),
    ("com.beemdevelopment.aegis", "Aegis Authenticator", "Security"),
    ("com.aurora.store", "Aurora Store", "Utilities"),
    ("de.danoeh.antennapod", "AntennaPod", "Media"),
    ("org.schabi.newpipe", "NewPipe", "Media"),
    ("com.fsck.k9", "K-9 Mail", "Communication"),
    ("net.thunderbird.android", "Thunderbird", "Communication"),
    ("org.fdroid.fdroid", "F-Droid", "Utilities"),
    ("me.zhanghai.android.files", "Material Files", "Utilities"),
    ("org.fossify.notes", "Fossify Notes", "Productivity"),
    ("org.breezyweather", "Breezy Weather", "Weather"),
    ("com.keylesspalace.tusky", "Tusky", "Social"),
    ("app.olauncher", "Olauncher", "Productivity"),
]

MAX_REAL_APK_BYTES = 24 * 1024 * 1024
TARGET_REAL_APPS = 9
VERSIONS_PER_REAL_APP = 3
TARGET_REAL_APKS = 24

SYNTH_APP_COUNT = 30_000
SYNTH_VERSIONS_PER_APP = 5  # 150,000 total app_versions


def _get_db_url() -> str:
    load_dotenv(ROOT_DIR / ".env")
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError("DATABASE_URL is not set. Copy .env.example to .env and configure it.")
    return url


def ensure_schema_and_sdks(conn: psycopg.Connection[Any]) -> dict[str, int]:
    schema_sql = (ROOT_DIR / "sql" / "001_schema.sql").read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(schema_sql)
        for sig in DEFAULT_SIGNATURES:
            cur.execute(
                """
                INSERT INTO sdks (slug, name, category)
                VALUES (%s, %s, %s)
                ON CONFLICT (slug) DO UPDATE
                  SET name = EXCLUDED.name,
                      category = EXCLUDED.category
                """,
                (sig.slug, sig.name, sig.category),
            )
        cur.execute("SELECT slug, id FROM sdks")
        sdk_map = {row[0]: int(row[1]) for row in cur.fetchall()}
    conn.commit()
    return sdk_map


def _discover_fdroid_versions(
    client: httpx.Client,
    package_name: str,
    max_versions: int = VERSIONS_PER_REAL_APP,
) -> list[tuple[int, str, str]]:
    """Return up to `max_versions` distinct lightweight (versionCode, versionName, apk_url) tuples."""
    api_url = f"https://f-droid.org/api/v1/packages/{package_name}"
    resp = client.get(api_url, timeout=15.0)
    if resp.status_code != 200:
        return []
    payload = resp.json()
    packages = payload.get("packages", [])
    seen_codes: set[int] = set()
    chosen: list[tuple[int, str, str]] = []

    for pkg in packages:
        vcode = int(pkg["versionCode"])
        vname = str(pkg.get("versionName") or vcode)
        if vcode in seen_codes:
            continue
        seen_codes.add(vcode)
        apk_url = f"https://f-droid.org/repo/{package_name}_{vcode}.apk"
        try:
            head = client.head(apk_url, follow_redirects=True, timeout=10.0)
            if head.status_code != 200:
                continue
            clen = head.headers.get("content-length")
            if clen and clen.isdigit() and int(clen) > MAX_REAL_APK_BYTES:
                continue
        except httpx.HTTPError:
            continue
        chosen.append((vcode, vname, apk_url))
        if len(chosen) >= max_versions:
            break
    return chosen


def seed_real_fdroid_apks(
    conn: psycopg.Connection[Any],
    sdk_map: dict[str, int],
) -> int:
    print("\n[1/2] Seeding real multi-version F-Droid APKs...")
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM app_versions WHERE source_type = 'real_apk'")
        existing_real = int(cur.fetchone()[0])
    if existing_real >= TARGET_REAL_APKS:
        print(f"  Already have {existing_real} real_apk rows (>= {TARGET_REAL_APKS}); refreshing SDK detections if new signatures exist.")

    inserted_apks = existing_real
    apps_with_apks = 0

    with httpx.Client(headers={"User-Agent": "DexPrint-Seeder/1.0"}) as client:
        for pkg_name, display_name, category in FDROID_CANDIDATES:
            if inserted_apks >= TARGET_REAL_APKS and apps_with_apks >= TARGET_REAL_APPS:
                break

            versions = _discover_fdroid_versions(client, pkg_name, max_versions=VERSIONS_PER_REAL_APP)
            if len(versions) < 2:
                print(f"  - Skip {pkg_name}: fewer than 2 <=24MB versions found on F-Droid")
                continue

            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO apps (package_name, display_name, category)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (package_name) DO UPDATE
                      SET display_name = EXCLUDED.display_name
                    RETURNING id
                    """,
                    (pkg_name, display_name, category),
                )
                app_id = int(cur.fetchone()[0])
            conn.commit()

            app_added_any = False
            prev_sdk_set: set[str] | None = None

            # Process oldest -> newest so SDK churn diffs log naturally
            for vcode, vname, apk_url in reversed(versions):
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id FROM app_versions WHERE app_id = %s AND version_code = %s",
                        (app_id, vcode),
                    )
                    if cur.fetchone():
                        app_added_any = True
                        continue

                print(f"  -> Analyzing {pkg_name} v{vname} ({vcode}) ...")
                try:
                    res = analyze_apk(apk_url, simulate_r8=False, source_label=apk_url)
                except Exception as exc:
                    print(f"     ! Failed {apk_url}: {exc}")
                    continue

                actual_vcode = res.manifest.version_code or vcode
                actual_vname = res.manifest.version_name or vname
                engine_ms = round(res.parse_ms + res.fingerprint_ms, 2)

                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO app_versions (
                          app_id, version_code, version_name, apk_sha256,
                          apk_size_bytes, bytes_read_bytes, dex_count, class_count,
                          string_count, obfuscation_ratio, parse_ms, peak_mem_mb,
                          minhash_prefix, source_type
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'real_apk')
                        ON CONFLICT DO NOTHING
                        RETURNING id
                        """,
                        (
                            app_id,
                            actual_vcode,
                            actual_vname,
                            res.apk_sha256,
                            res.io_stats.apk_size_bytes,
                            res.io_stats.bytes_read_bytes,
                            len(res.dex_stats),
                            res.total_classes,
                            res.total_strings,
                            round(res.obfuscation_ratio, 4),
                            engine_ms,
                            round(res.peak_mem_mb, 3),
                            res.minhash_prefix,
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        continue
                    av_id = int(row[0])

                    for det in res.detections:
                        sdk_id = sdk_map.get(det.slug)
                        if not sdk_id:
                            continue
                        cur.execute(
                            """
                            INSERT INTO sdk_detections (
                              app_version_id, sdk_id, confidence, detection_mode,
                              matched_by_package, matched_by_resilient, evidence
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                            ON CONFLICT DO NOTHING
                            """,
                            (
                                av_id,
                                sdk_id,
                                det.confidence,
                                det.detection_mode,
                                det.matched_by_package,
                                det.matched_by_resilient,
                                json.dumps([e.to_dict() for e in det.evidence]),
                            ),
                        )

                    for w in res.warnings[:25]:
                        cur.execute(
                            """
                            INSERT INTO parse_warnings (app_version_id, file_entry, warning_code, message)
                            VALUES (%s, %s, %s, %s)
                            """,
                            (av_id, w.file_entry, w.warning_code, w.message),
                        )

                conn.commit()
                inserted_apks += 1
                app_added_any = True

                cur_sdk_set = {d.slug for d in res.detections}
                diff_note = ""
                if prev_sdk_set is not None and cur_sdk_set != prev_sdk_set:
                    added = sorted(cur_sdk_set - prev_sdk_set)
                    removed = sorted(prev_sdk_set - cur_sdk_set)
                    diff_note = f" [CHURN: +{added} -{removed}]"
                prev_sdk_set = cur_sdk_set

                print(
                    f"     OK: {res.total_classes:,} classes, {engine_ms:.1f}ms (dl {res.download_ms:.0f}ms), "
                    f"{len(res.detections)} SDKs ({[d.slug for d in res.detections]}){diff_note}"
                )

            if app_added_any:
                apps_with_apks += 1

    print(f"  Total real_apk rows in DB: {inserted_apks} across {apps_with_apks} multi-version apps")
    return inserted_apks


def seed_synthetic_scale_dataset(
    conn: psycopg.Connection[Any],
    sdk_map: dict[str, int],
) -> None:
    print(f"\n[2/2] Seeding synthetic scale dataset ({SYNTH_APP_COUNT:,} apps x {SYNTH_VERSIONS_PER_APP} versions = 150,000 rows)...")
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM app_versions WHERE source_type = 'synthetic_bench'")
        existing_synth = int(cur.fetchone()[0])
    if existing_synth >= SYNTH_APP_COUNT * SYNTH_VERSIONS_PER_APP:
        print(f"  Already have {existing_synth:,} synthetic_bench rows; skipping.")
        return

    rng = random.Random(20261212)
    categories = ["Finance", "Shopping", "Media", "Productivity", "Social", "Games", "Health", "Utilities"]
    sdk_ids = list(sdk_map.values())
    sdk_weights = [max(1, len(sdk_ids) - idx + 2) for idx in range(len(sdk_ids))]

    t0 = time.perf_counter()

    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM apps WHERE package_name LIKE 'com.bench.synth.%'")
        existing_apps = int(cur.fetchone()[0])

        if existing_apps < SYNTH_APP_COUNT:
            cur.execute("CREATE TEMP TABLE tmp_apps (package_name TEXT, display_name TEXT, category TEXT) ON COMMIT DROP")
            with cur.copy("COPY tmp_apps (package_name, display_name, category) FROM STDIN") as copy:
                for i in range(SYNTH_APP_COUNT):
                    cat = categories[i % len(categories)]
                    copy.write_row((f"com.bench.synth.app{i:05d}", f"BenchApp {i:05d}", cat))
            cur.execute(
                """
                INSERT INTO apps (package_name, display_name, category)
                SELECT package_name, display_name, category FROM tmp_apps
                ON CONFLICT (package_name) DO NOTHING
                """
            )
    conn.commit()

    with conn.cursor() as cur:
        cur.execute("SELECT id FROM apps WHERE package_name LIKE 'com.bench.synth.%' ORDER BY id")
        synth_app_ids = [int(r[0]) for r in cur.fetchall()]

    if 0 < existing_synth < SYNTH_APP_COUNT * SYNTH_VERSIONS_PER_APP:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM app_versions WHERE source_type = 'synthetic_bench'")
        conn.commit()

    t_ver_start = time.perf_counter()
    with conn.cursor() as cur:
        with cur.copy(
            """
            COPY app_versions (
              app_id, version_code, version_name, apk_sha256,
              apk_size_bytes, bytes_read_bytes, dex_count, class_count,
              string_count, obfuscation_ratio, parse_ms, peak_mem_mb,
              minhash_prefix, source_type
            ) FROM STDIN
            """
        ) as copy:
            for app_idx, app_id in enumerate(synth_app_ids):
                base_size = rng.randint(4_000_000, 28_000_000)
                base_obf = round(rng.uniform(0.05, 0.85), 4)
                # Partition synthetic MinHash bands into 500 cohorts for realistic band-overlap selectivity
                cohort_base = (app_idx % 500) * 100
                prefix = [cohort_base + b for b in range(16)]
                for v in range(1, SYNTH_VERSIONS_PER_APP + 1):
                    vcode = 100 + v * 10
                    vname = f"1.{v}.0"
                    sha = f"{app_id:012x}{v:04x}{'0' * 48}"[:64]
                    apk_sz = base_size + v * 120_000
                    read_sz = int(apk_sz * rng.uniform(0.28, 0.62))
                    dex_cnt = 1 if apk_sz < 15_000_000 else 2
                    cls_cnt = rng.randint(3500, 18000)
                    str_cnt = cls_cnt * 6
                    obf = min(0.95, round(base_obf + rng.uniform(-0.03, 0.05), 4))
                    parse_ms = round(rng.uniform(45.0, 290.0), 2)
                    peak_mem = round(rng.uniform(12.0, 48.0), 2)
                    copy.write_row(
                        (
                            app_id,
                            vcode,
                            vname,
                            sha,
                            apk_sz,
                            read_sz,
                            dex_cnt,
                            cls_cnt,
                            str_cnt,
                            obf,
                            parse_ms,
                            peak_mem,
                            prefix,
                            "synthetic_bench",
                        )
                    )
    conn.commit()
    ver_elapsed = time.perf_counter() - t_ver_start
    total_vers = len(synth_app_ids) * SYNTH_VERSIONS_PER_APP
    print(f"  COPY-loaded {total_vers:,} app_versions in {ver_elapsed:.2f}s ({total_vers / ver_elapsed:,.0f} rows/s)")

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, app_id, version_code, obfuscation_ratio
            FROM app_versions
            WHERE source_type = 'synthetic_bench'
            ORDER BY app_id, version_code
            """
        )
        ver_rows = cur.fetchall()

    t_det_start = time.perf_counter()
    det_count = 0
    current_app_id = -1
    active_sdks: list[int] = []

    with conn.cursor() as cur:
        with cur.copy(
            """
            COPY sdk_detections (
              app_version_id, sdk_id, confidence, detection_mode,
              matched_by_package, matched_by_resilient, evidence
            ) FROM STDIN
            """
        ) as copy:
            for av_id, app_id, _vcode, obf_ratio in ver_rows:
                if app_id != current_app_id:
                    current_app_id = app_id
                    chosen: list[int] = []
                    while len(chosen) < 3:
                        cand = rng.choices(sdk_ids, weights=sdk_weights, k=1)[0]
                        if cand not in chosen:
                            chosen.append(cand)
                    active_sdks = chosen
                else:
                    if len(active_sdks) > 1 and rng.random() < 0.18:
                        active_sdks.pop(rng.randrange(len(active_sdks)))
                    if len(active_sdks) < 5 and rng.random() < 0.22:
                        cand = rng.choices(sdk_ids, weights=sdk_weights, k=1)[0]
                        if cand not in active_sdks:
                            active_sdks.append(cand)

                is_heavily_obfuscated = obf_ratio >= 0.55
                for sdk_id in active_sdks:
                    if is_heavily_obfuscated and rng.random() < 0.65:
                        mode = "obfuscation_resilient"
                        by_pkg = False
                        by_res = True
                        conf = round(rng.uniform(0.60, 0.95), 3)
                    else:
                        mode = "multi_signal"
                        by_pkg = True
                        by_res = True
                        conf = round(rng.uniform(0.75, 0.99), 3)

                    copy.write_row((av_id, sdk_id, conf, mode, by_pkg, by_res, "[]"))
                    det_count += 1

    conn.commit()
    det_elapsed = time.perf_counter() - t_det_start
    total_elapsed = time.perf_counter() - t0
    print(f"  COPY-loaded {det_count:,} sdk_detections in {det_elapsed:.2f}s ({det_count / det_elapsed:,.0f} rows/s)")
    print(f"  Synthetic scale seeding complete in {total_elapsed:.2f}s total.")


def print_db_summary(conn: psycopg.Connection[Any]) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
              (SELECT COUNT(*) FROM apps) AS total_apps,
              (SELECT COUNT(*) FROM app_versions WHERE source_type = 'real_apk') AS real_versions,
              (SELECT COUNT(*) FROM app_versions WHERE source_type = 'synthetic_bench') AS synth_versions,
              (SELECT COUNT(*) FROM sdk_detections) AS total_detections,
              pg_size_pretty(pg_database_size(current_database())) AS db_size
            """
        )
        apps_cnt, real_cnt, synth_cnt, det_cnt, db_size = cur.fetchone()
    print(
        f"\n[DB Summary] apps={apps_cnt:,} | real_apk={real_cnt:,} | "
        f"synthetic_bench={synth_cnt:,} | sdk_detections={det_cnt:,} | "
        f"pg_database_size={db_size}"
    )


def main() -> int:
    db_url = _get_db_url()
    with psycopg.connect(db_url, prepare_threshold=None) as conn:
        sdk_map = ensure_schema_and_sdks(conn)
        seed_real_fdroid_apks(conn, sdk_map)
        seed_synthetic_scale_dataset(conn, sdk_map)
        print_db_summary(conn)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
