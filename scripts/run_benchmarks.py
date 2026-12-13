"""Automated PostgreSQL EXPLAIN (ANALYZE, BUFFERS) before/after index benchmark."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

import psycopg
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

EXEC_TIME_RE = re.compile(r"Execution Time:\s*([0-9.]+)\s*ms")
BUFFERS_RE = re.compile(r"Buffers:\s*(.+)")

INDEX_NAMES = [
    "idx_app_versions_app_ver_desc",
    "idx_sdk_detections_sdk_ver",
    "idx_app_versions_real_only",
    "idx_sdk_detections_resilient_only",
]

BENCHMARK_QUERIES: list[dict[str, str]] = [
    {
        "query_key": "sdk_churn_events",
        "query_title": "Temporal SDK Churn Events via LAG() Window Function",
        "sql_text": """
WITH version_sdk AS (
  SELECT
    av.app_id,
    av.version_code,
    av.version_name,
    CASE WHEN sd.app_version_id IS NOT NULL THEN 1 ELSE 0 END AS has_sdk
  FROM app_versions av
  LEFT JOIN sdk_detections sd
    ON sd.app_version_id = av.id
   AND sd.sdk_id = {sdk_id}
  WHERE av.app_id IN (
    SELECT DISTINCT av2.app_id
    FROM sdk_detections sd2
    JOIN app_versions av2 ON av2.id = sd2.app_version_id
    WHERE sd2.sdk_id = {sdk_id}
  )
),
lagged AS (
  SELECT
    app_id,
    version_code,
    version_name,
    has_sdk,
    LAG(has_sdk) OVER (PARTITION BY app_id ORDER BY version_code) AS prev_has_sdk,
    LAG(version_name) OVER (PARTITION BY app_id ORDER BY version_code) AS prev_version_name
  FROM version_sdk
)
SELECT
  a.package_name,
  a.display_name,
  l.prev_version_name,
  l.version_name,
  l.version_code,
  CASE
    WHEN l.prev_has_sdk = 0 AND l.has_sdk = 1 THEN 'INSTALLED'
    ELSE 'CHURNED'
  END AS event_type
FROM lagged l
JOIN apps a ON a.id = l.app_id
WHERE l.prev_has_sdk IS NOT NULL
  AND l.prev_has_sdk <> l.has_sdk
ORDER BY l.version_code DESC, a.id
LIMIT 100
""".strip(),
    },
    {
        "query_key": "obfuscated_sdk_adoption",
        "query_title": "Obfuscated-Only Cohort Discovery (Partial Index Target)",
        "sql_text": """
SELECT
  a.package_name,
  a.display_name,
  av.version_code,
  av.version_name,
  av.obfuscation_ratio,
  sd.confidence,
  sd.detection_mode
FROM sdk_detections sd
JOIN app_versions av ON av.id = sd.app_version_id
JOIN apps a ON a.id = av.app_id
WHERE sd.sdk_id = {sdk_id}
  AND sd.matched_by_resilient = TRUE
  AND sd.matched_by_package = FALSE
  AND sd.confidence >= 0.6
ORDER BY sd.confidence DESC, av.obfuscation_ratio DESC
LIMIT 50
""".strip(),
    },
    {
        "query_key": "sdk_cooccurrence",
        "query_title": "Top-10 Co-Occurring SDKs on Latest App Versions",
        "sql_text": """
WITH latest_versions AS (
  SELECT DISTINCT ON (av.app_id)
    av.id AS app_version_id,
    av.app_id
  FROM app_versions av
  ORDER BY av.app_id, av.version_code DESC
),
target_apps AS (
  SELECT lv.app_version_id
  FROM latest_versions lv
  JOIN sdk_detections sd
    ON sd.app_version_id = lv.app_version_id
   AND sd.sdk_id = {sdk_id}
)
SELECT
  s.slug,
  s.name,
  s.category,
  COUNT(*) AS cooccurrence_count
FROM target_apps ta
JOIN sdk_detections sd2 ON sd2.app_version_id = ta.app_version_id
JOIN sdks s ON s.id = sd2.sdk_id
WHERE sd2.sdk_id <> {sdk_id}
GROUP BY s.id, s.slug, s.name, s.category
ORDER BY cooccurrence_count DESC
LIMIT 10
""".strip(),
    },
]


def _get_db_url() -> str:
    load_dotenv(ROOT_DIR / ".env")
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError("DATABASE_URL is not set.")
    return url


def _run_explain(conn: psycopg.Connection[Any], sql: str) -> tuple[float, str, str]:
    with conn.cursor() as cur:
        # Warm-up pass so buffer hits reflect steady-state PostgreSQL execution
        cur.execute(f"EXPLAIN (ANALYZE, BUFFERS) {sql}")
        cur.fetchall()
        cur.execute(f"EXPLAIN (ANALYZE, BUFFERS) {sql}")
        lines = [row[0] for row in cur.fetchall()]
    plan_text = "\n".join(lines)
    exec_ms = 0.0
    m = EXEC_TIME_RE.search(plan_text)
    if m:
        exec_ms = float(m.group(1))
    buf_matches = BUFFERS_RE.findall(plan_text)
    buffers_summary = buf_matches[0].strip() if buf_matches else "n/a"
    return exec_ms, buffers_summary, plan_text


def main() -> int:
    db_url = _get_db_url()
    indexes_sql = (ROOT_DIR / "sql" / "002_indexes.sql").read_text(encoding="utf-8")

    with psycopg.connect(db_url, prepare_threshold=None) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM sdks WHERE slug = 'okhttp' LIMIT 1")
            row = cur.fetchone()
            if not row:
                cur.execute("SELECT id FROM sdks ORDER BY id LIMIT 1")
                row = cur.fetchone()
            if not row:
                raise RuntimeError("No SDK rows found. Run scripts/seed_db.py first.")
            target_sdk_id = int(row[0])

            cur.execute("SELECT COUNT(*) FROM app_versions")
            app_version_rows = int(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM sdk_detections")
            detection_rows = int(cur.fetchone()[0])

        print(
            f"Benchmarking against {app_version_rows:,} app_versions and "
            f"{detection_rows:,} sdk_detections (target sdk_id={target_sdk_id})...\n"
        )

        # Phase 1: Drop targeted indexes & measure baseline
        with conn.cursor() as cur:
            for idx_name in INDEX_NAMES:
                cur.execute(f"DROP INDEX IF EXISTS {idx_name}")
            cur.execute("ANALYZE apps; ANALYZE app_versions; ANALYZE sdks; ANALYZE sdk_detections;")
        conn.commit()

        before_results: dict[str, tuple[float, str, str]] = {}
        for q in BENCHMARK_QUERIES:
            rendered = q["sql_text"].format(sdk_id=target_sdk_id)
            before_results[q["query_key"]] = _run_explain(conn, rendered)

        # Phase 2: Create targeted indexes & measure optimized plans
        with conn.cursor() as cur:
            cur.execute(indexes_sql)
            cur.execute("ANALYZE apps; ANALYZE app_versions; ANALYZE sdks; ANALYZE sdk_detections;")
        conn.commit()

        after_results: dict[str, tuple[float, str, str]] = {}
        for q in BENCHMARK_QUERIES:
            rendered = q["sql_text"].format(sdk_id=target_sdk_id)
            after_results[q["query_key"]] = _run_explain(conn, rendered)

        # Phase 3: Store results in benchmark_runs & print Markdown summary
        print("| Query Key | Before (ms) | After (ms) | Speedup | Before Buffers | After Buffers |")
        print("|---|---:|---:|---:|---|---|")

        with conn.cursor() as cur:
            for q in BENCHMARK_QUERIES:
                key = q["query_key"]
                b_ms, b_buf, b_plan = before_results[key]
                a_ms, a_buf, a_plan = after_results[key]
                speedup = round(b_ms / max(a_ms, 0.01), 2)
                display_sql = q["sql_text"].format(sdk_id="$1")

                cur.execute(
                    """
                    INSERT INTO benchmark_runs (
                      query_key, query_title, sql_text,
                      app_version_rows, detection_rows,
                      before_ms, after_ms, speedup_factor,
                      before_buffers, after_buffers,
                      plan_before, plan_after, ran_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (query_key) DO UPDATE SET
                      query_title = EXCLUDED.query_title,
                      sql_text = EXCLUDED.sql_text,
                      app_version_rows = EXCLUDED.app_version_rows,
                      detection_rows = EXCLUDED.detection_rows,
                      before_ms = EXCLUDED.before_ms,
                      after_ms = EXCLUDED.after_ms,
                      speedup_factor = EXCLUDED.speedup_factor,
                      before_buffers = EXCLUDED.before_buffers,
                      after_buffers = EXCLUDED.after_buffers,
                      plan_before = EXCLUDED.plan_before,
                      plan_after = EXCLUDED.plan_after,
                      ran_at = NOW()
                    """,
                    (
                        key,
                        q["query_title"],
                        display_sql,
                        app_version_rows,
                        detection_rows,
                        b_ms,
                        a_ms,
                        speedup,
                        b_buf,
                        a_buf,
                        b_plan,
                        a_plan,
                    ),
                )
                print(
                    f"| `{key}` | {b_ms:.2f} | {a_ms:.2f} | **{speedup:.2f}x** | `{b_buf}` | `{a_buf}` |"
                )
        conn.commit()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
