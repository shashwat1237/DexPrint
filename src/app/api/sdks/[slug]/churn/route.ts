import { NextRequest, NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

const CHURN_EVENTS_SQL = `
WITH version_sdk AS (
  SELECT
    av.app_id,
    av.version_code,
    av.version_name,
    av.source_type,
    CASE WHEN sd.app_version_id IS NOT NULL THEN 1 ELSE 0 END AS has_sdk
  FROM app_versions av
  LEFT JOIN sdk_detections sd
    ON sd.app_version_id = av.id
   AND sd.sdk_id = $1
  WHERE av.app_id IN (
    SELECT DISTINCT av2.app_id
    FROM sdk_detections sd2
    JOIN app_versions av2 ON av2.id = sd2.app_version_id
    WHERE sd2.sdk_id = $1
  )
),
lagged AS (
  SELECT
    app_id,
    version_code,
    version_name,
    source_type,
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
  l.source_type,
  CASE
    WHEN l.prev_has_sdk = 0 AND l.has_sdk = 1 THEN 'INSTALLED'
    ELSE 'CHURNED'
  END AS event_type
FROM lagged l
JOIN apps a ON a.id = l.app_id
WHERE l.prev_has_sdk IS NOT NULL
  AND l.prev_has_sdk <> l.has_sdk
ORDER BY (l.source_type = 'real_apk') DESC, l.version_code DESC, a.id
LIMIT 60
`.trim();

const CHURN_SUMMARY_SQL = `
WITH version_sdk AS (
  SELECT
    av.app_id,
    av.version_code,
    CASE WHEN sd.app_version_id IS NOT NULL THEN 1 ELSE 0 END AS has_sdk
  FROM app_versions av
  LEFT JOIN sdk_detections sd
    ON sd.app_version_id = av.id
   AND sd.sdk_id = $1
  WHERE av.app_id IN (
    SELECT DISTINCT av2.app_id
    FROM sdk_detections sd2
    JOIN app_versions av2 ON av2.id = sd2.app_version_id
    WHERE sd2.sdk_id = $1
  )
),
lagged AS (
  SELECT
    has_sdk,
    LAG(has_sdk) OVER (PARTITION BY app_id ORDER BY version_code) AS prev_has_sdk
  FROM version_sdk
)
SELECT
  COUNT(*) FILTER (WHERE prev_has_sdk = 0 AND has_sdk = 1) AS total_installs,
  COUNT(*) FILTER (WHERE prev_has_sdk = 1 AND has_sdk = 0) AS total_churns
FROM lagged
WHERE prev_has_sdk IS NOT NULL
`.trim();

const OBFUSCATED_ADOPTION_SQL = `
SELECT
  a.package_name,
  a.display_name,
  av.version_code,
  av.version_name,
  av.obfuscation_ratio,
  av.source_type,
  sd.confidence,
  sd.detection_mode
FROM sdk_detections sd
JOIN app_versions av ON av.id = sd.app_version_id
JOIN apps a ON a.id = av.app_id
WHERE sd.sdk_id = $1
  AND sd.matched_by_resilient = TRUE
  AND sd.matched_by_package = FALSE
  AND sd.confidence >= 0.6
ORDER BY (av.source_type = 'real_apk') DESC, sd.confidence DESC, av.obfuscation_ratio DESC
LIMIT 25
`.trim();

const COOCCURRENCE_SQL = `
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
   AND sd.sdk_id = $1
)
SELECT
  s.slug,
  s.name,
  s.category,
  COUNT(*) AS cooccurrence_count
FROM target_apps ta
JOIN sdk_detections sd2 ON sd2.app_version_id = ta.app_version_id
JOIN sdks s ON s.id = sd2.sdk_id
WHERE sd2.sdk_id <> $1
GROUP BY s.id, s.slug, s.name, s.category
ORDER BY cooccurrence_count DESC
LIMIT 10
`.trim();

export async function GET(
  _req: NextRequest,
  context: { params: { slug: string } }
) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured." },
      { status: 503 }
    );
  }

  const slug = decodeURIComponent(context.params.slug);

  try {
    const sdkRes = await query<{ id: number; slug: string; name: string; category: string }>(
      `SELECT id, slug, name, category FROM sdks WHERE slug = $1`,
      [slug]
    );
    if (sdkRes.rows.length === 0) {
      return NextResponse.json({ error: `SDK '${slug}' not found` }, { status: 404 });
    }
    const sdk = sdkRes.rows[0];

    const t0 = performance.now();
    const [eventsRes, summaryRes, obfRes, coocRes] = await Promise.all([
      query<{
        package_name: string;
        display_name: string;
        prev_version_name: string;
        version_name: string;
        version_code: string;
        source_type: string;
        event_type: "INSTALLED" | "CHURNED";
      }>(CHURN_EVENTS_SQL, [sdk.id]),
      query<{ total_installs: string; total_churns: string }>(CHURN_SUMMARY_SQL, [sdk.id]),
      query<{
        package_name: string;
        display_name: string;
        version_code: string;
        version_name: string;
        obfuscation_ratio: number;
        source_type: string;
        confidence: number;
        detection_mode: string;
      }>(OBFUSCATED_ADOPTION_SQL, [sdk.id]),
      query<{
        slug: string;
        name: string;
        category: string;
        cooccurrence_count: string;
      }>(COOCCURRENCE_SQL, [sdk.id]),
    ]);
    const queryMs = Number((performance.now() - t0).toFixed(2));

    const summary = summaryRes.rows[0] ?? { total_installs: "0", total_churns: "0" };

    return NextResponse.json({
      sdk,
      query_ms: queryMs,
      summary: {
        total_installs: Number(summary.total_installs),
        total_churns: Number(summary.total_churns),
      },
      churn_events: eventsRes.rows.map((r) => ({
        ...r,
        version_code: Number(r.version_code),
      })),
      obfuscated_adoption: obfRes.rows.map((r) => ({
        ...r,
        version_code: Number(r.version_code),
      })),
      cooccurrence: coocRes.rows.map((r) => ({
        ...r,
        cooccurrence_count: Number(r.cooccurrence_count),
      })),
      sql_queries: {
        churn_events: CHURN_EVENTS_SQL,
        obfuscated_adoption: OBFUSCATED_ADOPTION_SQL,
        cooccurrence: COOCCURRENCE_SQL,
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
