import { NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

const MARKET_SHARE_SQL = `
WITH latest_versions AS (
  SELECT DISTINCT ON (av.app_id)
    av.id AS app_version_id,
    av.source_type
  FROM app_versions av
  ORDER BY av.app_id, av.version_code DESC
),
latest_counts AS (
  SELECT
    sd.sdk_id,
    COUNT(*) AS latest_app_count,
    COUNT(*) FILTER (WHERE lv.source_type = 'real_apk') AS real_app_count,
    COUNT(*) FILTER (
      WHERE sd.matched_by_resilient = TRUE AND sd.matched_by_package = FALSE
    ) AS resilient_only_count,
    ROUND(AVG(sd.confidence)::numeric, 3)::float8 AS avg_confidence
  FROM sdk_detections sd
  JOIN latest_versions lv ON lv.app_version_id = sd.app_version_id
  GROUP BY sd.sdk_id
)
SELECT
  s.id,
  s.slug,
  s.name,
  s.category,
  COALESCE(lc.latest_app_count, 0) AS latest_app_count,
  COALESCE(lc.real_app_count, 0) AS real_app_count,
  COALESCE(lc.resilient_only_count, 0) AS resilient_only_count,
  COALESCE(lc.avg_confidence, 0) AS avg_confidence
FROM sdks s
LEFT JOIN latest_counts lc ON lc.sdk_id = s.id
ORDER BY latest_app_count DESC, s.name ASC
`.trim();

export async function GET() {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured." },
      { status: 503 }
    );
  }

  try {
    const [sdkRes, appCountRes] = await Promise.all([
      query<{
        id: number;
        slug: string;
        name: string;
        category: string;
        latest_app_count: string;
        real_app_count: string;
        resilient_only_count: string;
        avg_confidence: number;
      }>(MARKET_SHARE_SQL),
      query<{ total_apps: string }>(`SELECT COUNT(*) AS total_apps FROM apps`),
    ]);

    const totalApps = Number(appCountRes.rows[0]?.total_apps ?? 0);

    return NextResponse.json({
      total_apps: totalApps,
      sql_text: MARKET_SHARE_SQL,
      sdks: sdkRes.rows.map((row) => {
        const latestApps = Number(row.latest_app_count);
        const resilientOnly = Number(row.resilient_only_count);
        return {
          id: row.id,
          slug: row.slug,
          name: row.name,
          category: row.category,
          latest_app_count: latestApps,
          real_app_count: Number(row.real_app_count),
          resilient_only_count: resilientOnly,
          obfuscated_share_pct:
            latestApps > 0 ? Number(((resilientOnly / latestApps) * 100).toFixed(1)) : 0,
          adoption_pct: totalApps > 0 ? Number(((latestApps / totalApps) * 100).toFixed(2)) : 0,
          avg_confidence: row.avg_confidence,
        };
      }),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
