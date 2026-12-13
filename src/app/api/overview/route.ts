import { NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET() {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured. Add it to .env to query PostgreSQL." },
      { status: 503 }
    );
  }

  try {
    const [countsRes, realStatsRes, survivalRes, benchRes, recentRealRes] = await Promise.all([
      query<{
        total_apps: string;
        real_apps: string;
        real_versions: string;
        synthetic_versions: string;
        total_versions: string;
        total_detections: string;
        total_sdks: string;
      }>(`
        SELECT
          (SELECT COUNT(*) FROM apps) AS total_apps,
          (SELECT COUNT(DISTINCT app_id) FROM app_versions WHERE source_type = 'real_apk') AS real_apps,
          (SELECT COUNT(*) FROM app_versions WHERE source_type = 'real_apk') AS real_versions,
          (SELECT COUNT(*) FROM app_versions WHERE source_type = 'synthetic_bench') AS synthetic_versions,
          (SELECT COUNT(*) FROM app_versions) AS total_versions,
          (SELECT COUNT(*) FROM sdk_detections) AS total_detections,
          (SELECT COUNT(*) FROM sdks) AS total_sdks
      `),
      query<{
        median_parse_ms: number | null;
        avg_io_savings_pct: number | null;
        avg_obfuscation_ratio: number | null;
        median_peak_mem_mb: number | null;
      }>(`
        SELECT
          PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY parse_ms) AS median_parse_ms,
          ROUND(
            AVG(
              CASE
                WHEN apk_size_bytes > 0
                THEN ((apk_size_bytes - bytes_read_bytes)::numeric / apk_size_bytes) * 100
                ELSE 0
              END
            ),
            2
          )::float8 AS avg_io_savings_pct,
          ROUND(AVG(obfuscation_ratio)::numeric, 4)::float8 AS avg_obfuscation_ratio,
          PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY peak_mem_mb) AS median_peak_mem_mb
        FROM app_versions
        WHERE source_type = 'real_apk'
      `),
      query<{
        resilient_detections: string;
        package_detections: string;
        resilient_only_detections: string;
        total_real_detections: string;
      }>(`
        SELECT
          COUNT(*) FILTER (WHERE sd.matched_by_resilient = TRUE) AS resilient_detections,
          COUNT(*) FILTER (WHERE sd.matched_by_package = TRUE) AS package_detections,
          COUNT(*) FILTER (WHERE sd.matched_by_resilient = TRUE AND sd.matched_by_package = FALSE) AS resilient_only_detections,
          COUNT(*) AS total_real_detections
        FROM sdk_detections sd
        JOIN app_versions av ON av.id = sd.app_version_id
        WHERE av.source_type = 'real_apk'
      `),
      query<{
        peak_speedup: number | null;
        benchmark_count: string;
      }>(`
        SELECT
          MAX(speedup_factor)::float8 AS peak_speedup,
          COUNT(*) AS benchmark_count
        FROM benchmark_runs
      `),
      query<{
        package_name: string;
        display_name: string;
        category: string;
        version_code: string;
        version_name: string;
        apk_size_bytes: string;
        bytes_read_bytes: string;
        obfuscation_ratio: number;
        parse_ms: number;
        dex_count: number;
        class_count: number;
        sdk_count: string;
        scanned_at: string;
      }>(`
        SELECT
          a.package_name,
          a.display_name,
          a.category,
          av.version_code,
          av.version_name,
          av.apk_size_bytes,
          av.bytes_read_bytes,
          av.obfuscation_ratio,
          av.parse_ms,
          av.dex_count,
          av.class_count,
          (SELECT COUNT(*) FROM sdk_detections sd WHERE sd.app_version_id = av.id) AS sdk_count,
          av.scanned_at
        FROM app_versions av
        JOIN apps a ON a.id = av.app_id
        WHERE av.source_type = 'real_apk'
        ORDER BY av.scanned_at DESC
        LIMIT 10
      `),
    ]);

    const c = countsRes.rows[0];
    const r = realStatsRes.rows[0];
    const s = survivalRes.rows[0];
    const b = benchRes.rows[0];

    const totalRealDet = Number(s.total_real_detections || 0);
    const resDet = Number(s.resilient_detections || 0);
    const pkgDet = Number(s.package_detections || 0);

    return NextResponse.json({
      counts: {
        total_apps: Number(c.total_apps),
        real_apps: Number(c.real_apps),
        real_versions: Number(c.real_versions),
        synthetic_versions: Number(c.synthetic_versions),
        total_versions: Number(c.total_versions),
        total_detections: Number(c.total_detections),
        total_sdks: Number(c.total_sdks),
      },
      performance: {
        median_parse_ms: r.median_parse_ms !== null ? Number(r.median_parse_ms.toFixed(2)) : null,
        avg_io_savings_pct: r.avg_io_savings_pct ?? null,
        avg_obfuscation_ratio: r.avg_obfuscation_ratio ?? null,
        median_peak_mem_mb:
          r.median_peak_mem_mb !== null ? Number(r.median_peak_mem_mb.toFixed(2)) : null,
      },
      resilience: {
        total_real_detections: totalRealDet,
        resilient_detections: resDet,
        package_detections: pkgDet,
        resilient_only_detections: Number(s.resilient_only_detections || 0),
        resilient_coverage_pct:
          totalRealDet > 0 ? Number(((resDet / totalRealDet) * 100).toFixed(1)) : null,
      },
      benchmarks: {
        peak_speedup: b.peak_speedup ?? null,
        benchmark_count: Number(b.benchmark_count),
      },
      recent_real_scans: recentRealRes.rows.map((row) => ({
        ...row,
        version_code: Number(row.version_code),
        apk_size_bytes: Number(row.apk_size_bytes),
        bytes_read_bytes: Number(row.bytes_read_bytes),
        sdk_count: Number(row.sdk_count),
      })),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
