import { NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET() {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured." },
      { status: 503 }
    );
  }

  try {
    const [runsRes, storageRes, indexesRes] = await Promise.all([
      query<{
        id: number;
        query_key: string;
        query_title: string;
        sql_text: string;
        app_version_rows: string;
        detection_rows: string;
        before_ms: number;
        after_ms: number;
        speedup_factor: number;
        before_buffers: string;
        after_buffers: string;
        plan_before: string;
        plan_after: string;
        ran_at: string;
      }>(`
        SELECT
          id, query_key, query_title, sql_text,
          app_version_rows, detection_rows,
          before_ms, after_ms, speedup_factor,
          before_buffers, after_buffers,
          plan_before, plan_after, ran_at
        FROM benchmark_runs
        ORDER BY id ASC
      `),
      query<{
        db_size_bytes: string;
        apps_bytes: string;
        app_versions_bytes: string;
        sdk_detections_bytes: string;
      }>(`
        SELECT
          pg_database_size(current_database()) AS db_size_bytes,
          pg_total_relation_size('apps') AS apps_bytes,
          pg_total_relation_size('app_versions') AS app_versions_bytes,
          pg_total_relation_size('sdk_detections') AS sdk_detections_bytes
      `),
      query<{
        indexname: string;
        tablename: string;
        indexdef: string;
      }>(`
        SELECT indexname, tablename, indexdef
        FROM pg_indexes
        WHERE schemaname = 'public'
          AND indexname LIKE 'idx_%'
        ORDER BY indexname
      `),
    ]);

    const st = storageRes.rows[0];
    return NextResponse.json({
      benchmark_runs: runsRes.rows.map((r) => ({
        ...r,
        app_version_rows: Number(r.app_version_rows),
        detection_rows: Number(r.detection_rows),
      })),
      storage: st
        ? {
            db_size_mb: Number((Number(st.db_size_bytes) / (1024 * 1024)).toFixed(2)),
            apps_mb: Number((Number(st.apps_bytes) / (1024 * 1024)).toFixed(2)),
            app_versions_mb: Number((Number(st.app_versions_bytes) / (1024 * 1024)).toFixed(2)),
            sdk_detections_mb: Number((Number(st.sdk_detections_bytes) / (1024 * 1024)).toFixed(2)),
          }
        : null,
      indexes: indexesRes.rows,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
