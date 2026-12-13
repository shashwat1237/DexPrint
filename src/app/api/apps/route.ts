import { NextRequest, NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured." },
      { status: 503 }
    );
  }

  const { searchParams } = new URL(req.url);
  const q = (searchParams.get("q") ?? "").trim();
  const source = searchParams.get("source") === "all" ? "all" : "real_apk";
  const limitParam = Number(searchParams.get("limit") ?? "50");
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 100) : 50;

  try {
    const params: unknown[] = [];
    const conditions: string[] = [];

    if (source === "real_apk") {
      conditions.push("av.source_type = 'real_apk'");
    }
    if (q) {
      params.push(`%${q}%`);
      conditions.push(`(a.package_name ILIKE $${params.length} OR a.display_name ILIKE $${params.length})`);
    }
    params.push(limit);

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

    const sql = `
      WITH filtered_versions AS (
        SELECT
          av.id,
          av.app_id,
          av.version_code,
          av.version_name,
          av.obfuscation_ratio,
          av.parse_ms,
          av.apk_size_bytes,
          av.bytes_read_bytes,
          av.scanned_at,
          av.source_type
        FROM app_versions av
        JOIN apps a ON a.id = av.app_id
        ${whereClause}
      ),
      agg AS (
        SELECT
          app_id,
          COUNT(*) AS version_count,
          MAX(version_code) AS max_version_code
        FROM filtered_versions
        GROUP BY app_id
      )
      SELECT
        a.package_name,
        a.display_name,
        a.category,
        agg.version_count,
        fv.version_code AS latest_version_code,
        fv.version_name AS latest_version_name,
        fv.obfuscation_ratio AS latest_obfuscation_ratio,
        fv.parse_ms AS latest_parse_ms,
        fv.apk_size_bytes AS latest_apk_size_bytes,
        fv.bytes_read_bytes AS latest_bytes_read_bytes,
        fv.source_type,
        fv.scanned_at AS latest_scanned_at,
        (SELECT COUNT(*) FROM sdk_detections sd WHERE sd.app_version_id = fv.id) AS latest_sdk_count
      FROM agg
      JOIN apps a ON a.id = agg.app_id
      JOIN filtered_versions fv
        ON fv.app_id = agg.app_id
       AND fv.version_code = agg.max_version_code
      ORDER BY fv.scanned_at DESC, a.package_name ASC
      LIMIT $${params.length}
    `;

    const res = await query<{
      package_name: string;
      display_name: string;
      category: string;
      version_count: string;
      latest_version_code: string;
      latest_version_name: string;
      latest_obfuscation_ratio: number;
      latest_parse_ms: number;
      latest_apk_size_bytes: string;
      latest_bytes_read_bytes: string;
      source_type: string;
      latest_scanned_at: string;
      latest_sdk_count: string;
    }>(sql, params);

    return NextResponse.json({
      apps: res.rows.map((row) => ({
        ...row,
        version_count: Number(row.version_count),
        latest_version_code: Number(row.latest_version_code),
        latest_apk_size_bytes: Number(row.latest_apk_size_bytes),
        latest_bytes_read_bytes: Number(row.latest_bytes_read_bytes),
        latest_sdk_count: Number(row.latest_sdk_count),
      })),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
