import { NextRequest, NextResponse } from "next/server";
import { isDatabaseConfigured, query } from "@/lib/db";

export const dynamic = "force-dynamic";

interface DetectionRow {
  app_version_id: string;
  slug: string;
  name: string;
  category: string;
  confidence: number;
  detection_mode: string;
  matched_by_package: boolean;
  matched_by_resilient: boolean;
  evidence: Array<{ signal: string; value: string; source: string }>;
}

interface WarningRow {
  app_version_id: string;
  file_entry: string;
  warning_code: string;
  message: string;
}

const SIMILAR_APPS_SQL = `
WITH latest_per_app AS (
  SELECT DISTINCT ON (av.app_id)
    av.app_id,
    av.version_code,
    av.version_name,
    av.source_type,
    av.minhash_prefix
  FROM app_versions av
  WHERE av.app_id <> $2
  ORDER BY av.app_id, av.version_code DESC
)
SELECT
  a.package_name,
  a.display_name,
  a.category,
  l.version_name,
  l.source_type,
  (
    SELECT COUNT(*)::int
    FROM unnest(l.minhash_prefix) WITH ORDINALITY AS t(val, idx)
    WHERE t.val = ($1::bigint[])[t.idx]
  ) AS band_overlap
FROM latest_per_app l
JOIN apps a ON a.id = l.app_id
WHERE l.minhash_prefix && $1::bigint[]
ORDER BY band_overlap DESC, (l.source_type = 'real_apk') DESC, a.package_name ASC
LIMIT 8
`.trim();

export async function GET(
  _req: NextRequest,
  context: { params: { packageName: string } }
) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured." },
      { status: 503 }
    );
  }

  const packageName = decodeURIComponent(context.params.packageName);

  try {
    const appRes = await query<{
      id: string;
      package_name: string;
      display_name: string;
      category: string;
      first_seen_at: string;
    }>(
      `SELECT id, package_name, display_name, category, first_seen_at
       FROM apps WHERE package_name = $1`,
      [packageName]
    );

    if (appRes.rows.length === 0) {
      return NextResponse.json({ error: `App '${packageName}' not found` }, { status: 404 });
    }

    const app = appRes.rows[0];

    const versionsRes = await query<{
      id: string;
      version_code: string;
      version_name: string;
      apk_sha256: string;
      apk_size_bytes: string;
      bytes_read_bytes: string;
      dex_count: number;
      class_count: number;
      string_count: number;
      obfuscation_ratio: number;
      parse_ms: number;
      peak_mem_mb: number;
      minhash_prefix: string[];
      source_type: string;
      scanned_at: string;
    }>(
      `SELECT
         id, version_code, version_name, apk_sha256,
         apk_size_bytes, bytes_read_bytes, dex_count, class_count,
         string_count, obfuscation_ratio, parse_ms, peak_mem_mb,
         minhash_prefix, source_type, scanned_at
       FROM app_versions
       WHERE app_id = $1
       ORDER BY version_code ASC`,
      [app.id]
    );

    const versionIds = versionsRes.rows.map((v) => v.id);
    const detectionsByVer = new Map<string, DetectionRow[]>();
    const warningsByVer = new Map<string, WarningRow[]>();
    const latestVersion = versionsRes.rows[versionsRes.rows.length - 1];
    const latestPrefix = latestVersion?.minhash_prefix ?? [];

    const [detRes, warnRes, similarRes] = await Promise.all([
      versionIds.length > 0
        ? query<DetectionRow>(
            `SELECT
               sd.app_version_id,
               s.slug,
               s.name,
               s.category,
               sd.confidence,
               sd.detection_mode,
               sd.matched_by_package,
               sd.matched_by_resilient,
               sd.evidence
             FROM sdk_detections sd
             JOIN sdks s ON s.id = sd.sdk_id
             WHERE sd.app_version_id = ANY($1::bigint[])
             ORDER BY sd.confidence DESC, s.name ASC`,
            [versionIds]
          )
        : Promise.resolve({ rows: [] as DetectionRow[] }),
      versionIds.length > 0
        ? query<WarningRow>(
            `SELECT app_version_id, file_entry, warning_code, message
             FROM parse_warnings
             WHERE app_version_id = ANY($1::bigint[])`,
            [versionIds]
          )
        : Promise.resolve({ rows: [] as WarningRow[] }),
      latestPrefix.length > 0
        ? query<{
            package_name: string;
            display_name: string;
            category: string;
            version_name: string;
            source_type: string;
            band_overlap: number;
          }>(SIMILAR_APPS_SQL, [latestPrefix, app.id])
        : Promise.resolve({ rows: [] }),
    ]);

    for (const row of detRes.rows) {
      const list = detectionsByVer.get(row.app_version_id) ?? [];
      list.push(row);
      detectionsByVer.set(row.app_version_id, list);
    }
    for (const row of warnRes.rows) {
      const list = warningsByVer.get(row.app_version_id) ?? [];
      list.push(row);
      warningsByVer.set(row.app_version_id, list);
    }

    let prevSlugs = new Set<string>();
    const versions = versionsRes.rows.map((v, idx) => {
      const dets = detectionsByVer.get(v.id) ?? [];
      const curSlugs = new Set(dets.map((d) => d.slug));
      const installed =
        idx === 0
          ? []
          : dets
              .filter((d) => !prevSlugs.has(d.slug))
              .map((d) => ({ slug: d.slug, name: d.name }));
      const retained =
        idx === 0
          ? dets.map((d) => ({ slug: d.slug, name: d.name }))
          : dets
              .filter((d) => prevSlugs.has(d.slug))
              .map((d) => ({ slug: d.slug, name: d.name }));
      const prevDets = idx === 0 ? [] : detectionsByVer.get(versionsRes.rows[idx - 1].id) ?? [];
      const churned =
        idx === 0
          ? []
          : prevDets
              .filter((d) => !curSlugs.has(d.slug))
              .map((d) => ({ slug: d.slug, name: d.name }));
      prevSlugs = curSlugs;

      const apkSize = Number(v.apk_size_bytes);
      const readSize = Number(v.bytes_read_bytes);
      const ioSavingsPct =
        apkSize > 0 ? Number((((apkSize - readSize) / apkSize) * 100).toFixed(2)) : 0;

      return {
        id: Number(v.id),
        version_code: Number(v.version_code),
        version_name: v.version_name,
        apk_sha256: v.apk_sha256,
        apk_size_bytes: apkSize,
        bytes_read_bytes: readSize,
        io_savings_pct: ioSavingsPct,
        dex_count: v.dex_count,
        class_count: v.class_count,
        string_count: v.string_count,
        obfuscation_ratio: v.obfuscation_ratio,
        parse_ms: v.parse_ms,
        peak_mem_mb: v.peak_mem_mb,
        minhash_prefix: v.minhash_prefix.map(Number),
        source_type: v.source_type,
        scanned_at: v.scanned_at,
        detections: dets.map((d) => ({
          slug: d.slug,
          name: d.name,
          category: d.category,
          confidence: d.confidence,
          detection_mode: d.detection_mode,
          matched_by_package: d.matched_by_package,
          matched_by_resilient: d.matched_by_resilient,
          evidence: d.evidence,
        })),
        warnings: (warningsByVer.get(v.id) ?? []).map((w) => ({
          file_entry: w.file_entry,
          warning_code: w.warning_code,
          message: w.message,
        })),
        diff: {
          installed,
          churned,
          retained,
        },
      };
    });

    return NextResponse.json({
      app: {
        id: Number(app.id),
        package_name: app.package_name,
        display_name: app.display_name,
        category: app.category,
        first_seen_at: app.first_seen_at,
      },
      versions,
      similar_apps: similarRes.rows,
      similar_apps_sql: SIMILAR_APPS_SQL,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Database query failed";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
