"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  Binary,
  Database,
  Gauge,
  Layers,
  ShieldCheck,
  Zap,
} from "lucide-react";

interface OverviewResponse {
  counts: {
    total_apps: number;
    real_apps: number;
    real_versions: number;
    synthetic_versions: number;
    total_versions: number;
    total_detections: number;
    total_sdks: number;
  };
  performance: {
    median_parse_ms: number | null;
    avg_io_savings_pct: number | null;
    avg_obfuscation_ratio: number | null;
    median_peak_mem_mb: number | null;
  };
  resilience: {
    total_real_detections: number;
    resilient_detections: number;
    package_detections: number;
    resilient_only_detections: number;
    resilient_coverage_pct: number | null;
  };
  benchmarks: {
    peak_speedup: number | null;
    benchmark_count: number;
  };
  recent_real_scans: Array<{
    package_name: string;
    display_name: string;
    category: string;
    version_code: number;
    version_name: string;
    apk_size_bytes: number;
    bytes_read_bytes: number;
    obfuscation_ratio: number;
    parse_ms: number;
    dex_count: number;
    class_count: number;
    sdk_count: number;
    scanned_at: string;
  }>;
  error?: string;
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function OverviewPage() {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch("/api/overview")
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        setData(json);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load overview"))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 border-b border-zinc-800 pb-4 sm:flex-row sm:items-end">
        <div>
          <div className="font-mono text-xs uppercase tracking-wider text-emerald-400">
            Deterministic Binary Static Analysis &amp; SDK Telemetry
          </div>
          <h1 className="mt-1 text-xl font-semibold tracking-tight text-zinc-100">
            DexPrint System Overview
          </h1>
          <p className="mt-1 text-xs text-zinc-400">
            Pure-Python DEX/AXML/ELF parser + 128-perm MinHash fingerprinter + PostgreSQL 15 temporal churn engine.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            href="/analyze"
            className="inline-flex items-center gap-1.5 rounded border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
          >
            <Binary className="h-3.5 w-3.5" />
            <span>Scan Live APK</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/benchmarks"
            className="inline-flex items-center gap-1.5 rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-200 hover:border-zinc-600"
          >
            <Gauge className="h-3.5 w-3.5 text-cyan-400" />
            <span>EXPLAIN ANALYZE</span>
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-4 font-mono text-xs text-amber-200">
          <div className="font-semibold">PostgreSQL Status: {error}</div>
          <div className="mt-1 text-amber-300/80">
            You can still use the <Link href="/analyze" className="underline">Live APK Analyzer</Link> right now, or configure{" "}
            <code>DATABASE_URL</code> in <code>.env</code> and run <code>python scripts/seed_db.py</code> &amp;{" "}
            <code>python scripts/run_benchmarks.py</code>.
          </div>
        </div>
      )}

      {/* Live KPI Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px] text-zinc-400">
            <span>REAL APKS SCANNED</span>
            <Layers className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100 tabular-nums">
            {loading ? "—" : data ? data.counts.real_versions.toLocaleString() : "N/A"}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500 tabular-nums">
            {data ? `across ${data.counts.real_apps} multi-version F-Droid apps` : "live postgres count"}
          </div>
        </div>

        <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px] text-zinc-400">
            <span>SCALE BENCHMARK ROWS</span>
            <Database className="h-3.5 w-3.5 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100 tabular-nums">
            {loading
              ? "—"
              : data
              ? (data.counts.total_versions + data.counts.total_detections).toLocaleString()
              : "N/A"}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500 tabular-nums">
            {data
              ? `${data.counts.total_versions.toLocaleString()} vers + ${data.counts.total_detections.toLocaleString()} detections`
              : "app_versions + sdk_detections"}
          </div>
        </div>

        <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px] text-zinc-400">
            <span>MEDIAN PARSE / I/O SKIP</span>
            <Zap className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-zinc-100 tabular-nums">
            {loading
              ? "—"
              : data?.performance.median_parse_ms !== null && data
              ? `${data.performance.median_parse_ms} ms`
              : "N/A"}
          </div>
          <div className="mt-1 font-mono text-[11px] text-emerald-400 tabular-nums">
            {data?.performance.avg_io_savings_pct !== null && data
              ? `${data.performance.avg_io_savings_pct}% archive skipped · ${data.performance.median_peak_mem_mb ?? "?"} MB RSS`
              : "central directory streaming"}
          </div>
        </div>

        <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px] text-zinc-400">
            <span>RESILIENT COVERAGE</span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
            {loading
              ? "—"
              : data?.resilience.resilient_coverage_pct !== null && data
              ? `${data.resilience.resilient_coverage_pct}%`
              : "N/A"}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500 tabular-nums">
            {data
              ? `${data.resilience.resilient_detections}/${data.resilience.total_real_detections} real detections survive R8`
              : "manifest / .so / DEX literals"}
          </div>
        </div>

        <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px] text-zinc-400">
            <span>PEAK SQL SPEEDUP</span>
            <Gauge className="h-3.5 w-3.5 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-cyan-300 tabular-nums">
            {loading
              ? "—"
              : data?.benchmarks.peak_speedup !== null && data
              ? `${data.benchmarks.peak_speedup.toFixed(1)}x`
              : "N/A"}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500 tabular-nums">
            {data
              ? `${data.benchmarks.benchmark_count} EXPLAIN (ANALYZE, BUFFERS) runs`
              : "unindexed vs covering/partial"}
          </div>
        </div>
      </div>

      {/* Quick Launch Engineering Modules */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <Link
          href="/analyze"
          className="group rounded border border-zinc-800 bg-zinc-900/40 p-4 transition-colors hover:border-emerald-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-semibold text-emerald-300">01 / LIVE PARSER</span>
            <ArrowRight className="h-3.5 w-3.5 text-zinc-500 group-hover:text-emerald-300" />
          </div>
          <p className="mt-1.5 text-xs text-zinc-400">
            Run pure-Python DEX + AXML + ELF parsing on F-Droid presets or custom APKs with live R8 package stripping.
          </p>
        </Link>

        <Link
          href="/apps"
          className="group rounded border border-zinc-800 bg-zinc-900/40 p-4 transition-colors hover:border-cyan-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-semibold text-cyan-300">02 / VERSION CHURN</span>
            <ArrowRight className="h-3.5 w-3.5 text-zinc-500 group-hover:text-cyan-300" />
          </div>
          <p className="mt-1.5 text-xs text-zinc-400">
            Inspect multi-version F-Droid timelines, version-to-version SDK installs/churns, and raw binary evidence.
          </p>
        </Link>

        <Link
          href="/sdks"
          className="group rounded border border-zinc-800 bg-zinc-900/40 p-4 transition-colors hover:border-cyan-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-semibold text-cyan-300">03 / SDK MARKET &amp; SQL</span>
            <ArrowRight className="h-3.5 w-3.5 text-zinc-500 group-hover:text-cyan-300" />
          </div>
          <p className="mt-1.5 text-xs text-zinc-400">
            Query LAG() churn events, obfuscated-only cohorts, and SDK co-occurrence across 150k+ rows with raw SQL inspector.
          </p>
        </Link>

        <Link
          href="/benchmarks"
          className="group rounded border border-zinc-800 bg-zinc-900/40 p-4 transition-colors hover:border-amber-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-semibold text-amber-300">04 / PLANS &amp; FAILURES</span>
            <ArrowRight className="h-3.5 w-3.5 text-zinc-500 group-hover:text-amber-300" />
          </div>
          <p className="mt-1.5 text-xs text-zinc-400">
            Compare live PostgreSQL EXPLAIN (ANALYZE, BUFFERS) plans before/after indexing and review 4 documented failure modes.
          </p>
        </Link>
      </div>

      {/* Recent Real APK Scans */}
      <div className="rounded border border-zinc-800 bg-zinc-900/40">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Recent Real F-Droid APK Scans (source_type = &apos;real_apk&apos;)
          </h2>
          <Link href="/apps" className="font-mono text-xs text-emerald-400 hover:underline">
            Explore all apps →
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-950/60 text-[11px] text-zinc-500">
              <tr>
                <th className="px-4 py-2">APP / PACKAGE</th>
                <th className="px-4 py-2">VERSION</th>
                <th className="px-4 py-2 text-right">APK SIZE</th>
                <th className="px-4 py-2 text-right">I/O SKIPPED</th>
                <th className="px-4 py-2 text-right">CLASSES</th>
                <th className="px-4 py-2 text-right">OBF RATIO</th>
                <th className="px-4 py-2 text-right">PARSE MS</th>
                <th className="px-4 py-2 text-right">SDKS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {loading ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-zinc-500">
                    Querying PostgreSQL...
                  </td>
                </tr>
              ) : !data || data.recent_real_scans.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-zinc-500">
                    No real APK rows found yet. Run <code>python scripts/seed_db.py</code>.
                  </td>
                </tr>
              ) : (
                data.recent_real_scans.map((row) => {
                  const skipPct =
                    row.apk_size_bytes > 0
                      ? (((row.apk_size_bytes - row.bytes_read_bytes) / row.apk_size_bytes) * 100).toFixed(1)
                      : "0.0";
                  return (
                    <tr key={`${row.package_name}-${row.version_code}`} className="hover:bg-zinc-900/70">
                      <td className="px-4 py-2">
                        <Link
                          href={`/apps?pkg=${encodeURIComponent(row.package_name)}`}
                          className="font-semibold text-zinc-100 hover:text-emerald-300"
                        >
                          {row.display_name}
                        </Link>
                        <div className="text-[11px] text-zinc-500">{row.package_name}</div>
                      </td>
                      <td className="px-4 py-2 text-zinc-300 tabular-nums">
                        v{row.version_name} <span className="text-zinc-500">({row.version_code})</span>
                      </td>
                      <td className="px-4 py-2 text-right text-zinc-300 tabular-nums">
                        {fmtBytes(row.apk_size_bytes)}
                      </td>
                      <td className="px-4 py-2 text-right text-emerald-400 tabular-nums">
                        {skipPct}%
                      </td>
                      <td className="px-4 py-2 text-right text-zinc-300 tabular-nums">
                        {row.class_count.toLocaleString()}
                      </td>
                      <td className="px-4 py-2 text-right text-amber-300 tabular-nums">
                        {(row.obfuscation_ratio * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-2 text-right text-zinc-300 tabular-nums">
                        {row.parse_ms.toFixed(1)} ms
                      </td>
                      <td className="px-4 py-2 text-right font-semibold text-cyan-300 tabular-nums">
                        {row.sdk_count}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
