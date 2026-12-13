"use client";

import { useEffect, useState } from "react";
import { AlertOctagon, Database, Gauge, ShieldCheck } from "lucide-react";
import { SqlDrawer } from "@/components/SqlDrawer";

interface BenchmarkRun {
  id: number;
  query_key: string;
  query_title: string;
  sql_text: string;
  app_version_rows: number;
  detection_rows: number;
  before_ms: number;
  after_ms: number;
  speedup_factor: number;
  before_buffers: string;
  after_buffers: string;
  plan_before: string;
  plan_after: string;
  ran_at: string;
}

interface BenchmarksResponse {
  benchmark_runs: BenchmarkRun[];
  storage: {
    db_size_mb: number;
    apps_mb: number;
    app_versions_mb: number;
    sdk_detections_mb: number;
  } | null;
  indexes: Array<{
    indexname: string;
    tablename: string;
    indexdef: string;
  }>;
}

interface OverviewResilience {
  resilience: {
    total_real_detections: number;
    resilient_detections: number;
    package_detections: number;
    resilient_only_detections: number;
    resilient_coverage_pct: number | null;
  };
}

const FAILURE_MODES = [
  {
    id: "FM-01",
    title: "Packed / Encrypted DEX Stubs (Qihoo 360, Bangcle, SecNeo, Jiagu)",
    symptom:
      "classes.dex contains only a tiny decryption Application stub (~50–200 classes) while real app/SDK bytecode is encrypted inside assets/libjiagu.so and unpacked in native memory at boot.",
    mitigation:
      "DexPrint emits a low-class/high-stub warning when manifest Application class mismatches DEX packages, still captures native .so packer signatures + unobfuscated manifest providers/permissions, and flags the APK for dynamic instrumentation queue rather than false-negative reporting.",
  },
  {
    id: "FM-02",
    title: "Runtime DexClassLoader / Dynamic Feature Module Loading",
    symptom:
      "SDKs fetched post-install via Play Feature Delivery, reflection, or DexClassLoader from remote/assets payloads never appear in classes*.dex at static crawl time.",
    mitigation:
      "Track dynamic-loader call sites (dalvik.system.DexClassLoader strings in DEX) and Play Core SplitCompat markers as explicit partial-visibility metadata; correlate across version upgrades when modules are bundled statically.",
  },
  {
    id: "FM-03",
    title: "High-Collision Generic Strings in MinHash & Literal Matching",
    symptom:
      "Short tokens like 'http/1.1', 'PROTOCOL_ERROR', or 'android' appear in unrelated HTTP stacks or stdlib code, inflating false-positive confidence and diluting MinHash Jaccard similarity.",
    mitigation:
      "Enforce strict pre-filtering (discard descriptors, <6-char strings, generic stopwords), require >=2 distinct resilient string hits OR >=1 unique protocol/endpoint URL hit, and keep MinHash as a secondary cohort signal rather than a standalone threshold.",
  },
  {
    id: "FM-04",
    title: "Write Amplification & B-Tree Index Bloat at Daily Petabyte Scale",
    symptom:
      "Maintaining 4 composite/INCLUDE B-tree indexes across billions of sdk_detections rows causes random page splits during continuous ingestion and wastes storage on identical unchanged DEX files across minor app updates.",
    mitigation:
      "1) Content-address DEX binaries by dex_sha256 in a deduped dex_blobs cache so identical multi-DEX shards across APK versions skip re-parsing and reuse detections; 2) Hash-partition sdk_detections by app_id into 64–256 shards so hot B-trees fit in shared_buffers; 3) Stage daily crawls into unindexed UNLOGGED/partition staging tables via COPY and swap/attach partitions with deferred BRIN/batch index builds.",
  },
];

export default function BenchmarksPage() {
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const [resilience, setResilience] = useState<OverviewResilience["resilience"] | null>(null);
  const [selectedKey, setSelectedKey] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      fetch("/api/benchmarks").then(async (r) => {
        const j = await r.json();
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        return j as BenchmarksResponse;
      }),
      fetch("/api/overview").then(async (r) => {
        if (!r.ok) return null;
        return (await r.json()) as OverviewResilience;
      }),
    ])
      .then(([benchJson, ovJson]) => {
        setData(benchJson);
        if (benchJson.benchmark_runs.length > 0) {
          setSelectedKey(benchJson.benchmark_runs[0].query_key);
        }
        if (ovJson?.resilience) {
          setResilience(ovJson.resilience);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load benchmarks"))
      .finally(() => setLoading(false));
  }, []);

  const activeRun =
    data?.benchmark_runs.find((r) => r.query_key === selectedKey) ??
    data?.benchmark_runs[0] ??
    null;

  return (
    <div className="space-y-6">
      <div className="border-b border-zinc-800 pb-4">
        <div className="font-mono text-xs uppercase tracking-wider text-amber-400">
          Live PostgreSQL Query Plans &amp; Systems Architecture
        </div>
        <h1 className="mt-1 text-xl font-semibold tracking-tight text-zinc-100">
          EXPLAIN (ANALYZE, BUFFERS) Benchmarks &amp; Failure Modes
        </h1>
        <p className="mt-1 text-xs text-zinc-400">
          Measured directly on PostgreSQL 15+ before and after applying targeted composite, covering (INCLUDE), and partial indexes.
        </p>
      </div>

      {error && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 font-mono text-xs text-amber-200">
          {error}
        </div>
      )}

      {/* Storage + Real DB R8 Resilience Summary */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded border border-zinc-800 bg-zinc-900/40 p-4">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-cyan-300">
            <Database className="h-4 w-4" />
            <span>POSTGRESQL LIVE FOOTPRINT (512 MB FREE-TIER CAP)</span>
          </div>
          {data?.storage ? (
            <div className="mt-3 grid grid-cols-2 gap-2.5 font-mono text-xs sm:grid-cols-4">
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">TOTAL DB</div>
                <div className="mt-0.5 text-sm font-semibold text-emerald-400 tabular-nums">
                  {data.storage.db_size_mb} MB
                </div>
              </div>
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">APP_VERSIONS</div>
                <div className="mt-0.5 text-sm font-semibold text-zinc-200 tabular-nums">
                  {data.storage.app_versions_mb} MB
                </div>
              </div>
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">SDK_DETECTIONS</div>
                <div className="mt-0.5 text-sm font-semibold text-zinc-200 tabular-nums">
                  {data.storage.sdk_detections_mb} MB
                </div>
              </div>
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">APPS TABLE</div>
                <div className="mt-0.5 text-sm font-semibold text-zinc-200 tabular-nums">
                  {data.storage.apps_mb} MB
                </div>
              </div>
            </div>
          ) : (
            <div className="mt-2 font-mono text-xs text-zinc-500">
              {loading ? "Loading storage telemetry..." : "Unavailable"}
            </div>
          )}
        </div>

        <div className="rounded border border-zinc-800 bg-zinc-900/40 p-4">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-emerald-300">
            <ShieldCheck className="h-4 w-4" />
            <span>R8 OBFUSCATION SURVIVAL ON STORED REAL APKS</span>
          </div>
          {resilience ? (
            <div className="mt-3 grid grid-cols-3 gap-2.5 font-mono text-xs">
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">REAL DETECTIONS</div>
                <div className="mt-0.5 text-sm font-semibold text-zinc-100 tabular-nums">
                  {resilience.total_real_detections}
                </div>
              </div>
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">RESILIENT SURVIVAL</div>
                <div className="mt-0.5 text-sm font-semibold text-emerald-400 tabular-nums">
                  {resilience.resilient_coverage_pct ?? 0}% ({resilience.resilient_detections})
                </div>
              </div>
              <div className="rounded bg-zinc-950 p-2.5">
                <div className="text-[10px] text-zinc-500">NAIVE UNDER R8</div>
                <div className="mt-0.5 text-sm font-semibold text-rose-400 tabular-nums">
                  0% (pkg stripped)
                </div>
              </div>
            </div>
          ) : (
            <div className="mt-2 font-mono text-xs text-zinc-500">
              {loading ? "Loading resilience telemetry..." : "Run seed_db.py to populate."}
            </div>
          )}
        </div>
      </div>

      {/* Benchmark Comparison Table */}
      <div className="rounded border border-zinc-800 bg-zinc-900/40">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-zinc-200">
            <Gauge className="h-4 w-4 text-cyan-400" />
            <span>EXPLAIN (ANALYZE, BUFFERS) SUMMARY</span>
          </div>
          {activeRun && (
            <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
              Dataset: {activeRun.app_version_rows.toLocaleString()} versions /{" "}
              {activeRun.detection_rows.toLocaleString()} detections
            </span>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-zinc-800 bg-zinc-950/70 text-[11px] text-zinc-500">
              <tr>
                <th className="px-4 py-2">QUERY</th>
                <th className="px-4 py-2 text-right">UNINDEXED (MS)</th>
                <th className="px-4 py-2 text-right">INDEXED (MS)</th>
                <th className="px-4 py-2 text-right">SPEEDUP</th>
                <th className="px-4 py-2">BEFORE BUFFERS</th>
                <th className="px-4 py-2">AFTER BUFFERS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-zinc-500">
                    Loading benchmark_runs...
                  </td>
                </tr>
              ) : !data || data.benchmark_runs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-zinc-500">
                    No benchmark runs recorded yet. Execute <code>python scripts/run_benchmarks.py</code>.
                  </td>
                </tr>
              ) : (
                data.benchmark_runs.map((run) => {
                  const active = run.query_key === activeRun?.query_key;
                  return (
                    <tr
                      key={run.query_key}
                      onClick={() => setSelectedKey(run.query_key)}
                      className={`cursor-pointer transition-colors ${
                        active ? "bg-cyan-500/10" : "hover:bg-zinc-900/70"
                      }`}
                    >
                      <td className="px-4 py-2.5">
                        <div className="font-semibold text-zinc-100">{run.query_key}</div>
                        <div className="text-[11px] text-zinc-500">{run.query_title}</div>
                      </td>
                      <td className="px-4 py-2.5 text-right text-rose-300 tabular-nums">
                        {run.before_ms.toFixed(2)} ms
                      </td>
                      <td className="px-4 py-2.5 text-right text-emerald-400 tabular-nums">
                        {run.after_ms.toFixed(2)} ms
                      </td>
                      <td className="px-4 py-2.5 text-right font-semibold text-cyan-300 tabular-nums">
                        {run.speedup_factor.toFixed(2)}x
                      </td>
                      <td className="px-4 py-2.5 text-[11px] text-zinc-400">{run.before_buffers}</td>
                      <td className="px-4 py-2.5 text-[11px] text-zinc-300">{run.after_buffers}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Side-by-Side Raw Execution Plans */}
      {activeRun && (
        <div className="space-y-3">
          <div className="font-mono text-xs font-semibold text-zinc-300">
            RAW EXECUTION PLANS: <span className="text-cyan-300">{activeRun.query_key}</span>
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded border border-rose-500/30 bg-zinc-900/40">
              <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2 font-mono text-xs">
                <span className="text-rose-300">BEFORE (Unindexed Baseline)</span>
                <span className="text-rose-400 tabular-nums">{activeRun.before_ms.toFixed(2)} ms</span>
              </div>
              <pre className="max-h-96 overflow-auto bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
                <code>{activeRun.plan_before}</code>
              </pre>
            </div>

            <div className="rounded border border-emerald-500/30 bg-zinc-900/40">
              <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2 font-mono text-xs">
                <span className="text-emerald-300">AFTER (Covering + Partial Indexes)</span>
                <span className="text-emerald-400 tabular-nums">
                  {activeRun.after_ms.toFixed(2)} ms ({activeRun.speedup_factor.toFixed(2)}x)
                </span>
              </div>
              <pre className="max-h-96 overflow-auto bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-200/90">
                <code>{activeRun.plan_after}</code>
              </pre>
            </div>
          </div>

          <SqlDrawer title={`View Benchmarked SQL (${activeRun.query_key})`} sql={activeRun.sql_text} />
        </div>
      )}

      {/* Active Targeted Indexes */}
      {data && data.indexes.length > 0 && (
        <div className="rounded border border-zinc-800 bg-zinc-900/40 p-4">
          <div className="mb-2 font-mono text-xs font-semibold text-zinc-300">
            ACTIVE TARGETED INDEXES (pg_indexes)
          </div>
          <div className="space-y-1.5 font-mono text-[11px]">
            {data.indexes.map((idx) => (
              <div key={idx.indexname} className="rounded border border-zinc-800 bg-zinc-950 p-2 text-zinc-300">
                <span className="text-cyan-400">{idx.indexname}</span>:{" "}
                <span className="text-zinc-400">{idx.indexdef}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Known Failure Modes & Petabyte-Scale Architecture */}
      <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/40 p-4">
        <div className="flex items-center gap-2 font-mono text-xs font-semibold text-amber-300">
          <AlertOctagon className="h-4 w-4" />
          <span>KNOWN FAILURE MODES &amp; PETABYTE-SCALE MITIGATIONS</span>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {FAILURE_MODES.map((fm) => (
            <div key={fm.id} className="rounded border border-zinc-800 bg-zinc-950 p-3.5 text-xs">
              <div className="font-mono font-semibold text-zinc-100">
                <span className="mr-2 text-amber-400">{fm.id}</span>
                {fm.title}
              </div>
              <div className="mt-2 text-zinc-400">
                <span className="font-mono text-[11px] text-rose-300">Failure Mode: </span>
                {fm.symptom}
              </div>
              <div className="mt-2 text-zinc-300">
                <span className="font-mono text-[11px] text-emerald-400">Mitigation: </span>
                {fm.mitigation}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
