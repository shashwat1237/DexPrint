"use client";

import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { ChevronRight, Eye, Layers, Search } from "lucide-react";
import { ChurnBadge, DetectionModeBadge } from "@/components/DiffBadges";
import { DetectionRecord, EvidenceModal } from "@/components/EvidenceModal";
import { SqlDrawer } from "@/components/SqlDrawer";

interface AppSummary {
  package_name: string;
  display_name: string;
  category: string;
  version_count: number;
  latest_version_code: number;
  latest_version_name: string;
  latest_obfuscation_ratio: number;
  latest_parse_ms: number;
  latest_apk_size_bytes: number;
  latest_bytes_read_bytes: number;
  source_type: string;
  latest_scanned_at: string;
  latest_sdk_count: number;
}

interface AppDetailResponse {
  app: {
    id: number;
    package_name: string;
    display_name: string;
    category: string;
    first_seen_at: string;
  };
  versions: Array<{
    id: number;
    version_code: number;
    version_name: string;
    apk_sha256: string;
    apk_size_bytes: number;
    bytes_read_bytes: number;
    io_savings_pct: number;
    dex_count: number;
    class_count: number;
    string_count: number;
    obfuscation_ratio: number;
    parse_ms: number;
    peak_mem_mb: number;
    source_type: string;
    scanned_at: string;
    detections: DetectionRecord[];
    warnings: Array<{ file_entry: string; warning_code: string; message: string }>;
    diff: {
      installed: Array<{ slug: string; name: string }>;
      churned: Array<{ slug: string; name: string }>;
      retained: Array<{ slug: string; name: string }>;
    };
  }>;
  similar_apps?: Array<{
    package_name: string;
    display_name: string;
    category: string;
    version_name: string;
    source_type: string;
    band_overlap: number;
  }>;
  similar_apps_sql?: string;
}

function AppsExplorerInner() {
  const searchParams = useSearchParams();
  const initialPkg = searchParams.get("pkg") || "";

  const [queryText, setQueryText] = useState("");
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [selectedPkg, setSelectedPkg] = useState(initialPkg);
  const [detail, setDetail] = useState<AppDetailResponse | null>(null);
  const [loadingApps, setLoadingApps] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeEvidence, setActiveEvidence] = useState<DetectionRecord | null>(null);

  useEffect(() => {
    setLoadingApps(true);
    fetch(`/api/apps?source=real_apk&q=${encodeURIComponent(queryText)}`)
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        setApps(json.apps || []);
        if (json.apps?.length > 0) {
          setSelectedPkg((prev) => prev || json.apps[0].package_name);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load apps"))
      .finally(() => setLoadingApps(false));
  }, [queryText]);

  useEffect(() => {
    if (!selectedPkg) return;
    setLoadingDetail(true);
    fetch(`/api/apps/${encodeURIComponent(selectedPkg)}`)
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        setDetail(json);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load app timeline"))
      .finally(() => setLoadingDetail(false));
  }, [selectedPkg]);

  return (
    <div className="space-y-6">
      <div className="border-b border-zinc-800 pb-4">
        <div className="font-mono text-xs uppercase tracking-wider text-cyan-400">
          Multi-Version Real APK Telemetry
        </div>
        <h1 className="mt-1 text-xl font-semibold tracking-tight text-zinc-100">
          App &amp; Version SDK Churn Explorer
        </h1>
        <p className="mt-1 text-xs text-zinc-400">
          Inspect real F-Droid multi-version APKs, version-over-version SDK installs/churns, obfuscation ratio drift, and raw binary evidence.
        </p>
      </div>

      {error && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 font-mono text-xs text-amber-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left List */}
        <div className="space-y-3 lg:col-span-4">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-zinc-500" />
            <input
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              placeholder="Filter package or name..."
              className="w-full rounded border border-zinc-800 bg-zinc-900 py-2 pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="divide-y divide-zinc-800 rounded border border-zinc-800 bg-zinc-900/40">
            {loadingApps ? (
              <div className="p-4 font-mono text-xs text-zinc-500">Loading real APKs...</div>
            ) : apps.length === 0 ? (
              <div className="p-4 font-mono text-xs text-zinc-500">
                No matching real APKs found. Run <code>python scripts/seed_db.py</code>.
              </div>
            ) : (
              apps.map((app) => {
                const active = app.package_name === selectedPkg;
                return (
                  <button
                    key={app.package_name}
                    type="button"
                    onClick={() => setSelectedPkg(app.package_name)}
                    className={`flex w-full items-center justify-between px-3.5 py-2.5 text-left transition-colors ${
                      active ? "bg-zinc-800/90" : "hover:bg-zinc-900/80"
                    }`}
                  >
                    <div className="min-w-0 pr-2">
                      <div className="truncate font-mono text-xs font-semibold text-zinc-100">
                        {app.display_name}
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-500">
                        {app.package_name}
                      </div>
                      <div className="mt-1 flex items-center gap-2 font-mono text-[10px] text-zinc-400 tabular-nums">
                        <span className="rounded bg-zinc-950 px-1.5 py-0.5 text-cyan-300">
                          {app.version_count} vers
                        </span>
                        <span>v{app.latest_version_name}</span>
                        <span className="text-emerald-400">{app.latest_sdk_count} SDKs</span>
                      </div>
                    </div>
                    <ChevronRight
                      className={`h-4 w-4 shrink-0 ${
                        active ? "text-cyan-400" : "text-zinc-600"
                      }`}
                    />
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Timeline & Diffs */}
        <div className="lg:col-span-8">
          {loadingDetail ? (
            <div className="rounded border border-zinc-800 bg-zinc-900/40 p-6 font-mono text-xs text-zinc-500">
              Loading version timeline &amp; binary evidence...
            </div>
          ) : !detail ? (
            <div className="rounded border border-zinc-800 bg-zinc-900/40 p-6 font-mono text-xs text-zinc-500">
              Select an application on the left to inspect its version-to-version SDK timeline.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded border border-zinc-800 bg-zinc-900/50 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="font-mono text-base font-semibold text-zinc-100">
                      {detail.app.display_name}
                    </h2>
                    <div className="font-mono text-xs text-zinc-400">{detail.app.package_name}</div>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-zinc-300">
                      {detail.app.category}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-2 py-1 text-cyan-300 tabular-nums">
                      <Layers className="h-3 w-3" />
                      {detail.versions.length} versions
                    </span>
                  </div>
                </div>
              </div>

              {/* MinHash Band Overlap Cohort Panel */}
              <div className="space-y-2.5 rounded border border-zinc-800 bg-zinc-900/40 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-xs font-semibold text-emerald-300">
                    STRUCTURALLY SIMILAR APPS (MINHASH-16 BAND OVERLAP)
                  </div>
                  <span className="font-mono text-[11px] text-zinc-500">
                    minhash_prefix &amp;&amp; $1::bigint[]
                  </span>
                </div>
                {!detail.similar_apps || detail.similar_apps.length === 0 ? (
                  <div className="rounded border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-500">
                    0 overlapping MinHash bands (&ge;1/16) found across scanned apps.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {detail.similar_apps.map((sim) => (
                      <button
                        key={sim.package_name}
                        type="button"
                        onClick={() => setSelectedPkg(sim.package_name)}
                        className="flex items-center justify-between rounded border border-zinc-800 bg-zinc-950 px-3 py-2 text-left font-mono text-xs hover:border-emerald-500/40"
                      >
                        <div className="min-w-0 pr-2">
                          <div className="truncate font-semibold text-zinc-100">
                            {sim.display_name}
                          </div>
                          <div className="truncate text-[11px] text-zinc-500">
                            {sim.package_name} · v{sim.version_name}
                          </div>
                        </div>
                        <span className="shrink-0 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300 tabular-nums">
                          {sim.band_overlap}/16 bands
                        </span>
                      </button>
                    ))}
                  </div>
                )}
                {detail.similar_apps_sql && (
                  <SqlDrawer
                    title="View Raw SQL — MinHash Band Overlap (minhash_prefix && $1)"
                    sql={detail.similar_apps_sql}
                  />
                )}
              </div>

              <div className="space-y-3">
                {[...detail.versions].reverse().map((ver, revIdx, arr) => {
                  const isEarliest = revIdx === arr.length - 1;
                  return (
                    <div
                      key={ver.id}
                      className="rounded border border-zinc-800 bg-zinc-900/40 p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 pb-2.5">
                        <div className="font-mono text-xs">
                          <span className="font-semibold text-zinc-100">
                            v{ver.version_name}
                          </span>
                          <span className="ml-2 text-zinc-500 tabular-nums">
                            versionCode={ver.version_code}
                          </span>
                          {isEarliest && (
                            <span className="ml-2 rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">
                              BASELINE
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-3 font-mono text-[11px] text-zinc-400 tabular-nums">
                          <span>{ver.dex_count} DEX</span>
                          <span>{ver.class_count.toLocaleString()} classes</span>
                          <span className="text-amber-300">
                            obf {(ver.obfuscation_ratio * 100).toFixed(1)}%
                          </span>
                          <span className="text-emerald-400">
                            {ver.io_savings_pct.toFixed(1)}% skipped
                          </span>
                          <span>{ver.parse_ms.toFixed(1)} ms</span>
                        </div>
                      </div>

                      {/* Diff Strip */}
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {ver.diff.installed.map((s) => (
                          <ChurnBadge key={`in-${s.slug}`} kind="installed" label={s.name} />
                        ))}
                        {ver.diff.churned.map((s) => (
                          <ChurnBadge key={`ch-${s.slug}`} kind="churned" label={s.name} />
                        ))}
                        {ver.diff.retained.map((s) => (
                          <ChurnBadge key={`ret-${s.slug}`} kind="retained" label={s.name} />
                        ))}
                        {ver.detections.length === 0 && (
                          <span className="font-mono text-[11px] text-zinc-500">
                            No curated SDK signatures detected in this version.
                          </span>
                        )}
                      </div>

                      {/* Per-SDK Confidence & Evidence Drawer trigger */}
                      {ver.detections.length > 0 && (
                        <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                          {ver.detections.map((det) => (
                            <div
                              key={det.slug}
                              className="flex items-center justify-between rounded border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="font-medium text-zinc-100">{det.name}</span>
                                  <span className="text-emerald-400 tabular-nums">
                                    {(det.confidence * 100).toFixed(0)}%
                                  </span>
                                </div>
                                <div className="mt-1">
                                  <DetectionModeBadge mode={det.detection_mode} />
                                </div>
                              </div>
                              <button
                                type="button"
                                onClick={() => setActiveEvidence(det)}
                                className="inline-flex shrink-0 items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                              >
                                <Eye className="h-3 w-3" />
                                <span>Evidence ({det.evidence.length})</span>
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      <EvidenceModal detection={activeEvidence} onClose={() => setActiveEvidence(null)} />
    </div>
  );
}

export default function AppsPage() {
  return (
    <Suspense
      fallback={
        <div className="p-6 font-mono text-xs text-zinc-500">Loading App Churn Explorer...</div>
      }
    >
      <AppsExplorerInner />
    </Suspense>
  );
}
