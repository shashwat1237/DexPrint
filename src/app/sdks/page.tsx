"use client";

import { useEffect, useState } from "react";
import { ArrowDownRight, ArrowUpRight, Database, ShieldCheck } from "lucide-react";
import { SqlDrawer } from "@/components/SqlDrawer";

interface SdkMarketItem {
  id: number;
  slug: string;
  name: string;
  category: string;
  latest_app_count: number;
  real_app_count: number;
  resilient_only_count: number;
  obfuscated_share_pct: number;
  adoption_pct: number;
  avg_confidence: number;
}

interface SdkChurnResponse {
  sdk: { id: number; slug: string; name: string; category: string };
  query_ms: number;
  summary: {
    total_installs: number;
    total_churns: number;
  };
  churn_events: Array<{
    package_name: string;
    display_name: string;
    prev_version_name: string;
    version_name: string;
    version_code: number;
    source_type: string;
    event_type: "INSTALLED" | "CHURNED";
  }>;
  obfuscated_adoption: Array<{
    package_name: string;
    display_name: string;
    version_code: number;
    version_name: string;
    obfuscation_ratio: number;
    source_type: string;
    confidence: number;
    detection_mode: string;
  }>;
  cooccurrence: Array<{
    slug: string;
    name: string;
    category: string;
    cooccurrence_count: number;
  }>;
  sql_queries: {
    churn_events: string;
    obfuscated_adoption: string;
    cooccurrence: string;
  };
}

export default function SdksPage() {
  const [sdks, setSdks] = useState<SdkMarketItem[]>([]);
  const [totalApps, setTotalApps] = useState(0);
  const [marketSql, setMarketSql] = useState("");
  const [selectedSlug, setSelectedSlug] = useState("");
  const [churnData, setChurnData] = useState<SdkChurnResponse | null>(null);
  const [loadingMarket, setLoadingMarket] = useState(true);
  const [loadingChurn, setLoadingChurn] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoadingMarket(true);
    fetch("/api/sdks")
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        setSdks(json.sdks || []);
        setTotalApps(json.total_apps || 0);
        setMarketSql(json.sql_text || "");
        if (json.sdks?.length > 0) {
          const okhttp = json.sdks.find((s: SdkMarketItem) => s.slug === "okhttp");
          setSelectedSlug(okhttp ? okhttp.slug : json.sdks[0].slug);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load SDK market"))
      .finally(() => setLoadingMarket(false));
  }, []);

  useEffect(() => {
    if (!selectedSlug) return;
    setLoadingChurn(true);
    fetch(`/api/sdks/${encodeURIComponent(selectedSlug)}/churn`)
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        setChurnData(json);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load SDK churn"))
      .finally(() => setLoadingChurn(false));
  }, [selectedSlug]);

  return (
    <div className="space-y-6">
      <div className="border-b border-zinc-800 pb-4">
        <div className="font-mono text-xs uppercase tracking-wider text-cyan-400">
          Raw Parameterized SQL Analytics (Zero ORM)
        </div>
        <h1 className="mt-1 text-xl font-semibold tracking-tight text-zinc-100">
          SDK Market Share &amp; Temporal Churn Queries
        </h1>
        <p className="mt-1 text-xs text-zinc-400">
          Select any of the {sdks.length || 30} tracked SDKs to execute live LAG() churn, partial-index obfuscated adoption, and co-occurrence queries across {totalApps.toLocaleString()} apps.
        </p>
      </div>

      {error && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 font-mono text-xs text-amber-200">
          {error}
        </div>
      )}

      {/* Market Share Table */}
      <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/40 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-zinc-200">
            <Database className="h-4 w-4 text-cyan-400" />
            <span>SDK MARKET ADOPTION (LATEST VERSION PER APP)</span>
          </div>
          <span className="font-mono text-[11px] text-zinc-500">
            Click a row to inspect temporal churn &amp; co-occurrence
          </span>
        </div>

        <div className="max-h-80 overflow-auto rounded border border-zinc-800">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 border-b border-zinc-800 bg-zinc-950 text-[11px] text-zinc-500">
              <tr>
                <th className="px-3 py-2">SDK</th>
                <th className="px-3 py-2">CATEGORY</th>
                <th className="px-3 py-2 text-right">LATEST APPS</th>
                <th className="px-3 py-2 text-right">REAL APKS</th>
                <th className="px-3 py-2 text-right">ADOPTION %</th>
                <th className="px-3 py-2 text-right">RESILIENT-ONLY %</th>
                <th className="px-3 py-2 text-right">AVG CONF</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {loadingMarket ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-zinc-500">
                    Executing latest-version market share aggregation...
                  </td>
                </tr>
              ) : (
                sdks.map((sdk) => {
                  const active = sdk.slug === selectedSlug;
                  return (
                    <tr
                      key={sdk.slug}
                      onClick={() => setSelectedSlug(sdk.slug)}
                      className={`cursor-pointer transition-colors ${
                        active ? "bg-emerald-500/10" : "hover:bg-zinc-900/80"
                      }`}
                    >
                      <td className="px-3 py-2 font-semibold text-zinc-100">
                        {sdk.name}
                        <span className="ml-2 text-[10px] font-normal text-zinc-500">
                          {sdk.slug}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-zinc-400">{sdk.category}</td>
                      <td className="px-3 py-2 text-right text-cyan-300 tabular-nums">
                        {sdk.latest_app_count.toLocaleString()}
                      </td>
                      <td className="px-3 py-2 text-right text-zinc-300 tabular-nums">
                        {sdk.real_app_count}
                      </td>
                      <td className="px-3 py-2 text-right text-zinc-200 tabular-nums">
                        {sdk.adoption_pct.toFixed(1)}%
                      </td>
                      <td className="px-3 py-2 text-right text-emerald-400 tabular-nums">
                        {sdk.obfuscated_share_pct.toFixed(1)}%
                      </td>
                      <td className="px-3 py-2 text-right text-zinc-300 tabular-nums">
                        {sdk.avg_confidence.toFixed(2)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {marketSql && <SqlDrawer title="View Raw SQL — Market Share (DISTINCT ON + Index-Only Scan)" sql={marketSql} />}
      </div>

      {/* Selected SDK Deep-Dive */}
      {loadingChurn ? (
        <div className="rounded border border-zinc-800 bg-zinc-900/40 p-6 font-mono text-xs text-zinc-500">
          Running 3 analytical queries for {selectedSlug}...
        </div>
      ) : churnData ? (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-zinc-800 bg-zinc-900/50 p-4">
            <div>
              <div className="font-mono text-xs text-zinc-400">ACTIVE COHORT</div>
              <div className="mt-0.5 font-mono text-lg font-semibold text-zinc-100">
                {churnData.sdk.name}{" "}
                <span className="text-xs font-normal text-zinc-500">({churnData.sdk.category})</span>
              </div>
            </div>
            <div className="flex flex-wrap gap-3 font-mono text-xs">
              <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5">
                <span className="text-zinc-400">INSTALLS: </span>
                <span className="font-semibold text-emerald-300 tabular-nums">
                  +{churnData.summary.total_installs.toLocaleString()}
                </span>
              </div>
              <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5">
                <span className="text-zinc-400">CHURNS: </span>
                <span className="font-semibold text-rose-300 tabular-nums">
                  -{churnData.summary.total_churns.toLocaleString()}
                </span>
              </div>
              <div className="rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5">
                <span className="text-zinc-400">3-QUERY EXEC: </span>
                <span className="font-semibold text-cyan-300 tabular-nums">
                  {churnData.query_ms} ms
                </span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Churn Events */}
            <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="font-mono text-xs font-semibold text-zinc-200">
                TEMPORAL INSTALL / CHURN EVENTS (LAG WINDOW)
              </div>
              <div className="max-h-72 overflow-auto rounded border border-zinc-800">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="sticky top-0 border-b border-zinc-800 bg-zinc-950 text-[10px] text-zinc-500">
                    <tr>
                      <th className="px-3 py-1.5">EVENT</th>
                      <th className="px-3 py-1.5">APP</th>
                      <th className="px-3 py-1.5">TRANSITION</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {churnData.churn_events.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="px-3 py-4 text-center text-zinc-500">
                          No version-to-version churn events found for this SDK.
                        </td>
                      </tr>
                    ) : (
                      churnData.churn_events.map((ev, idx) => (
                        <tr key={idx}>
                          <td className="px-3 py-1.5">
                            {ev.event_type === "INSTALLED" ? (
                              <span className="inline-flex items-center gap-1 text-emerald-400">
                                <ArrowUpRight className="h-3 w-3" /> INSTALLED
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-rose-400">
                                <ArrowDownRight className="h-3 w-3" /> CHURNED
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-1.5">
                            <span className="text-zinc-200">{ev.display_name}</span>
                            {ev.source_type === "real_apk" && (
                              <span className="ml-1.5 rounded bg-cyan-500/15 px-1 text-[10px] text-cyan-300">
                                real
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-1.5 text-zinc-400 tabular-nums">
                            v{ev.prev_version_name} → v{ev.version_name}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <SqlDrawer title="View Raw SQL — LAG() Churn Query" sql={churnData.sql_queries.churn_events} />
            </div>

            {/* Co-occurrence */}
            <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="font-mono text-xs font-semibold text-zinc-200">
                TOP-10 CO-OCCURRING SDKS (LATEST VERSIONS)
              </div>
              <div className="space-y-2">
                {churnData.cooccurrence.length === 0 ? (
                  <div className="rounded border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-500">
                    No co-occurring SDKs found.
                  </div>
                ) : (
                  churnData.cooccurrence.map((co) => {
                    const maxCount = churnData.cooccurrence[0]?.cooccurrence_count || 1;
                    const pct = Math.max(4, Math.round((co.cooccurrence_count / maxCount) * 100));
                    return (
                      <div key={co.slug} className="space-y-1 font-mono text-xs">
                        <div className="flex justify-between">
                          <button
                            type="button"
                            onClick={() => setSelectedSlug(co.slug)}
                            className="text-zinc-200 hover:text-emerald-300"
                          >
                            {co.name}{" "}
                            <span className="text-[11px] text-zinc-500">({co.category})</span>
                          </button>
                          <span className="text-cyan-300 tabular-nums">
                            {co.cooccurrence_count.toLocaleString()} apps
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded bg-zinc-800">
                          <div
                            className="h-full bg-cyan-500/70"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
              <SqlDrawer title="View Raw SQL — SDK Co-occurrence" sql={churnData.sql_queries.cooccurrence} />
            </div>
          </div>

          {/* Obfuscated-Only Cohort */}
          <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="flex items-center gap-2 font-mono text-xs font-semibold text-emerald-300">
              <ShieldCheck className="h-4 w-4" />
              <span>OBFUSCATED-ONLY COHORT (RESILIENT = TRUE AND PACKAGE = FALSE, CONF &ge; 0.60)</span>
            </div>
            <div className="max-h-64 overflow-auto rounded border border-zinc-800">
              <table className="w-full text-left font-mono text-xs">
                <thead className="sticky top-0 border-b border-zinc-800 bg-zinc-950 text-[10px] text-zinc-500">
                  <tr>
                    <th className="px-3 py-1.5">APP</th>
                    <th className="px-3 py-1.5">VERSION</th>
                    <th className="px-3 py-1.5 text-right">OBFUSCATION RATIO</th>
                    <th className="px-3 py-1.5 text-right">CONFIDENCE</th>
                    <th className="px-3 py-1.5">SOURCE</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {churnData.obfuscated_adoption.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-3 py-4 text-center text-zinc-500">
                        No obfuscated-only detections for this SDK above 0.60 confidence.
                      </td>
                    </tr>
                  ) : (
                    churnData.obfuscated_adoption.map((row, i) => (
                      <tr key={i}>
                        <td className="px-3 py-1.5 text-zinc-100">
                          {row.display_name}{" "}
                          <span className="text-[11px] text-zinc-500">{row.package_name}</span>
                        </td>
                        <td className="px-3 py-1.5 text-zinc-400 tabular-nums">
                          v{row.version_name} ({row.version_code})
                        </td>
                        <td className="px-3 py-1.5 text-right text-amber-300 tabular-nums">
                          {(row.obfuscation_ratio * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-1.5 text-right text-emerald-400 tabular-nums">
                          {(row.confidence * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-1.5 text-zinc-400">{row.source_type}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <SqlDrawer
              title="View Raw SQL — Partial Index Obfuscated Cohort"
              sql={churnData.sql_queries.obfuscated_adoption}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
