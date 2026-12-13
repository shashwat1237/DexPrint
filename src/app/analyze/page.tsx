"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Binary,
  CheckCircle2,
  FileArchive,
  Play,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { DetectionModeBadge } from "@/components/DiffBadges";
import { DetectionRecord, EvidenceModal } from "@/components/EvidenceModal";

const FDROID_PRESETS = [
  {
    label: "Droid-ify v0.7.8",
    size: "5.7 MB",
    url: "https://f-droid.org/repo/com.looker.droidify_780.apk",
  },
  {
    label: "Aurora Store v4.8.5",
    size: "9.5 MB",
    url: "https://f-droid.org/repo/com.aurora.store_77.apk",
  },
  {
    label: "K-9 Mail v26.0",
    size: "10.7 MB",
    url: "https://f-droid.org/repo/com.fsck.k9_39048.apk",
  },
];

interface AnalyzeResponse {
  apk_sha256: string;
  source_label: string;
  simulate_r8: boolean;
  manifest: {
    package_name: string;
    version_code: number | null;
    version_name: string;
    min_sdk: number | null;
    target_sdk: number | null;
    permissions: string[];
    providers: Array<{ name: string; authorities: string }>;
    services: string[];
    receivers: string[];
    activities: string[];
    meta_data: Record<string, string>;
    string_pool_count: number;
  };
  dex_stats: Array<{
    filename: string;
    version: string;
    file_size: number;
    string_count: number;
    type_count: number;
    class_count: number;
    obfuscation_ratio: number;
    sha256: string;
  }>;
  native_libs: Array<{
    filename: string;
    abi: string;
    path: string;
    file_size: number;
    is_elf: boolean;
    elf_class: string;
    inspected: boolean;
    exported_symbols: string[];
  }>;
  total_classes: number;
  total_strings: number;
  obfuscation_ratio: number;
  minhash_prefix: number[];
  detections: DetectionRecord[];
  naive_detections: DetectionRecord[];
  warnings: Array<{
    file_entry: string;
    warning_code: string;
    message: string;
  }>;
  io_stats: {
    apk_size_bytes: number;
    bytes_read_bytes: number;
    uncompressed_read_bytes: number;
    bytes_skipped_bytes: number;
    io_savings_pct: number;
    total_entries: number;
    inspected_entries: number;
  };
  download_ms: number;
  parse_ms: number;
  fingerprint_ms: number;
  total_ms: number;
  peak_mem_mb: number;
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function AnalyzePage() {
  const [apkUrl, setApkUrl] = useState(FDROID_PRESETS[0].url);
  const [simulateR8, setSimulateR8] = useState(true);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [activeEvidence, setActiveEvidence] = useState<DetectionRecord | null>(null);

  const runUrlScan = async (urlToScan: string, r8Flag: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/py/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apk_url: urlToScan, simulate_r8: r8Flag }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setResult(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Live scan failed");
    } finally {
      setLoading(false);
    }
  };

  const runFileUpload = async (file: File, r8Flag: boolean) => {
    if (file.size > 4 * 1024 * 1024) {
      setError("Uploaded .apk exceeds 4 MB serverless upload cap. Use a public HTTPS URL (up to 35 MB).");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("simulate_r8", String(r8Flag));
      const res = await fetch("/api/py/analyze", {
        method: "POST",
        body: form,
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setResult(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload scan failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-zinc-800 pb-4">
        <div className="font-mono text-xs uppercase tracking-wider text-emerald-400">
          Vercel Python Serverless Binary Parser (/api/py/analyze)
        </div>
        <h1 className="mt-1 text-xl font-semibold tracking-tight text-zinc-100">
          Live APK Analyzer &amp; R8 Obfuscation Simulator
        </h1>
        <p className="mt-1 text-xs text-zinc-400">
          Streams AndroidManifest.xml, classes*.dex, and ELF .so symbols directly from the ZIP Central Directory—never extracts media or runs apktool/jadx.
        </p>
      </div>

      {/* Controls */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="space-y-3 rounded border border-zinc-800 bg-zinc-900/50 p-4 lg:col-span-2">
          <div className="font-mono text-xs font-medium text-zinc-300">
            1-CLICK REAL F-DROID PRESETS
          </div>
          <div className="flex flex-wrap gap-2">
            {FDROID_PRESETS.map((preset) => (
              <button
                key={preset.url}
                type="button"
                disabled={loading}
                onClick={() => {
                  setApkUrl(preset.url);
                  setSelectedFile(null);
                  runUrlScan(preset.url, simulateR8);
                }}
                className="inline-flex items-center gap-2 rounded border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 transition-colors hover:border-emerald-500/60 hover:text-emerald-300 disabled:opacity-50"
              >
                <Play className="h-3 w-3 text-emerald-400" />
                <span>{preset.label}</span>
                <span className="text-[11px] text-zinc-500">{preset.size}</span>
              </button>
            ))}
          </div>

          <div className="pt-2 font-mono text-xs font-medium text-zinc-300">
            OR SCAN PUBLIC HTTPS APK URL (UP TO 35 MB)
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (apkUrl.trim()) runUrlScan(apkUrl.trim(), simulateR8);
            }}
            className="flex flex-col gap-2 sm:flex-row"
          >
            <input
              type="url"
              value={apkUrl}
              onChange={(e) => setApkUrl(e.target.value)}
              placeholder="https://f-droid.org/repo/..."
              className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading || !apkUrl.trim()}
              className="inline-flex items-center justify-center gap-1.5 rounded border border-emerald-500/50 bg-emerald-500/20 px-4 py-2 font-mono text-xs font-semibold text-emerald-300 hover:bg-emerald-500/30 disabled:opacity-50"
            >
              <Binary className="h-3.5 w-3.5" />
              <span>{loading ? "Streaming & Parsing..." : "Analyze URL"}</span>
            </button>
          </form>
        </div>

        {/* Upload + R8 Toggle */}
        <div className="space-y-4 rounded border border-zinc-800 bg-zinc-900/50 p-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="font-mono text-xs font-semibold text-zinc-200">
                Simulate R8 / ProGuard Obfuscation
              </div>
              <p className="mt-1 text-[11px] text-zinc-400">
                Strips 100% of DEX class descriptors &amp; package prefixes before matching to prove resilient detection.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={simulateR8}
              onClick={() => setSimulateR8((v) => !v)}
              className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors ${
                simulateR8
                  ? "border-emerald-500 bg-emerald-500/30"
                  : "border-zinc-700 bg-zinc-800"
              }`}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-zinc-100 transition-transform ${
                  simulateR8 ? "translate-x-5 bg-emerald-300" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div className="border-t border-zinc-800 pt-3">
            <div className="font-mono text-xs font-medium text-zinc-300">
              OR UPLOAD LOCAL .APK (&le; 4 MB)
            </div>
            <div className="mt-2 flex items-center gap-2">
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-300 hover:border-zinc-600">
                <Upload className="h-3.5 w-3.5 text-cyan-400" />
                <span>{selectedFile ? selectedFile.name : "Choose .apk"}</span>
                <input
                  type="file"
                  accept=".apk,application/vnd.android.package-archive"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0] ?? null;
                    setSelectedFile(f);
                  }}
                />
              </label>
              {selectedFile && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => runFileUpload(selectedFile, simulateR8)}
                  className="rounded border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 font-mono text-xs text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50"
                >
                  Scan File
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 font-mono text-xs text-rose-200">
          {error}
        </div>
      )}

      {loading && (
        <div className="rounded border border-zinc-800 bg-zinc-900/50 p-6 text-center font-mono text-xs text-zinc-400">
          Streaming APK archive into bounded memory buffer &amp; executing pure-Python DEX/AXML/ELF parsers...
        </div>
      )}

      {result && !loading && (
        <div className="space-y-6">
          {/* Binary Header & I/O Efficiency Strip */}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">PACKAGE / VERSION</div>
              <div className="mt-1 truncate font-mono text-xs font-semibold text-zinc-100" title={result.manifest.package_name}>
                {result.manifest.package_name || "(unknown)"}
              </div>
              <div className="font-mono text-[11px] text-zinc-400 tabular-nums">
                v{result.manifest.version_name || "?"} ({result.manifest.version_code ?? "?"})
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">DEX VERSIONS / CLASSES</div>
              <div className="mt-1 font-mono text-sm font-semibold text-zinc-100 tabular-nums">
                {result.total_classes.toLocaleString()} classes
              </div>
              <div className="font-mono text-[11px] text-zinc-400">
                {result.dex_stats.map((d) => `v${d.version}`).join(", ") || "none"} · {result.total_strings.toLocaleString()} strings
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">OBFUSCATION RATIO</div>
              <div className="mt-1 font-mono text-sm font-semibold text-amber-300 tabular-nums">
                {(result.obfuscation_ratio * 100).toFixed(2)}%
              </div>
              <div className="font-mono text-[11px] text-zinc-500">
                &le;2-char class/pkg segments
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">I/O ARCHIVE SKIPPED</div>
              <div className="mt-1 font-mono text-sm font-semibold text-emerald-400 tabular-nums">
                {result.io_stats.io_savings_pct.toFixed(1)}% skipped
              </div>
              <div className="font-mono text-[11px] text-zinc-400 tabular-nums">
                {fmtBytes(result.io_stats.bytes_read_bytes)} / {fmtBytes(result.io_stats.apk_size_bytes)}
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">ENGINE LATENCY / RSS</div>
              <div className="mt-1 font-mono text-sm font-semibold text-cyan-300 tabular-nums">
                {(result.parse_ms + result.fingerprint_ms).toFixed(1)} ms
              </div>
              <div className="font-mono text-[11px] text-zinc-400 tabular-nums">
                parse {result.parse_ms.toFixed(0)} + fp {result.fingerprint_ms.toFixed(0)} · dl {result.download_ms.toFixed(0)} ms · {result.peak_mem_mb.toFixed(1)} MB
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/60 p-3">
              <div className="font-mono text-[10px] text-zinc-500">ENTRIES INSPECTED</div>
              <div className="mt-1 font-mono text-sm font-semibold text-zinc-100 tabular-nums">
                {result.io_stats.inspected_entries} / {result.io_stats.total_entries}
              </div>
              <div className="font-mono text-[11px] text-zinc-400">
                {result.native_libs.length} native .so libs
              </div>
            </div>
          </div>

          {/* Side-by-side Naive vs Resilient Comparison */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Naive Package Matcher */}
            <div className="rounded border border-zinc-800 bg-zinc-900/40">
              <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
                <div className="flex items-center gap-2 font-mono text-xs font-semibold text-zinc-300">
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                  <span>Naive Package-Prefix Matcher</span>
                </div>
                <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300 tabular-nums">
                  {result.naive_detections.length} detected
                </span>
              </div>
              <div className="p-4">
                {result.naive_detections.length === 0 ? (
                  <div className="rounded border border-rose-500/30 bg-rose-500/10 p-3 font-mono text-xs text-rose-200">
                    {result.simulate_r8
                      ? "0 detections! R8 package stripping blinded the naive class-prefix matcher completely."
                      : "No package-prefix matches found."}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {result.naive_detections.map((d) => (
                      <div
                        key={d.slug}
                        className="flex items-center justify-between rounded border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs"
                      >
                        <div>
                          <span className="font-semibold text-zinc-200">{d.name}</span>
                          <span className="ml-2 text-zinc-500">{d.category}</span>
                        </div>
                        <DetectionModeBadge mode={d.detection_mode} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* DexPrint Resilient Engine */}
            <div className="rounded border border-emerald-500/30 bg-zinc-900/40">
              <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
                <div className="flex items-center gap-2 font-mono text-xs font-semibold text-emerald-300">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  <span>DexPrint Resilient Engine</span>
                </div>
                <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-xs text-emerald-300 tabular-nums">
                  {result.detections.length} detected
                </span>
              </div>
              <div className="p-4">
                {result.detections.length === 0 ? (
                  <div className="font-mono text-xs text-zinc-500">
                    No curated SDK signatures matched above confidence threshold (0.45).
                  </div>
                ) : (
                  <div className="space-y-2">
                    {result.detections.map((d) => (
                      <div
                        key={d.slug}
                        className="rounded border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                            <span className="font-semibold text-zinc-100">{d.name}</span>
                            <span className="text-[11px] text-zinc-500">{d.category}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="text-emerald-400 tabular-nums">
                              {(d.confidence * 100).toFixed(0)}%
                            </span>
                            <DetectionModeBadge mode={d.detection_mode} />
                            <button
                              type="button"
                              onClick={() => setActiveEvidence(d)}
                              className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                            >
                              Evidence ({d.evidence.length})
                            </button>
                          </div>
                        </div>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {d.evidence.slice(0, 3).map((ev, i) => (
                            <span
                              key={i}
                              className="max-w-xs truncate rounded bg-zinc-900 px-1.5 py-0.5 text-[11px] text-zinc-400"
                              title={`${ev.signal}: ${ev.value} (${ev.source})`}
                            >
                              <span className="text-cyan-400">{ev.signal}:</span> {ev.value}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Raw DEX & Manifest Details */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-3 flex items-center gap-2 font-mono text-xs font-semibold text-zinc-300">
                <FileArchive className="h-4 w-4 text-cyan-400" />
                <span>DEX BINARY HEADERS &amp; MINHASH</span>
              </div>
              <div className="space-y-2 font-mono text-xs">
                <div className="text-[11px] text-zinc-500">
                  APK SHA-256: <span className="text-zinc-300">{result.apk_sha256}</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-zinc-800 text-[10px] text-zinc-500">
                      <tr>
                        <th className="py-1.5 pr-3">ENTRY</th>
                        <th className="py-1.5 pr-3">VER</th>
                        <th className="py-1.5 pr-3 text-right">STRINGS</th>
                        <th className="py-1.5 pr-3 text-right">CLASSES</th>
                        <th className="py-1.5 text-right">OBF %</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/60">
                      {result.dex_stats.map((d) => (
                        <tr key={d.filename}>
                          <td className="py-1.5 pr-3 text-zinc-200">{d.filename}</td>
                          <td className="py-1.5 pr-3 text-cyan-300">dex\n{d.version}</td>
                          <td className="py-1.5 pr-3 text-right tabular-nums">{d.string_count.toLocaleString()}</td>
                          <td className="py-1.5 pr-3 text-right tabular-nums">{d.class_count.toLocaleString()}</td>
                          <td className="py-1.5 text-right text-amber-300 tabular-nums">
                            {(d.obfuscation_ratio * 100).toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="pt-2 text-[11px] text-zinc-500">
                  MinHash-128 Prefix (first 8 bands):{" "}
                  <span className="text-zinc-300">
                    [{result.minhash_prefix.slice(0, 6).join(", ")}, ...]
                  </span>
                </div>
              </div>
            </div>

            <div className="rounded border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-3 font-mono text-xs font-semibold text-zinc-300">
                BINARY AXML MANIFEST &amp; NATIVE LIBS
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                <div className="rounded bg-zinc-950 p-2">
                  <span className="text-zinc-500">minSdk / targetSdk:</span>{" "}
                  <span className="text-zinc-200">
                    {result.manifest.min_sdk ?? "?"} / {result.manifest.target_sdk ?? "?"}
                  </span>
                </div>
                <div className="rounded bg-zinc-950 p-2">
                  <span className="text-zinc-500">Permissions / Pool:</span>{" "}
                  <span className="text-zinc-200">
                    {result.manifest.permissions.length} perms · {result.manifest.string_pool_count} strings
                  </span>
                </div>
                <div className="rounded bg-zinc-950 p-2">
                  <span className="text-zinc-500">Providers / Services:</span>{" "}
                  <span className="text-zinc-200">
                    {result.manifest.providers.length} / {result.manifest.services.length}
                  </span>
                </div>
                <div className="rounded bg-zinc-950 p-2">
                  <span className="text-zinc-500">Native .so ABIs:</span>{" "}
                  <span className="text-zinc-200">
                    {Array.from(new Set(result.native_libs.map((n) => n.abi))).join(", ") || "none"}
                  </span>
                </div>
              </div>
              {result.warnings.length > 0 && (
                <div className="mt-3 space-y-1 rounded border border-amber-500/30 bg-amber-500/10 p-2.5 font-mono text-[11px] text-amber-200">
                  <div className="flex items-center gap-1.5 font-semibold">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    <span>Parse Warnings ({result.warnings.length})</span>
                  </div>
                  {result.warnings.map((w, i) => (
                    <div key={i}>
                      [{w.warning_code}] {w.file_entry}: {w.message}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <EvidenceModal detection={activeEvidence} onClose={() => setActiveEvidence(null)} />
    </div>
  );
}
