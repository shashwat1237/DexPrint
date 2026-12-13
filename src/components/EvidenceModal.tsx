"use client";

import { useEffect } from "react";
import { X } from "lucide-react";
import { DetectionModeBadge } from "./DiffBadges";

export interface EvidenceRecord {
  signal: string;
  value: string;
  source: string;
}

export interface DetectionRecord {
  slug: string;
  name: string;
  category: string;
  confidence: number;
  detection_mode: string;
  matched_by_package: boolean;
  matched_by_resilient: boolean;
  minhash_jaccard?: number;
  evidence: EvidenceRecord[];
}

export function EvidenceModal({
  detection,
  onClose,
}: {
  detection: DetectionRecord | null;
  onClose: () => void;
}) {
  useEffect(() => {
    if (!detection) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [detection, onClose]);

  if (!detection) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`${detection.name} binary evidence`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-2xl rounded-lg border border-zinc-700 bg-zinc-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-mono text-sm font-semibold text-zinc-100">
              {detection.name}
            </h3>
            <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">
              {detection.category}
            </span>
            <DetectionModeBadge mode={detection.detection_mode} />
          </div>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-4">
          <div className="grid grid-cols-3 gap-3 font-mono text-xs">
            <div className="rounded border border-zinc-800 bg-zinc-950 p-2.5">
              <div className="text-[11px] text-zinc-500">CONFIDENCE</div>
              <div className="mt-0.5 text-sm font-semibold text-emerald-400 tabular-nums">
                {(detection.confidence * 100).toFixed(1)}%
              </div>
            </div>
            <div className="rounded border border-zinc-800 bg-zinc-950 p-2.5">
              <div className="text-[11px] text-zinc-500">PACKAGE SIGNAL</div>
              <div className="mt-0.5 text-sm text-zinc-200">
                {detection.matched_by_package ? "TRUE" : "FALSE (stripped/absent)"}
              </div>
            </div>
            <div className="rounded border border-zinc-800 bg-zinc-950 p-2.5">
              <div className="text-[11px] text-zinc-500">RESILIENT SIGNAL</div>
              <div className="mt-0.5 text-sm text-emerald-300">
                {detection.matched_by_resilient ? "TRUE" : "FALSE"}
              </div>
            </div>
          </div>

          <div>
            <div className="mb-2 font-mono text-xs font-medium text-zinc-400">
              VERIFIABLE BINARY EVIDENCE ({detection.evidence.length} ITEMS)
            </div>
            {detection.evidence.length === 0 ? (
              <div className="rounded border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-500">
                No per-signal evidence stored (synthetic scale benchmark row).
              </div>
            ) : (
              <div className="max-h-72 divide-y divide-zinc-800 overflow-y-auto rounded border border-zinc-800 bg-zinc-950">
                {detection.evidence.map((ev, idx) => (
                  <div key={idx} className="flex flex-col gap-1 px-3 py-2 font-mono text-xs sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex items-center gap-2 overflow-hidden">
                      <span className="shrink-0 rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 text-[10px] uppercase text-cyan-300">
                        {ev.signal}
                      </span>
                      <span className="truncate text-zinc-100" title={ev.value}>
                        {ev.value}
                      </span>
                    </div>
                    <span className="shrink-0 text-[11px] text-zinc-500">{ev.source}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
