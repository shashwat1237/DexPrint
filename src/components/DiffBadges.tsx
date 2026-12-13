import React from "react";

export function DetectionModeBadge({ mode }: { mode: string }) {
  if (mode === "obfuscation_resilient") {
    return (
      <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
        resilient-only
      </span>
    );
  }
  if (mode === "multi_signal") {
    return (
      <span className="inline-flex items-center rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300">
        multi-signal
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-amber-300">
      package-only
    </span>
  );
}

export function ChurnBadge({
  kind,
  label,
}: {
  kind: "installed" | "churned" | "retained";
  label: string;
}) {
  if (kind === "installed") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
        <span>+ INSTALLED</span>
        <span className="text-zinc-100">{label}</span>
      </span>
    );
  }
  if (kind === "churned") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
        <span>- CHURNED</span>
        <span className="text-zinc-100">{label}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800/80 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
      <span>= {label}</span>
    </span>
  );
}
