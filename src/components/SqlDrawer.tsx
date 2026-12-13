"use client";

import { useState } from "react";
import { Check, ChevronDown, ChevronRight, Code2, Copy } from "lucide-react";

interface SqlDrawerProps {
  title?: string;
  sql: string;
  defaultOpen?: boolean;
}

export function SqlDrawer({ title = "View Raw SQL", sql, defaultOpen = false }: SqlDrawerProps) {
  const [open, setOpen] = useState(defaultOpen);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(sql);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard failure
    }
  };

  return (
    <div className="rounded border border-zinc-800 bg-zinc-900/50">
      <div className="flex items-center justify-between px-3 py-2">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="flex items-center gap-2 font-mono text-xs text-zinc-300 hover:text-emerald-300"
        >
          {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          <Code2 className="h-3.5 w-3.5 text-emerald-400" />
          <span>{title}</span>
        </button>
        {open && (
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-300 hover:border-zinc-600"
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            <span>{copied ? "Copied" : "Copy"}</span>
          </button>
        )}
      </div>
      {open && (
        <pre className="overflow-x-auto border-t border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-emerald-200/90">
          <code>{sql}</code>
        </pre>
      )}
    </div>
  );
}
