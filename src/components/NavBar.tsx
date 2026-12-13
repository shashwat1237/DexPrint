"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, Binary, Database, Gauge, Layers } from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/analyze", label: "Live Analyzer", icon: Binary },
  { href: "/apps", label: "App Churn", icon: Layers },
  { href: "/sdks", label: "SDK Market & SQL", icon: Database },
  { href: "/benchmarks", label: "Benchmarks & Plans", icon: Gauge },
];

export function NavBar() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 border-b border-zinc-800/90 bg-zinc-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
        <div className="flex items-center gap-3">
          <Link href="/" className="flex items-center gap-2 font-mono text-sm font-semibold text-zinc-100">
            <span className="inline-flex h-6 w-6 items-center justify-center rounded border border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-400">
              DX
            </span>
            <span>DexPrint</span>
          </Link>
          <span className="hidden rounded border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-400 md:inline-block">
            PURE-PYTHON DEX/AXML + PG15
          </span>
        </div>

        <nav className="flex flex-wrap items-center gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? "bg-zinc-800 text-emerald-300"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
