"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV = [
  { href: "/", label: "Vue d'ensemble", index: "01" },
  { href: "/nouveau-scan", label: "Nouveau scan", index: "02" },
  { href: "/resultats", label: "Résultats", index: "03" },
  { href: "/veille", label: "Veille CVE", index: "04" },
  { href: "/rapport", label: "Rapport", index: "05" },
];

export default function Sidebar() {
  const pathname = usePathname();
  if (pathname === "/login") return null;

  return (
    <aside className="hidden md:flex w-[248px] shrink-0 flex-col border-r border-line bg-paper sticky top-0 h-screen">
      {/* Identité — pas de logo criard, une décision typo */}
      <div className="px-6 pt-7 pb-6 border-b border-line">
        <Link href="/" className="block group">
          <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint mb-2">
            PFE 2026 · Diagnostic web
          </p>
          <p className="font-display text-[34px] leading-[0.95] font-black tracking-tight text-ink group-hover:text-accent-deep transition-colors">
            AEGIS<span className="text-accent">.</span>
          </p>
          <p className="mt-2 text-[12px] leading-snug text-muted max-w-[26ch]">
            Orchestrateur de scanners open-source avec validation IA et veille NVD continue.
          </p>
        </Link>
      </div>

      {/* Navigation numérotée, comme un sommaire de dossier */}
      <nav className="flex-1 px-3 py-5" aria-label="Navigation principale">
        <ul className="space-y-1">
          {NAV.map((item) => {
            const active = pathname === item.href;
            return (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={`flex items-baseline gap-3 px-3 py-2 rounded-sm border border-transparent transition-colors ${
                    active
                      ? "bg-sand border-line text-ink"
                      : "text-muted hover:text-ink hover:bg-sand/60"
                  }`}
                >
                  <span className="font-mono text-[10px] text-faint">{item.index}</span>
                  <span className="text-[13.5px] font-semibold tracking-tight">{item.label}</span>
                  {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-accent" aria-hidden />}
                </Link>
              </li>
            );
          })}
        </ul>

        {/* Note périmètre — conformité légale visible partout */}
        <div className="mt-6 mx-3 border border-line rounded-sm p-3 bg-surface">
          <p className="font-mono text-[9px] uppercase tracking-[0.18em] text-faint">Périmètre</p>
          <p className="mt-1 text-[11px] leading-snug text-muted">
            Cibles limitées à <span className="font-mono text-ink">scope.txt</span>. Toute URL hors
            périmètre est refusée côté serveur.
          </p>
        </div>
      </nav>

      {/* Pied de rail */}
      <div className="px-6 py-4 border-t border-line">
        <div className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-olive" aria-hidden />
          <p className="font-mono text-[10px] text-muted">veille NVD · job quotidien</p>
        </div>
        <p className="mt-1 font-mono text-[9px] text-faint">SQLite dev · Supabase soutenance</p>
      </div>
    </aside>
  );
}
