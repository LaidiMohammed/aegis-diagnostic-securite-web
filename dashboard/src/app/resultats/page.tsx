"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { demoFindings, type Severity, type Verdict } from "@/lib/demo-data";
import { getLiveReport, type LiveReport } from "@/lib/live";
import SeverityChip from "@/components/SeverityChip";
import Stamp from "@/components/Stamp";

const SEVERITIES: (Severity | "all")[] = ["all", "critical", "high", "medium", "low", "info"];
const VERDICTS: (Verdict | "all")[] = ["all", "confirme", "incertain", "faux_positif"];
const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function ResultatsPage() {
  const [sev, setSev] = useState<Severity | "all">("all");
  const [verdict, setVerdict] = useState<Verdict | "all">("all");
  const [query, setQuery] = useState("");
  const [live, setLive] = useState<LiveReport | null>(null);
  const [source, setSource] = useState<"loading" | "live" | "demo">("loading");

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;

    async function tick() {
      const report = await getLiveReport();
      if (!alive) return;
      if (report) {
        setLive(report);
        setSource("live");
        if (report.status === "pending" || report.status === "running") {
          timer = setTimeout(tick, 2500);
        }
      } else {
        setSource("demo");
      }
    }
    tick();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
  }, []);

  const dataset = useMemo(
    () => (source === "live" && live ? [...live.findings].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]) : demoFindings),
    [source, live]
  );

  const filtered = useMemo(
    () =>
      dataset.filter((f) => {
        if (sev !== "all" && f.severity !== sev) return false;
        if (verdict !== "all" && f.verdict !== verdict) return false;
        if (query && !`${f.title} ${f.source} ${f.cve ?? ""}`.toLowerCase().includes(query.toLowerCase()))
          return false;
        return true;
      }),
    [dataset, sev, verdict, query]
  );

  const total = dataset.length;
  const heading =
    source === "loading" ? "Chargement…" : source === "live" ? `Live — scan #${live?.scanId}` : "Démo — Juice Shop";

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1220px]">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint">
            03 · Résultats{live ? ` — scan #${live.scanId} · ${live.status}` : source === "demo" ? " — données embarquées" : ""}
          </p>
          <h1 className="mt-2 font-display text-[40px] md:text-[48px] font-black tracking-tight leading-[1.0]">
            {filtered.length}<span className="text-faint text-[28px] align-top">/{total}</span> finding{filtered.length > 1 ? "s" : ""}
            <span className="block mt-2 text-[13px] font-sans font-semibold text-muted tracking-normal">{heading}</span>
          </h1>
        </div>
        <p className="font-mono text-[10px] text-faint max-w-56 text-right leading-relaxed">
          Tri : criticité décroissante · tampon = verdict IA
        </p>
      </div>

      {/* Filtres */}
      <div className="mt-5 flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2 border border-line rounded-sm bg-surface px-3 py-2">
          <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-faint">Criticité</span>
          <select
            value={sev}
            onChange={(e) => setSev(e.target.value as Severity | "all")}
            className="bg-transparent text-[13px] font-semibold outline-none"
            aria-label="Filtrer par criticité"
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s === "all" ? "Toutes" : s}</option>
            ))}
          </select>
        </label>

        <label className="flex items-center gap-2 border border-line rounded-sm bg-surface px-3 py-2">
          <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-faint">Verdict</span>
          <select
            value={verdict}
            onChange={(e) => setVerdict(e.target.value as Verdict | "all")}
            className="bg-transparent text-[13px] font-semibold outline-none"
            aria-label="Filtrer par verdict IA"
          >
            {VERDICTS.map((v) => (
              <option key={v} value={v}>{v === "all" ? "Tous" : v.replace("_", " ")}</option>
            ))}
          </select>
        </label>

        <input
          type="search"
          placeholder="Rechercher un titre, un scanner, une CVE…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="flex-1 min-w-56 border border-line rounded-sm bg-surface px-3 py-2 text-[13px] outline-none placeholder:text-faint focus:border-line-strong"
          aria-label="Rechercher un finding"
        />
      </div>

      {/* Table */}
      <div className="mt-5 border border-line rounded-sm overflow-hidden bg-surface">
        <div className="hidden md:grid grid-cols-[92px_minmax(0,1fr)_110px_120px_130px] gap-4 px-4 py-2 border-b border-line-strong bg-sand/60">
          {["Criticité", "Finding", "Scanner", "CVE", "Verdict"].map((h) => (
            <p key={h} className="font-mono text-[9px] uppercase tracking-[0.18em] text-muted">{h}</p>
          ))}
        </div>

        {filtered.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="font-display text-[20px] font-bold">Rien ne correspond.</p>
            <p className="mt-1 text-[13px] text-muted">
              {source === "live"
                ? "Le dernier scan n'a relevé aucun finding — lance un scan ou vérifie les plugins (/api/scanners)."
                : "Élargis les filtres ou efface la recherche."}
            </p>
            <div className="mt-4 flex items-center justify-center gap-4">
              <button
                onClick={() => { setSev("all"); setVerdict("all"); setQuery(""); }}
                className="font-mono text-[11px] text-accent-deep underline underline-offset-4"
              >
                Réinitialiser les filtres
              </button>
              <Link href="/nouveau-scan" className="font-mono text-[11px] text-accent-deep underline underline-offset-4">
                Lancer un scan →
              </Link>
            </div>
          </div>
        ) : (
          filtered.map((f) => (
            <Link
              key={f.id}
              href={`/resultats/${f.id}`}
              className="grid grid-cols-1 md:grid-cols-[92px_minmax(0,1fr)_110px_120px_130px] gap-2 md:gap-4 px-4 py-3 border-b border-line last:border-b-0 hover:bg-paper transition-colors"
            >
              <div className="flex md:items-center"><SeverityChip severity={f.severity} /></div>
              <div className="min-w-0">
                <p className="text-[13px] font-semibold text-ink leading-snug">{f.title}</p>
                <p className="mt-0.5 font-mono text-[10px] text-faint truncate">{f.url}</p>
              </div>
              <div className="flex md:items-center"><span className="font-mono text-[11px] uppercase text-muted">{f.source}</span></div>
              <div className="flex md:items-center"><span className="font-mono text-[11px] text-muted">{f.cve ?? "—"}</span></div>
              <div className="flex md:items-center"><Stamp verdict={f.verdict} /></div>
            </Link>
          ))
        )}
      </div>
      <p className="mt-3 font-mono text-[10px] text-faint">
        {source === "live"
          ? "Données réelles — le backend FastAPI est la source de vérité (audit log disponible via /api/audit)."
          : "Scan #10 Juice Shop — données pré-enregistrées (le backend local porte le flux vivant)."}
      </p>
    </div>
  );
}
