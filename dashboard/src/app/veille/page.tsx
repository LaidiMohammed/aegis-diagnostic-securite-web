"use client";

import { useEffect, useMemo, useState } from "react";
import { demoCves } from "@/lib/demo-data";
import { getLiveCves, type CveItem } from "@/lib/live";

type Sev = "ALL" | "CRITICAL" | "HIGH" | "MEDIUM";

const SEV_TONE: Record<string, string> = {
  CRITICAL: "text-danger border-danger",
  HIGH: "text-danger/80 border-danger/60",
  MEDIUM: "text-amber border-amber",
  LOW: "text-muted border-line",
  UNKNOWN: "text-faint border-line",
};

export default function VeillePage() {
  const [sev, setSev] = useState<Sev>("ALL");
  const [withTemplate, setWithTemplate] = useState(false);
  const [liveCves, setLiveCves] = useState<CveItem[] | null>(null);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    let alive = true;
    getLiveCves(40).then((c) => {
      if (alive) {
        setLiveCves(c);
        setLoaded(true);
      }
    });
    return () => {
      alive = false;
    };
  }, []);

  const dataset = liveCves ?? demoCves;

  const shown = useMemo(
    () =>
      dataset.filter((c) => {
        if (sev !== "ALL" && c.severity !== sev) return false;
        if (withTemplate && !c.template_available) return false;
        return true;
      }),
    [dataset, sev, withTemplate]
  );

  const withTpl = dataset.filter((c) => c.template_available).length;

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1100px]">
      <div className="border-b border-line pb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint">04 · Veille NVD</p>
          <h1 className="mt-2 font-display text-[40px] md:text-[48px] font-black tracking-tight leading-[1.0]">
            Le flux des CVE, chaque matin.
          </h1>
          <p className="mt-2 max-w-[72ch] text-[13px] text-muted leading-relaxed">
            Job quotidien : <span className="font-mono text-[11px]">python -m app.veille.fetch_nvd --days 1</span> interroge
            l'API NVD 2.0, stocke les CVE modifiées et coche celles couvertes par un template Nuclei local.
            Planifiable en cron (06:00). {liveCves ? `Données LIVE — ${dataset.length} CVE réelles (NVD, fetch du jour).` : loaded ? "Backend injoignable ou base vide — jeu de démonstration affiché." : "Chargement…"}
          </p>
        </div>
        <div className="flex gap-6 text-right">
          <div>
            <p className="font-mono text-[24px] leading-none">{dataset.length}</p>
            <p className="mt-1 font-mono text-[9px] uppercase tracking-[0.16em] text-faint">CVE (flux)</p>
          </div>
          <div>
            <p className="font-mono text-[24px] leading-none text-accent">{withTpl}</p>
            <p className="mt-1 font-mono text-[9px] uppercase tracking-[0.16em] text-faint">templates dispo</p>
          </div>
        </div>
      </div>

      {/* Filtres */}
      <div className="mt-5 flex flex-wrap items-center gap-2">
        {(["ALL", "CRITICAL", "HIGH", "MEDIUM"] as Sev[]).map((s) => (
          <button
            key={s}
            onClick={() => setSev(s)}
            aria-pressed={sev === s}
            className={`font-mono text-[10px] uppercase tracking-[0.16em] border rounded-sm px-3 py-2 transition-colors min-h-11 ${
              sev === s ? "bg-[#ece9de] text-[#12100e] border-transparent" : "border-line text-muted hover:text-ink"
            }`}
          >
            {s === "ALL" ? "Toutes" : s}
          </button>
        ))}
        <label className="ml-auto flex items-center gap-2 cursor-pointer select-none min-h-11">
          <input
            type="checkbox"
            checked={withTemplate}
            onChange={(e) => setWithTemplate(e.target.checked)}
            className="h-4 w-4 accent-[#1c1b1a]"
          />
          <span className="text-[12px] font-semibold text-muted">Seulement CVE avec template Nuclei</span>
        </label>
      </div>

      {/* Flux */}
      <ol className="mt-5 border border-line rounded-sm bg-surface divide-y divide-line">
        {shown.map((c) => (
          <li key={c.cve_id} className="px-5 py-4 flex flex-col sm:flex-row sm:items-start gap-3 sm:gap-6">
            <div className="shrink-0 sm:w-44">
              <a
                href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`}
                target="_blank"
                rel="noreferrer"
                className="font-mono text-[12px] font-semibold text-ink hover:text-accent-deep underline decoration-line underline-offset-4"
              >
                {c.cve_id} ↗
              </a>
              <p className="mt-1.5 flex items-center gap-2">
                <span className={`font-mono text-[13px] font-bold ${c.cvss >= 9 ? "text-danger" : c.cvss >= 7 ? "text-amber" : "text-muted"}`}>
                  {c.cvss.toFixed(1)}
                </span>
                <span className={`border rounded-sm px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em] ${SEV_TONE[c.severity]}`}>
                  {c.severity}
                </span>
              </p>
              <p className="mt-1 font-mono text-[9px] text-faint">publiée {c.published} · {c.cwes}</p>
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[13px] leading-relaxed text-ink">{c.description}</p>
              <p className="mt-2">
                {c.template_available ? (
                  <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-olive border border-olive/40 rounded-sm px-2 py-1">
                    Template Nuclei disponible
                  </span>
                ) : (
                  <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-faint border border-line rounded-sm px-2 py-1">
                    Aucun template — à surveiller
                  </span>
                )}
              </p>
            </div>
          </li>
        ))}
        {shown.length === 0 && (
          <li className="px-6 py-10 text-center text-[13px] text-muted">Aucune CVE ne correspond à ces filtres.</li>
        )}
      </ol>
    </div>
  );
}
