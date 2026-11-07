"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { demoFindings, demoCves, demoStats, demoScan, type DemoFinding, type Severity } from "@/lib/demo-data";
import { getLiveReport, type LiveReport } from "@/lib/live";
import SeverityChip from "@/components/SeverityChip";

const SEV_BAR: { key: Severity; label: string; cls: string }[] = [
  { key: "critical", label: "Critique", cls: "bg-danger" },
  { key: "high", label: "Élevée", cls: "bg-accent" },
  { key: "medium", label: "Moyenne", cls: "bg-amber" },
  { key: "low", label: "Basse", cls: "bg-faint" },
  { key: "info", label: "Info", cls: "bg-line-strong/30" },
];

interface OverviewView {
  source: "live" | "demo";
  target: string;
  authorizationRef: string;
  mode: string;
  duration: string;
  total: number;
  bySeverity: Record<Severity, number>;
  confirmed: number;
  uncertain: number;
  falsePositive: number;
  findings: DemoFinding[];
}

function fromLive(r: LiveReport): OverviewView {
  const start = r.createdAt ? Date.parse(r.createdAt) : NaN;
  const end = r.finishedAt ? Date.parse(r.finishedAt) : NaN;
  let duration = "—";
  if (!Number.isNaN(start) && !Number.isNaN(end)) {
    const s = Math.round((end - start) / 1000);
    duration = s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
  }
  return {
    source: "live",
    target: r.target,
    authorizationRef: r.authorizationRef,
    mode: r.mode,
    duration,
    total: r.total,
    bySeverity: r.bySeverity,
    confirmed: r.confirmed,
    uncertain: r.uncertain,
    falsePositive: r.falsePositive,
    findings: r.findings,
  };
}

function fromDemo(): OverviewView {
  return {
    source: "demo",
    target: demoScan.target,
    authorizationRef: demoScan.authorization_ref,
    mode: demoScan.mode,
    duration: demoScan.duration,
    total: demoStats.total,
    bySeverity: demoStats.bySeverity,
    confirmed: demoStats.byVerdict.confirme,
    uncertain: demoStats.byVerdict.incertain,
    falsePositive: demoStats.byVerdict.faux_positif,
    findings: demoFindings,
  };
}

export default function Home() {
  const [view, setView] = useState<OverviewView>(fromDemo());
  const [scanning, setScanning] = useState(false);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function tick() {
      const r = await getLiveReport();
      if (!alive) return;
      if (r) {
        setView(fromLive(r));
        setScanning(r.status === "pending" || r.status === "running");
        if (r.status === "pending" || r.status === "running") timer = setTimeout(tick, 2500);
      }
    }
    tick();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
  }, []);

  const maxSev = useMemo(() => Math.max(1, ...Object.values(view.bySeverity)), [view.bySeverity]);

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1220px]">
      {/* Eyebrow */}
      <div className="flex items-center justify-between gap-4 border-b border-line pb-5">
        <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint">
          Diagnostic web continu · apprentissage par veille NVD
        </p>
        <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted border border-line rounded-sm px-2 py-1 bg-surface">
          {view.source === "live" ? "LIVE — données réelles du backend" : "Mode démo — Juice Shop pré-enregistré"}
        </p>
      </div>

      {/* Hero éditorial, aligné à gauche */}
      <h1 className="mt-8 font-display font-black tracking-[-0.03em] leading-[0.98] text-ink text-[52px] sm:text-[68px] xl:text-[84px] max-w-[13ch]">
        Chaque finding mérite une preuve<span className="text-accent">.</span>
      </h1>
      <p className="mt-6 max-w-[62ch] text-[16px] leading-relaxed text-muted">
        AEGIS orchestre <strong className="text-ink">Passive</strong>, <strong className="text-ink">OWASP ZAP</strong>, <strong className="text-ink">Nuclei</strong>,{" "}
        <strong className="text-ink">wafw00f</strong> — en parallèle, déduplique, puis une couche IA annote chaque signe :{" "}
        <span className="font-mono text-[13px]">CONFIRMÉ</span> /{" "}
        <span className="font-mono text-[13px]">INCERTAIN</span> /{" "}
        <span className="font-mono text-[13px]">FAUX POSITIF</span>. La veille interroge l&apos;API NVD chaque jour.
      </p>

      <div className="mt-7 flex flex-wrap items-center gap-4">
        <Link
          href="/nouveau-scan"
          className="inline-flex items-center gap-2 bg-[#e4572e] text-[#12100e] text-[13px] font-bold tracking-tight rounded-sm px-6 py-3 hover:bg-accent-deep transition-colors min-h-11"
        >
          Lancer un scan
          <span aria-hidden>→</span>
        </Link>
        <Link
          href="/rapport"
          className="text-[13px] font-semibold text-ink underline decoration-accent decoration-2 underline-offset-4 hover:text-accent-deep transition-colors"
        >
          Voir le rapport du dernier scan
        </Link>
      </div>

      {/* Panneau console sur œuvre réseau — signature visuelle */}
      <div className="ops-backdrop mt-8 rounded-sm border border-line-strong px-5 py-5 md:px-7 md:py-6">
        <p className="font-mono text-[9px] uppercase tracking-[0.24em] text-paper/45">
          Console — {view.source === "live" ? view.target : "Juice Shop"}
        </p>
        <pre className="evidence evidence--bare mt-3 text-paper/90 text-[11.5px]">
          <span className="text-faint">$</span> POST /api/scan{" "}
          {`{ target:${view.target}, ref:${view.authorizationRef} }`} →{" "}
          <span className="hl">{scanning ? "running…" : "202 Accepted"}</span>
          {"\n"}
          passive <span className="hl">ok</span> (6 requêtes, lecture seule) · wafw00f <span className="hl">ok</span> · zap sauté si Docker absent
          {"\n"}
          nmap <span className="hl">retiré</span> — traces évitées · IA <span className="hl">{view.total}/{view.total}</span> annotés →{" "}
          <span className="hl">{view.confirmed} confirmés · {view.uncertain} incertains · {view.falsePositive} faux positifs</span>
        </pre>
      </div>

      {/* Corps : contenu principal + rail dernier scan */}
      <div className="mt-10 grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-8">
          {/* Bandeau de stats */}
          <div className="grid grid-cols-2 sm:grid-cols-4 border border-line rounded-sm bg-surface divide-x divide-y sm:divide-y-0 divide-line">
            {[
              { n: view.total, label: "findings bruts" },
              { n: view.confirmed, label: "confirmés (IA)" },
              { n: view.falsePositive, label: "faux positifs écartés" },
              { n: view.duration, label: "durée du scan" },
            ].map((s) => (
              <div key={s.label} className="px-4 py-4">
                <p className="font-mono text-[26px] leading-none font-semibold text-ink">{s.n}</p>
                <p className="mt-1.5 text-[10px] uppercase tracking-[0.14em] text-faint leading-snug">
                  {s.label}
                </p>
              </div>
            ))}
          </div>

          {/* Couverture orchestrateur */}
          <section aria-labelledby="couverture">
            <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
              <h2 id="couverture" className="font-display text-[22px] font-bold tracking-tight">
                Couverture orchestrateur
              </h2>
              <p className="font-mono text-[10px] text-faint">5 plugins · 6 outils</p>
            </div>
            <ul className="divide-y divide-line">
              {[
                { name: "Passive (par défaut)", role: "Lecture seule — headers/TLS/cookies/CORS", status: "ok", detail: "~6 requêtes navigateur · aucune charge d'attaque · trace minimale" },
                { name: "OWASP ZAP", role: "DAST — baseline active (~8 min)", status: "ok", detail: "61 règles ciblées · Spider AJAX · trace élevée — opt-in uniquement" },
                { name: "Nuclei", role: "CVE & misconfig via templates", status: "ok", detail: "templates synchronisés par la veille NVD · trace élevée — opt-in" },
                { name: "wafw00f", role: "Détection WAF", status: "ok", detail: "12 sondes + payloads de test · trace modérée — opt-in" },
                { name: "JWT analyzer", role: "alg=none · confusion HS/RS · secrets faibles", status: "ok", detail: "PyJWT · dictionnaire faible intégré · 100% local, zéro réseau" },
              ].map((p) => (
                <li key={p.name} className="py-3 flex items-start gap-4">
                  <span className="mt-1.5 h-2 w-2 rounded-full bg-olive shrink-0" aria-hidden />
                  <div className="min-w-0">
                    <p className="text-[13.5px] font-bold tracking-tight text-ink">
                      {p.name} <span className="font-normal text-muted">— {p.role}</span>
                    </p>
                    <p className="mt-0.5 font-mono text-[10.5px] text-faint leading-relaxed">{p.detail}</p>
                  </div>
                </li>
              ))}
            </ul>
            <p className="mt-2 font-mono text-[10px] text-faint">
              Un plugin absent = statut « unavailable » dans le rapport, les autres continuent (résilience).
            </p>
          </section>

          {/* Veille NVD — aperçu */}
          <section aria-labelledby="veille">
            <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
              <h2 id="veille" className="font-display text-[22px] font-bold tracking-tight">
                Veille NVD — aperçu
              </h2>
              <Link href="/veille" className="font-mono text-[10px] text-accent-deep hover:underline underline-offset-4">
                tout le flux →
              </Link>
            </div>
            <ul className="divide-y divide-line">
              {demoCves.slice(0, 4).map((c) => (
                <li key={c.cve_id} className="py-2.5 flex items-baseline gap-4">
                  <span className="font-mono text-[11px] font-semibold text-ink w-40 shrink-0">{c.cve_id}</span>
                  <span className="font-mono text-[10px] text-danger w-8 shrink-0">{c.cvss?.toFixed(1)}</span>
                  <span className="text-[12px] text-muted leading-snug line-clamp-1">{c.description}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>

        {/* Rail — dernier scan */}
        <aside className="lg:col-span-5">
          <div className="border border-line rounded-sm bg-surface sticky top-6">
            <div className="flex items-center justify-between border-b border-line px-5 py-3">
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">
                {view.source === "live" ? "Dernier scan — LIVE" : "Dernier scan — démo"}
              </p>
              <span className="stamp stamp-confirme">Terminé</span>
            </div>
            <div className="px-5 py-4">
              <p className="font-mono text-[13px] text-ink break-all">{view.target}</p>
              <p className="mt-1 font-mono text-[10px] text-faint">
                réf {view.authorizationRef} · mode {view.mode}
              </p>

              {/* Barres criticité */}
              <div className="mt-5 space-y-1.5" aria-label="Répartition par criticité">
                {SEV_BAR.map(({ key, label, cls }) => {
                  const count = view.bySeverity[key];
                  return (
                    <div key={key} className="flex items-center gap-3">
                      <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted w-14">
                        {label}
                      </span>
                      <div className="flex-1 h-[14px] bg-sand rounded-sm overflow-hidden">
                        <div
                          className={`h-full ${cls}`}
                          style={{ width: `${(count / maxSev) * 100}%` }}
                          role="img"
                          aria-label={`${label}: ${count}`}
                        />
                      </div>
                      <span className="font-mono text-[10px] text-ink w-6 text-right">{count}</span>
                    </div>
                  );
                })}
              </div>

              {/* Verdicts */}
              <div className="mt-5 flex flex-wrap gap-2 border-t border-line pt-4">
                <span className="stamp stamp-confirme">{view.confirmed} confirmés</span>
                <span className="stamp stamp-incertain">{view.uncertain} incertains</span>
                <span className="stamp stamp-faux_positif">{view.falsePositive} faux positifs</span>
              </div>

              <div className="mt-4 border-t border-line pt-4">
                {view.findings.slice(0, 3).map((f) => (
                  <Link
                    key={f.id}
                    href={`/resultats/${f.id}`}
                    className="flex items-baseline gap-3 py-1.5 group"
                  >
                    <SeverityChip severity={f.severity} />
                    <span className="text-[12px] text-muted group-hover:text-ink transition-colors line-clamp-1">
                      {f.title}
                    </span>
                  </Link>
                ))}
                <Link
                  href="/resultats"
                  className="inline-block mt-2 font-mono text-[10px] text-accent-deep hover:underline underline-offset-4"
                >
                  voir les findings →
                </Link>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
