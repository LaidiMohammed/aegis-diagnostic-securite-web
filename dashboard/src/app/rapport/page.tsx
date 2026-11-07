"use client";

import { useEffect, useState } from "react";
import { demoFindings, demoScan, demoStats, type DemoFinding, type Severity } from "@/lib/demo-data";
import { getLiveReport, downloadServerPdf, shareReportLink, backendHtmlUrl, type LiveReport } from "@/lib/live";
import SeverityChip from "@/components/SeverityChip";
import Stamp from "@/components/Stamp";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;

function toMarkdown(meta: LiveView) {
  const lines = [
    `# Rapport de diagnostic — ${meta.target}`,
    "",
    `- Mode : \`${meta.mode}\`  `,
    `- Autorisation : \`${meta.authorizationRef}\`  `,
    `- Statut : \`${meta.status}\`  `,
    `- Total : **${meta.total}** findings — ${meta.confirmed} confirmés / ${meta.uncertain} incertains / ${meta.falsePositive} faux positifs`,
    "",
    "## Findings",
    "",
    "| # | Sévérité | Verdict | Titre | Source |",
    "|---|----------|---------|-------|--------|",
    ...meta.findings.map(
      (f, i) =>
        `| ${i + 1} | ${f.severity.toUpperCase()} | ${f.verdict.replace("_", " ").toUpperCase()} | ${f.title.replaceAll("|", "/")} | ${f.source} |`
    ),
  ];
  return lines.join("\n");
}

function toJson(meta: LiveView) {
  return JSON.stringify(
    { meta, summary: { total: meta.total, by_severity: meta.bySeverity, confirmed: meta.confirmed, uncertain: meta.uncertain, false_positive: meta.falsePositive }, findings: meta.findings },
    null,
    2
  );
}

function toHtml(meta: LiveView) {
  const rows = meta.findings
    .map((f: DemoFinding) => `<tr><td>${f.severity.toUpperCase()}</td><td>${f.verdict.toUpperCase()}</td><td>${f.title}</td><td>${f.source}</td></tr>`)
    .join("");
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Rapport — ${meta.target}</title></head>
<body style="font-family:Georgia,serif;background:#FAF7F2;color:#1C1B1A;padding:32px">
<h1>Diagnostic — ${meta.target}</h1>
<p>Autorisation : ${meta.authorizationRef} · Mode : ${meta.mode} · Statut : ${meta.status}</p>
<p><strong>${meta.total} findings</strong> — ${meta.confirmed} confirmés / ${meta.uncertain} incertains / ${meta.falsePositive} faux positifs</p>
<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;width:100%"><thead><tr><th>Sévérité</th><th>Verdict</th><th>Finding</th><th>Scanner</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

interface LiveView {
  scanId: number;
  target: string;
  authorizationRef: string;
  mode: string;
  status: string;
  createdAt: string | null;
  notes: string;
  total: number;
  bySeverity: Record<string, number>;
  confirmed: number;
  uncertain: number;
  falsePositive: number;
  securityScore: number;
  rating: string;
  findings: DemoFinding[];
}

const SEV_WEIGHT: Record<Severity, number> = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };

function demoRating(findings: DemoFinding[]): { securityScore: number; rating: string } {
  const score = Math.max(0, 100 - findings.filter((f) => f.verdict === "confirme").reduce((acc, f) => acc + (SEV_WEIGHT[f.severity] ?? 0), 0));
  const rating = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { securityScore: score, rating };
}

function fromLive(r: LiveReport): LiveView {
  return {
    scanId: r.scanId,
    target: r.target,
    authorizationRef: r.authorizationRef,
    mode: r.mode,
    status: r.status,
    createdAt: r.createdAt,
    notes: r.notes,
    total: r.total,
    bySeverity: r.bySeverity,
    confirmed: r.confirmed,
    uncertain: r.uncertain,
    falsePositive: r.falsePositive,
    securityScore: r.securityScore,
    rating: r.rating,
    findings: r.findings,
  };
}

function fromDemo(): LiveView {
  const sorted = [...demoFindings].sort(
    (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)
  );
  const demo = demoRating(demoFindings);
  return {
    scanId: demoScan.id,
    target: demoScan.target,
    authorizationRef: demoScan.authorization_ref,
    mode: demoScan.mode,
    status: demoScan.status,
    createdAt: demoScan.created_at,
    notes: demoScan.notes,
    total: demoStats.total,
    bySeverity: demoStats.bySeverity,
    confirmed: demoStats.byVerdict.confirme,
    uncertain: demoStats.byVerdict.incertain,
    falsePositive: demoStats.byVerdict.faux_positif,
    securityScore: demo.securityScore,
    rating: demo.rating,
    findings: sorted,
  };
}

function download(name: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function RapportPage() {
  const [view, setView] = useState<LiveView>(fromDemo());
  const [source, setSource] = useState<"loading" | "live" | "demo">("loading");
  const [shareState, setShareState] = useState<"idle" | "shared" | "copied" | "failed">("idle");
  const [pdfState, setPdfState] = useState<"idle" | "busy" | "failed">("idle");

  async function onPdf() {
    setPdfState("busy");
    const ok = await downloadServerPdf(view.scanId);
    setPdfState(ok ? "idle" : "failed");
  }

  async function onShare() {
    const result = await shareReportLink(view.scanId);
    setShareState(result);
    window.setTimeout(() => setShareState("idle"), 2500);
  }

  useEffect(() => {
    let alive = true;
    getLiveReport().then((report) => {
      if (!alive) return;
      if (report) {
        setView(fromLive(report));
        setSource("live");
      } else {
        setSource("demo");
      }
    });
    return () => {
      alive = false;
    };
  }, []);

  const confirmed = view.findings.filter((f) => f.verdict === "confirme");

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1100px]">
      <div className="border-b border-line pb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint">
            05 · Rapport unifié{source === "live" ? ` — LIVE · scan #${view.scanId}` : source === "demo" ? " — démo embarquée" : ""}
          </p>
          <h1 className="mt-2 font-display text-[40px] md:text-[48px] font-black tracking-tight leading-[1.0]">
            Le dossier prêt pour le jury.
          </h1>
        </div>
        <p className="font-mono text-[10px] text-faint">scan #{view.scanId} · {view.createdAt?.slice(0, 10) ?? "—"}</p>
      </div>

      {/* Métadonnées */}
      <div className="mt-5 grid sm:grid-cols-4 gap-px bg-line border border-line rounded-sm overflow-hidden">
        {[
          ["Cible", view.target],
          ["Autorisation", view.authorizationRef],
          ["Mode", view.mode],
          ["Statut", view.status],
        ].map(([k, v]) => (
          <div key={k} className="bg-surface px-4 py-3">
            <p className="font-mono text-[9px] uppercase tracking-[0.18em] text-faint">{k}</p>
            <p className="mt-1 font-mono text-[12px] text-ink break-all">{v}</p>
          </div>
        ))}
      </div>

      {/* Résumé */}
      <div className="mt-6 flex flex-wrap items-center gap-x-8 gap-y-2 border border-line rounded-sm bg-surface px-5 py-4">
        <p className="font-mono text-[13px]"><strong>{view.total}</strong> findings</p>
        <p className="font-mono text-[13px] text-olive"><strong>{view.confirmed}</strong> confirmés par IA</p>
        <p className="font-mono text-[13px] text-amber"><strong>{view.uncertain}</strong> incertains</p>
        <p className="font-mono text-[13px] text-faint"><strong>{view.falsePositive}</strong> faux positifs écartés</p>
      </div>

      {/* Note de sécurité — findings confirmés uniquement */}
      {(() => {
        const r = view.rating;
        const tone = r === "A" || r === "B" ? "border-olive text-olive" : r === "C" ? "border-amber text-amber" : "border-danger text-danger";
        const label = r === "A" ? "Excellent" : r === "B" ? "Correct, durcissements mineurs" : r === "C" ? "Durcissement nécessaire" : r === "D" ? "Vulnérable" : "Critique";
        return (
          <div className="mt-4 border border-line rounded-sm bg-surface px-5 py-5 flex items-center gap-6">
            <div className={`flex h-20 w-20 md:h-24 md:w-24 shrink-0 items-center justify-center rounded-full border-4 ${tone}`} role="img" aria-label={`Note de sécurité ${r}`}>
              <span className="font-display text-[40px] md:text-[48px] font-black leading-none">{r}</span>
            </div>
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">Note de sécurité — findings confirmés uniquement</p>
              <p className="mt-1.5 font-display text-[22px] font-bold tracking-tight text-ink">{view.securityScore}<span className="text-faint text-[16px]">/100</span> · {label}</p>
              <p className="mt-1 font-mono text-[9px] text-faint">Critique −25 · Élevée −10 · Moyenne −4 · Basse −1 · Info 0</p>
            </div>
          </div>
        );
      })()}

      {/* Confirmés en tête */}
      <section className="mt-6" aria-labelledby="rap-conf">
        <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
          <h2 id="rap-conf" className="font-display text-[20px] font-bold tracking-tight">Findings confirmés — priorité</h2>
          <span className="font-mono text-[10px] text-faint">{confirmed.length} / {view.total}</span>
        </div>
        <ul className="divide-y divide-line">
          {confirmed.map((f) => (
            <li key={f.id} className="py-3 flex items-baseline gap-4">
              <SeverityChip severity={f.severity} />
              <p className="text-[13px] text-ink leading-snug">{f.title}</p>
            </li>
          ))}
          {confirmed.length === 0 && (
            <li className="py-4 text-[13px] text-muted">Aucun finding confirmé pour l&apos;instant.</li>
          )}
        </ul>
      </section>

      {/* Notes */}
      {view.notes && (
        <p className="mt-4 font-mono text-[10px] text-faint leading-relaxed border border-line rounded-sm bg-surface p-4">
          {view.notes}
        </p>
      )}

      {/* Exports */}
      <div className="no-print mt-8 border border-line-strong rounded-sm p-5 bg-sand/40">
        <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">Exporter le dossier</p>
        <div className="mt-3 flex flex-wrap gap-2">
          <button onClick={() => download(`rapport-scan-${view.scanId}.json`, toJson(view), "application/json")}
            className="bg-[#e4572e] text-[#12100e] font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-accent-deep transition-colors min-h-11">
            Télécharger JSON
          </button>
          <button onClick={() => download(`rapport-scan-${view.scanId}.md`, toMarkdown(view), "text/markdown;charset=utf-8")}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Télécharger Markdown
          </button>
          <button onClick={() => download(`rapport-scan-${view.scanId}.html`, toHtml(view), "text/html;charset=utf-8")}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Télécharger HTML
          </button>
          <button onClick={() => window.print()}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Imprimer / PDF navigateur
          </button>
        </div>
        <p className="mt-3 font-mono text-[10px] text-faint leading-relaxed">
          PDF serveur : <span className="text-ink">GET /api/scan/{view.scanId}/report?format=pdf</span> (backend requis —
          xhtml2pdf). Le PDF mémoire du PFE sera produit depuis le Markdown généré ici.
        </p>
      </div>

      <p className="mt-4 font-mono text-[9px] text-faint">
        Tampons : <Stamp verdict="confirme" /> = preuve vérifiable · <Stamp verdict="incertain" /> = triage manuel requis ·{" "}
        <Stamp verdict="faux_positif" /> = écarté par la couche IA.
      </p>

      {/* Aperçu PDF live + téléchargement / partage */}
      {source === "live" && (
        <div className="no-print mt-6 border border-line rounded-sm bg-surface p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0">
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">PDF — scan #{view.scanId}</p>
              <p className="mt-1 text-[12px] text-muted">
                Généré par le backend (xhtml2pdf) — état complet du scan + tous les findings + métadonnées d&apos;autorisation.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={onPdf}
                disabled={pdfState === "busy"}
                className={`bg-[#e4572e] text-[#12100e] font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-accent-deep transition-colors min-h-11 ${pdfState === "busy" ? "opacity-50" : ""}`}
              >
                {pdfState === "busy" ? "Génération…" : "Télécharger PDF"}
              </button>
              <button
                onClick={onShare}
                className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11"
              >
                {shareState === "copied" ? "Lien copié ✓" : shareState === "shared" ? "Partagé ✓" : shareState === "failed" ? "Échec partage" : "Partager"}
              </button>
            </div>
          </div>
          {pdfState === "failed" && (
            <p className="mt-2 font-mono text-[10px] text-danger">Échec — backend injoignable ou xhtml2pdf indisponible (voir serveur).</p>
          )}
          <iframe
            title={`Aperçu du rapport scan #${view.scanId}`}
            src={backendHtmlUrl(view.scanId)}
            className="mt-4 h-[520px] w-full rounded-sm border border-line bg-white"
          />
        </div>
      )}
    </div>
  );
}
