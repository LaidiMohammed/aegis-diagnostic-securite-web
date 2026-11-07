"use client";

import { demoFindings, demoScan, demoStats, type DemoFinding } from "@/lib/demo-data";
import SeverityChip from "@/components/SeverityChip";
import Stamp from "@/components/Stamp";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;
const sorted = [...demoFindings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));

function download(name: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function toJson() {
  return JSON.stringify(
    { meta: demoScan, summary: demoStats, findings: demoFindings },
    null,
    2
  );
}

function toMarkdown() {
  const lines = [
    `# Rapport de diagnostic — ${demoScan.target}`,
    "",
    `- Mode : \`${demoScan.mode}\`  `,
    `- Autorisation : \`${demoScan.authorization_ref}\`  `,
    `- Statut : \`${demoScan.status}\`  `,
    `- Total : **${demoStats.total}** findings — ${demoStats.byVerdict.confirme} confirmés / ${demoStats.byVerdict.incertain} incertains / ${demoStats.byVerdict.faux_positif} faux positifs`,
    "",
    "## Findings",
    "",
    "| # | Sévérité | Verdict | Titre | Source |",
    "|---|----------|---------|-------|--------|",
    ...sorted.map(
      (f, i) =>
        `| ${i + 1} | ${f.severity.toUpperCase()} | ${f.verdict.replace("_", " ").toUpperCase()} | ${f.title.replaceAll("|", "/")} | ${f.source} |`
    ),
  ];
  return lines.join("\n");
}

function toHtml() {
  const rows = sorted
    .map(
      (f: DemoFinding) => `<tr><td>${f.severity.toUpperCase()}</td><td>${f.verdict.toUpperCase()}</td><td>${f.title}</td><td>${f.source}</td></tr>`
    )
    .join("");
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Rapport — ${demoScan.target}</title></head>
<body style="font-family:Georgia,serif;background:#FAF7F2;color:#1C1B1A;padding:32px">
<h1>Diagnostic — ${demoScan.target}</h1>
<p>Autorisation : ${demoScan.authorization_ref} · Mode : ${demoScan.mode} · Statut : ${demoScan.status}</p>
<p><strong>${demoStats.total} findings</strong> — ${demoStats.byVerdict.confirme} confirmés / ${demoStats.byVerdict.incertain} incertains / ${demoStats.byVerdict.faux_positif} faux positifs</p>
<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;width:100%"><thead><tr><th>Sévérité</th><th>Verdict</th><th>Finding</th><th>Scanner</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

export default function RapportPage() {
  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1100px]">
      <div className="border-b border-line pb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint">05 · Rapport unifié</p>
          <h1 className="mt-2 font-display text-[40px] md:text-[48px] font-black tracking-tight leading-[1.0]">
            Le dossier prêt pour le jury.
          </h1>
        </div>
        <p className="font-mono text-[10px] text-faint">scan #{demoScan.id} · {demoScan.created_at.slice(0, 10)}</p>
      </div>

      {/* Métadonnées */}
      <div className="mt-5 grid sm:grid-cols-4 gap-px bg-line border border-line rounded-sm overflow-hidden">
        {[
          ["Cible", demoScan.target],
          ["Autorisation", demoScan.authorization_ref],
          ["Mode", demoScan.mode],
          ["Durée", demoScan.duration],
        ].map(([k, v]) => (
          <div key={k} className="bg-surface px-4 py-3">
            <p className="font-mono text-[9px] uppercase tracking-[0.18em] text-faint">{k}</p>
            <p className="mt-1 font-mono text-[12px] text-ink break-all">{v}</p>
          </div>
        ))}
      </div>

      {/* Résumé chiffres */}
      <div className="mt-6 flex flex-wrap items-center gap-x-8 gap-y-2 border border-line rounded-sm bg-surface px-5 py-4">
        <p className="font-mono text-[13px]"><strong>{demoStats.total}</strong> findings</p>
        <p className="font-mono text-[13px] text-olive"><strong>{demoStats.byVerdict.confirme}</strong> confirmés par IA</p>
        <p className="font-mono text-[13px] text-amber"><strong>{demoStats.byVerdict.incertain}</strong> incertains</p>
        <p className="font-mono text-[13px] text-faint"><strong>{demoStats.byVerdict.faux_positif}</strong> faux positifs écartés</p>
      </div>

      {/* Findings confirmés en tête du rapport */}
      <section className="mt-6" aria-labelledby="rap-conf">
        <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
          <h2 id="rap-conf" className="font-display text-[20px] font-bold tracking-tight">Findings confirmés — priorité</h2>
          <span className="font-mono text-[10px] text-faint">{demoStats.byVerdict.confirme} / {demoStats.total}</span>
        </div>
        <ul className="divide-y divide-line">
          {sorted.filter((f) => f.verdict === "confirme").map((f) => (
            <li key={f.id} className="py-3 flex items-baseline gap-4">
              <SeverityChip severity={f.severity} />
              <p className="text-[13px] text-ink leading-snug">{f.title}</p>
            </li>
          ))}
        </ul>
      </section>

      {/* Exports */}
      <div className="no-print mt-8 border border-line-strong rounded-sm p-5 bg-sand/40">
        <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">Exporter le dossier</p>
        <div className="mt-3 flex flex-wrap gap-2">
          <button onClick={() => download(`rapport-scan-${demoScan.id}.json`, toJson(), "application/json")}
            className="bg-[#e4572e] text-[#12100e] font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-accent-deep transition-colors min-h-11">
            Télécharger JSON
          </button>
          <button onClick={() => download(`rapport-scan-${demoScan.id}.md`, toMarkdown(), "text/markdown;charset=utf-8")}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Télécharger Markdown
          </button>
          <button onClick={() => download(`rapport-scan-${demoScan.id}.html`, toHtml(), "text/html;charset=utf-8")}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Télécharger HTML
          </button>
          <button onClick={() => window.print()}
            className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11">
            Imprimer / PDF navigateur
          </button>
        </div>
        <p className="mt-3 font-mono text-[10px] text-faint leading-relaxed">
          PDF serveur : <span className="text-ink">GET /api/scan/{demoScan.id}/report?format=pdf</span> (backend requis —
          xhtml2pdf). Le PDF mémoire du PFE sera produit depuis le Markdown généré ici.
        </p>
      </div>

      <p className="mt-4 font-mono text-[9px] text-faint">
        Tampons : <Stamp verdict="confirme" /> = preuve vérifiable · <Stamp verdict="incertain" /> = triage manuel requis ·{" "}
        <Stamp verdict="faux_positif" /> = écarté par la couche IA.
      </p>
    </div>
  );
}
