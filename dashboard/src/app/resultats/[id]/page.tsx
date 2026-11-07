import Link from "next/link";
import { notFound } from "next/navigation";
import { demoFindings } from "@/lib/demo-data";
import SeverityChip from "@/components/SeverityChip";
import Stamp from "@/components/Stamp";

export function generateStaticParams() {
  return demoFindings.map((f) => ({ id: String(f.id) }));
}

export default async function FindingDetail({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const finding = demoFindings.find((f) => f.id === Number(id));
  if (!finding) notFound();

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1100px]">
      <Link href="/resultats" className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint hover:text-ink">
        ← Résultats
      </Link>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <SeverityChip severity={finding.severity} />
        <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-faint">
          source: {finding.source}
        </span>
        {finding.cve && (
          <a
            className="font-mono text-[10px] text-accent-deep underline underline-offset-4"
            href={`https://nvd.nist.gov/vuln/detail/${finding.cve}`}
            target="_blank"
            rel="noreferrer"
          >
            {finding.cve} ↗
          </a>
        )}
      </div>

      <h1 className="mt-3 font-display text-[34px] md:text-[44px] font-black tracking-tight leading-[1.02] max-w-[26ch]">
        {finding.title}
      </h1>
      <p className="mt-2 font-mono text-[11px] text-muted break-all">{finding.url}</p>

      {/* Verdict IA — bloc dossier */}
      <div className="mt-6 border border-line rounded-sm bg-surface p-5 flex flex-col sm:flex-row sm:items-center gap-5">
        <div className="shrink-0">
          <Stamp verdict={finding.verdict} />
          <div className="mt-3 h-2 w-36 bg-sand rounded-full overflow-hidden" aria-hidden>
            <div
              className={finding.verdict === "confirme" ? "h-full bg-olive" : finding.verdict === "incertain" ? "h-full bg-amber" : "h-full bg-faint"}
              style={{ width: `${Math.round(finding.confidence * 100)}%` }}
            />
          </div>
          <p className="mt-1 font-mono text-[10px] text-faint">confiance {(finding.confidence * 100).toFixed(0)}%</p>
        </div>
        <div className="min-w-0 border-l border-line sm:pl-5">
          <p className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">Rationale IA</p>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink">{finding.rationale}</p>
        </div>
      </div>

      {/* Preuves requête / réponse */}
      <div className="mt-6 grid md:grid-cols-2 gap-4">
        <figure>
          <figcaption className="font-mono text-[9px] uppercase tracking-[0.2em] text-muted mb-2">
            Requête de preuve
          </figcaption>
          <pre className="evidence">{finding.request}</pre>
        </figure>
        <figure>
          <figcaption className="font-mono text-[9px] uppercase tracking-[0.2em] text-muted mb-2">
            Réponse de preuve
          </figcaption>
          <pre className="evidence">{finding.response}</pre>
        </figure>
      </div>

      <p className="mt-6 font-mono text-[10px] text-faint">
        Annoté automatiquement (validateur : heuristique hors-ligne — Groq/Gemini activables via .env).
        Aucune preuve de cette page n'a été modifiée ; le rapport complet est exportable depuis l'onglet Rapport.
      </p>
    </div>
  );
}
