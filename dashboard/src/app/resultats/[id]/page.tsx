"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { demoFindings, type DemoFinding } from "@/lib/demo-data";
import { getLiveReport } from "@/lib/live";
import SeverityChip from "@/components/SeverityChip";
import Stamp from "@/components/Stamp";

export default function FindingDetail() {
  return (
    <Suspense fallback={<div className="px-6 md:px-10 pt-16 font-mono text-[12px] text-faint">Chargement du finding…</div>}>
      <FindingDetailInner />
    </Suspense>
  );
}

function FindingDetailInner() {
  const params = useParams<{ id: string }>();
  const [finding, setFinding] = useState<DemoFinding | null | undefined>(undefined);
  const [source, setSource] = useState<"live" | "demo" | "loading">("loading");

  useEffect(() => {
    let alive = true;
    getLiveReport().then((report) => {
      if (!alive) return;
      const dataset = report?.findings ?? demoFindings;
      setSource(report ? "live" : "demo");
      setFinding(dataset.find((f) => f.id === Number(params.id)) ?? null);
    });
    return () => {
      alive = false;
    };
  }, [params.id]);

  if (finding === undefined) {
    return <div className="px-6 md:px-10 pt-16 font-mono text-[12px] text-faint">Chargement du finding…</div>;
  }

  if (finding === null) {
    return (
      <div className="px-6 md:px-10 pt-16 max-w-lg">
        <p className="font-display text-[28px] font-black">Finding introuvable.</p>
        <p className="mt-2 text-[13px] text-muted">
          {source === "live" ? "Ce scan n'a pas ce finding — il a peut-être été dédupliqué d'un autre." : "L'identifiant ne correspond à aucun finding de démo."}
        </p>
        <Link href="/resultats" className="inline-block mt-4 font-mono text-[11px] text-accent-deep underline underline-offset-4">
          ← Retour aux résultats
        </Link>
      </div>
    );
  }

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[1100px]">
      <div className="flex items-center justify-between gap-4">
        <Link href="/resultats" className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint hover:text-ink">
          ← Résultats
        </Link>
        <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">
          source: {source}
        </span>
      </div>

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

      {/* Verdict IA */}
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

      {/* Preuves */}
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
