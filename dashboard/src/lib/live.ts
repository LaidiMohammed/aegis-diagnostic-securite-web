// Couche d'accès live au backend AEGIS — avec repli silencieux sur les données de démo.
// NEXT_PUBLIC_API_URL vide (ou backend injoignable) → mode démo embarqué.

import type { DemoFinding, Severity, Verdict } from "@/lib/demo-data";

const API = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ?? "";
export const apiUrl = API;
export const apiEnabled = Boolean(API);

const SEVS: Severity[] = ["critical", "high", "medium", "low", "info"];
const VERDICTS: Verdict[] = ["confirme", "incertain", "faux_positif"];
const asSeverity = (v: unknown): Severity => (SEVS.includes(v as Severity) ? (v as Severity) : "info");
const asVerdict = (v: unknown): Verdict => (VERDICTS.includes(v as Verdict) ? (v as Verdict) : "incertain");

interface BackendFinding {
  id?: number;
  source?: string;
  title?: string;
  severity?: string;
  cve?: string | null;
  verdict?: string;
  verdict_confidence?: number | null;
  rationale?: string;
  evidence_url?: string;
  evidence_request?: string;
  evidence_response?: string;
}

export function toViewFinding(f: BackendFinding, index: number): DemoFinding {
  return {
    id: f.id ?? index + 1,
    source: String(f.source ?? "scanner"),
    title: String(f.title ?? "Finding"),
    severity: asSeverity(f.severity),
    cve: f.cve ?? null,
    url: String(f.evidence_url ?? ""),
    verdict: asVerdict(f.verdict),
    confidence: typeof f.verdict_confidence === "number" ? f.verdict_confidence : 0.5,
    rationale: String(f.rationale ?? ""),
    request: String(f.evidence_request ?? ""),
    response: String(f.evidence_response ?? ""),
  };
}

export interface LiveReport {
  enabled: true;
  scanId: number;
  target: string;
  authorizationRef: string;
  mode: string;
  status: string;
  createdAt: string | null;
  finishedAt: string | null;
  notes: string;
  total: number;
  bySeverity: Record<Severity, number>;
  confirmed: number;
  uncertain: number;
  falsePositive: number;
  securityScore: number;
  rating: string;
  findings: DemoFinding[];
}

interface ScanSummary {
  id: number;
  target: string;
  mode: string;
  status: string;
  authorization_ref: string;
  created_at: string | null;
  finished_at: string | null;
}

export async function getLiveReport(): Promise<LiveReport | null> {
  if (!API) return null;
  try {
    const listResp = await fetch(`${API}/api/scan`, { cache: "no-store" });
    if (!listResp.ok) return null;
    const listBody = (await listResp.json()) as { scans?: ScanSummary[] };
    const latest = (listBody.scans ?? []).find((s) => s.status === "completed" || s.status === "partial");
    if (!latest) return null;

    const reportResp = await fetch(`${API}/api/scan/${latest.id}/results`, { cache: "no-store" });
    if (!reportResp.ok) return null;
    const report = (await reportResp.json()) as {
      findings?: BackendFinding[];
      summary?: {
        total: number;
        by_severity: Record<string, number>;
        confirmed: number;
        uncertain: number;
        false_positive: number;
        security_score?: number;
        rating?: string;
      };
      meta?: { notes?: string; created_at?: string; finished_at?: string };
    };
    if (!report.findings || !report.summary) return null;

    const findings = report.findings.map((f, i) => toViewFinding(f, i));
    const bySeverity = Object.fromEntries(
      SEVS.map((s) => [s, Number(report.summary?.by_severity?.[s] ?? 0)])
    ) as Record<Severity, number>;

    return {
      enabled: true,
      scanId: latest.id,
      target: latest.target,
      authorizationRef: latest.authorization_ref,
      mode: latest.mode,
      status: latest.status,
      createdAt: report.meta?.created_at ?? latest.created_at,
      finishedAt: report.meta?.finished_at ?? latest.finished_at,
      notes: String(report.meta?.notes ?? ""),
      total: report.summary.total,
      bySeverity,
      confirmed: report.summary.confirmed,
      uncertain: report.summary.uncertain,
      falsePositive: report.summary.false_positive,
      securityScore: report.summary.security_score ?? 100,
      rating: report.summary.rating ?? "A",
      findings,
    };
  } catch {
    return null;
  }
}

export interface CveItem {
  cve_id: string;
  cvss: number;
  severity: string;
  description: string;
  published: string;
  cwes: string;
  template_available: boolean;
}

export function backendPdfUrl(scanId: number): string {
  return `${API}/api/scan/${scanId}/report?format=pdf`;
}

export function backendHtmlUrl(scanId: number): string {
  return `${API}/api/scan/${scanId}/report?format=html`;
}

/** Télécharge le PDF serveur via fetch+blob (déclenche l'enregistrement navigateur). */
export async function downloadServerPdf(scanId: number): Promise<boolean> {
  if (!API) return false;
  try {
    const resp = await fetch(backendPdfUrl(scanId), { cache: "no-store" });
    if (!resp.ok) return false;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegis-rapport-scan-${scanId}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
    return true;
  } catch {
    return false;
  }
}

/** Partage (Web Share API si dispo) ou copie du lien dans le presse-papier. */
export async function shareReportLink(scanId: number): Promise<"shared" | "copied" | "failed"> {
  const pageUrl = `${window.location.origin}/rapport`;
  const payload = {
    title: `AEGIS — Rapport scan #${scanId}`,
    text: `Rapport de diagnostic AEGIS — scan #${scanId}`,
    url: pageUrl,
  };
  try {
    if (typeof navigator !== "undefined" && "share" in navigator) {
      await navigator.share(payload);
      return "shared";
    }
  } catch {
    // utilisateur a annulé — on tente le presse-papier
  }
  try {
    await navigator.clipboard.writeText(pageUrl);
    return "copied";
  } catch {
    return "failed";
  }
}

export async function getLiveCves(limit = 40): Promise<CveItem[] | null> {
  if (!API) return null;
  try {
    const resp = await fetch(`${API}/api/cve/latest?limit=${limit}`, { cache: "no-store" });
    if (!resp.ok) return null;
    const body = (await resp.json()) as { cves?: CveItem[] };
    if (!Array.isArray(body.cves) || body.cves.length === 0) return null;
    return body.cves.map((c) => ({ ...c, cvss: typeof c.cvss === "number" ? c.cvss : 0 }));
  } catch {
    return null;
  }
}

