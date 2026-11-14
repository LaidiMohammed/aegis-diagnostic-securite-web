"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { downloadServerPdf, shareReportLink } from "@/lib/live";

const API = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ?? "";
const DEFAULT_SCOPE = [
  "localhost",
  "127.0.0.1",
  "host.docker.internal",
  "juice-shop",
  "bendella-school.vercel.app",
  // GitHub Pages — 13 sites personnels (LaidiMohammed)
  "laidimohammed.github.io",
  // Vercel — compte LaidiMohammed (vérifiés 200 OK)
  "atlas-iota-lovat-83.vercel.app",
  "suparalph.vercel.app",
  "academic-communication-platform.vercel.app",
  "ulys-immo-demo.vercel.app",
];
const PLUGINS = [
  { id: "passive", label: "Passif", hint: "lecture seule · trace minimale (défaut)" },
  { id: "wafw00f", label: "wafw00f", hint: "trace modérée — 12 sondes, payloads de test" },
  { id: "nuclei", label: "Nuclei", hint: "trace élevée — templates CVE" },
  { id: "zap", label: "OWASP ZAP", hint: "trace élevée — Docker requis" },
  { id: "nikto", label: "Nikto", hint: "trace élevée — requêtes en masse" },
];

function hostOf(raw: string): string | null {
  const withScheme = raw.includes("://") ? raw : `http://${raw}`;
  try {
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function scopeCheck(raw: string, entries: string[]): { ok: boolean; message: string } {
  const host = hostOf(raw);
  if (!host) return { ok: false, message: "URL illisible" };
  const withScheme = raw.includes("://") ? raw : `http://${raw}`;
  const protocol = new URL(withScheme).protocol;
  if (!["http:", "https:"].includes(protocol)) return { ok: false, message: `Schéma refusé : ${protocol}` };
  const allowed = entries.some((e) => {
    if (e.startsWith("*.")) return host === e.slice(2) || host.endsWith("." + e.slice(2));
    return host === e;
  });
  return allowed
    ? { ok: true, message: `Périmètre OK — ${host} autorisé` }
    : { ok: false, message: `Hors périmètre — « ${host} » n'est pas dans scope.txt` };
}

export default function NouveauScanPage() {
  const [target, setTarget] = useState("http://localhost:3000");
  const [ref, setRef] = useState("AUTH-JS-2026-001");
  const [mode, setMode] = useState<"baseline" | "full">("baseline");
  const [selected, setSelected] = useState<string[]>(["passive"]);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [scanState, setScanState] = useState<{
    id: number;
    status: string;
    summary?: { total: number; confirmed: number; uncertain: number; false_positive: number };
  } | null>(null);
  const [pdfState, setPdfState] = useState<"idle" | "busy" | "failed">("idle");
  const [shareState, setShareState] = useState<"idle" | "shared" | "copied" | "failed">("idle");

  // Périmètre dynamique : backend si disponible, sinon défauts + ajouts locaux (démo)
  const [entries, setEntries] = useState<string[]>(DEFAULT_SCOPE);
  const [certify, setCertify] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [addMsg, setAddMsg] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    try {
      const local: string[] = JSON.parse(window.localStorage.getItem("aegis.extraScope") ?? "[]");
      setEntries((cur) => [...new Set([...cur, ...local])]);
    } catch {
      /* ignore */
    }
    if (API) {
      fetch(`${API}/api/scope`)
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
        .then((d) => mounted && Array.isArray(d.entries) && setEntries(d.entries))
        .catch(() => {
          /* backend injoignable — on garde les défauts */
        });
    }
    return () => {
      mounted = false;
    };
  }, []);

  // Suivi du scan lancé : poll jusqu'à completed/partial/failed
  useEffect(() => {
    if (!scanState || scanState.status === "completed" || scanState.status === "partial" || scanState.status === "failed") {
      return;
    }
    let alive = true;
    const timer = setInterval(async () => {
      try {
        const r = await fetch(`${API}/api/scan/${scanState.id}`, { cache: "no-store" });
        if (!r.ok || !alive) return;
        const body = await r.json();
        setScanState((cur) => (cur && cur.id === scanState.id
          ? { id: cur.id, status: body.scan?.status ?? cur.status, summary: body.summary }
          : cur));
      } catch {
        /* backend injoignable — on retentera */
      }
    }, 2000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [scanState?.id, scanState?.status]);

  async function onPdf() {
    if (!scanState) return;
    setPdfState("busy");
    const ok = await downloadServerPdf(scanState.id);
    setPdfState(ok ? "idle" : "failed");
  }

  async function onShare() {
    if (!scanState) return;
    const result = await shareReportLink(scanState.id);
    setShareState(result);
    window.setTimeout(() => setShareState("idle"), 2500);
  }

  const scope = useMemo(() => scopeCheck(target, entries), [target, entries]);
  const host = hostOf(target);
  const canSubmit = scope.ok && ref.trim().length >= 3 && !busy;

  async function addScope() {
    if (!host) return;
    setAddBusy(true);
    setAddMsg(null);
    const payload = { host, authorization_ref: ref.trim(), actor: "ui" };
    try {
      if (API) {
        const r = await fetch(`${API}/api/scope/add`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = await r.json().catch(() => ({}));
        if (!r.ok) {
          setAddMsg(`Refusé : ${(body as { detail?: string }).detail ?? r.status}`);
        } else {
          setEntries((body as { entries: string[] }).entries);
          setAddMsg("Ajouté au périmètre — action auditée côté serveur.");
        }
      } else {
        const local: string[] = JSON.parse(window.localStorage.getItem("aegis.extraScope") ?? "[]");
        window.localStorage.setItem("aegis.extraScope", JSON.stringify([...new Set([...local, host])]));
        setEntries((cur) => [...new Set([...cur, host])]);
        setAddMsg("Ajouté au périmètre (démo locale — en production, l'ajout passe par le backend audité).");
      }
      setCertify(false);
      setTouched(true);
    } catch {
      setAddMsg("Backend injoignable — réessaie ou ajoute la ligne dans scope.txt.");
    } finally {
      setAddBusy(false);
    }
  }

  async function submit() {
    setTouched(true);
    if (!canSubmit) return;
    const payload = {
      target: target.includes("://") ? target : `http://${target}`,
      authorization_ref: ref.trim(),
      mode,
      plugins: selected,
    };
    setBusy(true);
    setResult(null);
    try {
      if (!API) {
        setResult(
          `MODE DÉMO — aucune requête envoyée (NEXT_PUBLIC_API_URL vide).\n\nPayload qui serait POST /api/scan :\n${JSON.stringify(payload, null, 2)}`
        );
      } else {
        const resp = await fetch(`${API}/api/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = await resp.json().catch(() => ({} as Record<string, unknown>));
        setResult(`HTTP ${resp.status}\n${JSON.stringify(body, null, 2)}`);
        const scanId = (body as { scan_id?: number }).scan_id;
        if (resp.ok && typeof scanId === "number") {
          setScanState({ id: scanId, status: "pending" });
        }
      }
    } catch (err) {
      setResult(`Échec de l'appel backend :\n${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="px-6 md:px-10 pt-8 pb-16 max-w-[880px]">
      <p className="font-mono text-[10px] uppercase tracking-[0.22em] text-faint border-b border-line pb-5">
        02 · Nouveau scan
      </p>
      <h1 className="mt-4 font-display text-[40px] md:text-[52px] font-black tracking-tight leading-[1.0]">
        Soumettre une cible autorisée<span className="text-accent">.</span>
      </h1>
      <p className="mt-3 text-[13px] text-muted max-w-[70ch]">
        Le backend revérifie le périmètre (scope.txt) avant tout lancement — ce formulaire ne fait que pré-valider.
        Référence d'autorisation écrite obligatoire : chaque action est journalisée (qui, quand, quoi, pourquoi).
      </p>

      <form className="mt-7 space-y-6" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        {/* Cible */}
        <div>
          <label htmlFor="cible" className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">
            Cible (http/https)
          </label>
          <input
            id="cible"
            value={target}
            onChange={(e) => { setTarget(e.target.value); setTouched(true); setResult(null); setAddMsg(null); }}
            className={`mt-1.5 w-full border rounded-sm bg-surface px-3 py-3 font-mono text-[13px] outline-none ${
              touched && !scope.ok ? "border-danger" : "border-line focus:border-line-strong"
            }`}
            placeholder="http://localhost:3000"
            autoComplete="off"
            spellCheck={false}
          />
          {touched && (
            <p className={`mt-1 font-mono text-[10px] ${scope.ok ? "text-olive" : "text-danger"}`} role="status">
              {scope.ok ? "✓ " : "✗ "}{scope.message}
            </p>
          )}

          {/* Ajout au périmètre — certifié + audité, jamais implicite */}
          {touched && !scope.ok && host && (
            <div className="mt-3 border border-danger/40 rounded-sm bg-danger/5 p-4">
              <p className="text-[12.5px] font-bold text-ink">Ajouter « {host} » au périmètre ?</p>
              <p className="mt-1 text-[11.5px] leading-snug text-muted">
                Réservé aux domaines dont tu es propriétaire ou pour lesquels tu détiens l'autorisation écrite.
                L'ajout est journalisé côté serveur (qui, quand, quelle référence).
              </p>
              <label className="mt-3 flex items-start gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={certify}
                  onChange={(e) => setCertify(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-[#e4572e]"
                />
                <span className="text-[12px] leading-snug text-ink">
                  Je certifie être autorisé(e) à tester <span className="font-mono">{host}</span> (propriétaire ou autorisation écrite).
                </span>
              </label>
              <button
                type="button"
                disabled={!certify || ref.trim().length < 3 || addBusy}
                onClick={addScope}
                className={`mt-3 bg-[#e4572e] text-[#12100e] text-[12px] font-bold rounded-sm px-4 py-2.5 hover:bg-accent-deep transition-colors min-h-11 ${!certify || ref.trim().length < 3 ? "opacity-40 cursor-not-allowed" : ""}`}
              >
                {addBusy ? "Ajout…" : "Ajouter au périmètre"}
              </button>
              {addMsg && <p className="mt-2 font-mono text-[10px] text-muted" role="status">{addMsg}</p>}
            </div>
          )}
        </div>

        {/* Autorisation */}
        <div>
          <label htmlFor="ref" className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">
            Référence d'autorisation écrite
          </label>
          <input
            id="ref"
            value={ref}
            onChange={(e) => setRef(e.target.value)}
            className="mt-1.5 w-full border border-line rounded-sm bg-surface px-3 py-3 font-mono text-[13px] outline-none focus:border-line-strong"
            placeholder="ex. AUTH-JS-2026-001"
            autoComplete="off"
          />
          <p className="mt-1 font-mono text-[9px] text-faint">
            Périmètre actuel ({entries.length}) : {entries.slice(0, 6).join(" · ")}{entries.length > 6 ? " …" : ""}
          </p>
        </div>

        {/* Mode */}
        <fieldset>
          <legend className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">Mode</legend>
          <div className="mt-1.5 grid sm:grid-cols-2 gap-2">
            {([
              { v: "baseline", label: "Baseline", hint: "ZAP spider + règles ciblées + Nuclei critical/high · ≤ 15 min" },
              { v: "full", label: "Full", hint: "ZAP active scan complet — long, pour soutenance hors-démo" },
            ] as const).map((m) => (
              <label
                key={m.v}
                className={`border rounded-sm p-3 cursor-pointer transition-colors ${
                  mode === m.v ? "border-line-strong bg-sand/50" : "border-line bg-surface hover:bg-sand/30"
                }`}
              >
                <input type="radio" name="mode" className="sr-only" checked={mode === m.v} onChange={() => setMode(m.v)} />
                <p className="text-[13px] font-bold">{m.label}</p>
                <p className="mt-1 text-[11px] text-muted leading-snug">{m.hint}</p>
              </label>
            ))}
          </div>
        </fieldset>

        {/* Plugins */}
        <fieldset>
          <legend className="font-mono text-[9px] uppercase tracking-[0.2em] text-faint">Plugins</legend>
          <div className="mt-1.5 flex flex-wrap gap-2">
            {PLUGINS.map((p) => {
              const on = selected.includes(p.id);
              return (
                <button
                  key={p.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => setSelected((cur) => (on ? cur.filter((x) => x !== p.id) : [...cur, p.id]))}
                  className={`border rounded-sm px-3 py-2 text-left transition-colors min-h-11 ${
                    on ? "border-transparent bg-[#ece9de] text-[#12100e]" : "border-line bg-surface hover:bg-sand/40"
                  }`}
                  title={p.hint}
                >
                  <span className="block text-[12px] font-bold">{p.label}</span>
                  <span className={`block font-mono text-[9px] ${on ? "text-[#12100e]/70" : "text-faint"}`}>{p.hint}</span>
                </button>
              );
            })}
          </div>
        </fieldset>

        {/* Soumission */}
        <div className="flex items-center gap-4 border-t border-line pt-5">
          <button
            type="submit"
            disabled={!canSubmit}
            className={`bg-[#e4572e] text-[#12100e] font-bold text-[13px] rounded-sm px-6 py-3 hover:bg-accent-deep transition-colors min-h-11 ${!canSubmit ? "opacity-40 cursor-not-allowed" : ""}`}
          >
            {busy ? "Envoi…" : "Lancer le scan"}
          </button>
          <p className="font-mono text-[9px] text-faint max-w-52 leading-relaxed">
            {API ? `Backend branché : ${API}` : "Mode démo (aucune clé backend) — l'appel est simulé."}
          </p>
        </div>

        {/* État du scan + PDF / partage dès la fin */}
        {scanState && (
          <div className="border border-line rounded-sm bg-surface p-5" role="status">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">
                  Scan #{scanState.id} ·{" "}
                  {scanState.status === "completed"
                    ? "Terminé"
                    : scanState.status === "partial"
                    ? "Partiel (certains plugins KO)"
                    : scanState.status === "failed"
                    ? "Échoué"
                    : "En cours…"}
                </p>
                {scanState.summary && (
                  <p className="mt-1.5 font-mono text-[12px] text-ink">
                    <strong>{scanState.summary.total}</strong> findings —{" "}
                    <span className="text-olive">{scanState.summary.confirmed} confirmés</span> ·{" "}
                    <span className="text-amber">{scanState.summary.uncertain} incertains</span> ·{" "}
                    <span className="text-faint">{scanState.summary.false_positive} faux positifs</span>
                  </p>
                )}
              </div>
              {(scanState.status === "completed" || scanState.status === "partial") && (
                <div className="flex flex-wrap gap-2">
                  <Link
                    href="/resultats"
                    className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11 flex items-center"
                  >
                    Voir les résultats
                  </Link>
                  <Link
                    href="/rapport"
                    className="border border-line-strong text-ink font-bold text-[12px] rounded-sm px-4 py-3 hover:bg-sand transition-colors min-h-11 flex items-center"
                  >
                    Aperçu rapport
                  </Link>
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
              )}
            </div>
            {pdfState === "failed" && (
              <p className="mt-2 font-mono text-[10px] text-danger">Échec du téléchargement PDF — backend injoignable ou xhtml2pdf indisponible.</p>
            )}
          </div>
        )}

        {result && (
          <details className="border border-line rounded-sm">
            <summary className="cursor-pointer px-4 py-3 font-mono text-[10px] uppercase tracking-[0.2em] text-faint hover:text-ink">
              Réponse brute du serveur
            </summary>
            <pre className="evidence text-[11px] max-h-64 overflow-auto border-t border-line rounded-none rounded-b-sm">{result}</pre>
          </details>
        )}
      </form>
    </div>
  );
}
