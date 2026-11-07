"use client";

import { useState } from "react";

const ALLOWED = ["localhost", "127.0.0.1", "host.docker.internal", "juice-shop"];
const API = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ?? "";
const PLUGINS = [
  { id: "zap", label: "OWASP ZAP", hint: "DAST — Docker requis" },
  { id: "nuclei", label: "Nuclei", hint: "templates CVE" },
  { id: "wafw00f", label: "wafw00f", hint: "détection WAF" },
  { id: "nmap", label: "Nmap", hint: "ports & services" },
  { id: "nikto", label: "Nikto", hint: "serveur web" },
];

function scopeCheck(raw: string): { ok: boolean; message: string } {
  const withScheme = raw.includes("://") ? raw : `http://${raw}`;
  try {
    const url = new URL(withScheme);
    if (!["http:", "https:"].includes(url.protocol))
      return { ok: false, message: `Schéma refusé : ${url.protocol}` };
    const host = url.hostname.toLowerCase();
    if (!ALLOWED.includes(host))
      return { ok: false, message: `Hors périmètre — « ${host} » n'est pas dans scope.txt` };
    return { ok: true, message: `Périmètre OK — ${host} autorisé` };
  } catch {
    return { ok: false, message: "URL illisible" };
  }
}

export default function NouveauScanPage() {
  const [target, setTarget] = useState("http://localhost:3000");
  const [ref, setRef] = useState("AUTH-JS-2026-001");
  const [mode, setMode] = useState<"baseline" | "full">("baseline");
  const [selected, setSelected] = useState<string[]>(["zap", "nuclei", "wafw00f", "nmap"]);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);

  const scope = scopeCheck(target);
  const canSubmit = scope.ok && ref.trim().length >= 3 && !busy;

  async function submit() {
    setTouched(true);
    if (!canSubmit) return;
    const payload = {
      target: scope.message.startsWith("Périmètre OK") ? (target.includes("://") ? target : `http://${target}`) : target,
      authorization_ref: ref.trim(),
      mode,
      plugins: selected,
    };
    setBusy(true);
    setResult(null);
    try {
      if (!API) {
        // Mode démo : affichage du payload, aucun appel réseau
        setResult(
          `MODE DÉMO — aucune requête envoyée (NEXT_PUBLIC_API_URL vide).\n\nPayload qui serait POST /api/scan :\n${JSON.stringify(payload, null, 2)}`
        );
      } else {
        const resp = await fetch(`${API}/api/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = await resp.json().catch(() => ({}));
        setResult(`HTTP ${resp.status}\n${JSON.stringify(body, null, 2)}`);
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
            onChange={(e) => { setTarget(e.target.value); setTouched(true); setResult(null); }}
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
            className="bg-[#e4572e] text-[#12100e] font-bold text-[13px] rounded-sm px-6 py-3 hover:bg-accent-deep disabled:opacity-40 disabled:cursor-not-allowed transition-colors min-h-11"
          >
            {busy ? "Envoi…" : "Lancer le scan"}
          </button>
          <p className="font-mono text-[9px] text-faint max-w-52 leading-relaxed">
            {API ? `Backend branché : ${API}` : "Mode démo (aucune clé backend) — l'appel est simulé."}
          </p>
        </div>

        {result && (
          <pre className="evidence text-[11px] max-h-64 overflow-auto">{result}</pre>
        )}
      </form>
    </div>
  );
}
