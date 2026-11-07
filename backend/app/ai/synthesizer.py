"""Synthèse narrative du rapport — template hors-ligne + LLM optionnel."""
from __future__ import annotations

from app.config import get_settings
from app.models import Finding, Scan

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _verdict_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {v: 0 for v in ("confirme", "incertain", "faux_positif")}
    for f in findings:
        counts[f.verdict if f.verdict in counts else "incertain"] += 1
    return counts


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(_SEV_ORDER, 0)
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def template_summary(scan: Scan, findings: list[Finding]) -> str:
    sev = _severity_counts(findings)
    ver = _verdict_counts(findings)
    lines = [
        f"Diagnostic de {scan.target} ({scan.mode}) — {len(findings)} findings bruts.",
        f"Par criticité : " + ", ".join(f"{s}={sev[s]}" for s in _SEV_ORDER if sev[s]) + ".",
        f"Validation IA : {ver['confirme']} confirmé(s), {ver['incertain']} incertain(s), {ver['faux_positif']} faux positif(s).",
    ]
    confirmed_crit_high = [f for f in findings if f.verdict == "confirme" and f.severity in ("critical", "high")]
    if confirmed_crit_high:
        lines.append("Priorités : " + "; ".join(f.title for f in confirmed_crit_high[:5]) + ".")
    else:
        lines.append("Aucune vulnérabilité critique/haute confirmée — triage complémentaire recommandé.")
    return "\n".join(lines)


def synthesize(scan: Scan, findings: list[Finding]) -> str:
    """Résumé exécutif ; tente le LLM, retombe sur le template hors-ligne."""
    settings = get_settings()
    if not (settings.groq_api_key or settings.gemini_api_key):
        return template_summary(scan, findings)
    # Le template reste la référence factuelle ; le LLM reformule si disponible.
    base = template_summary(scan, findings)
    try:
        import httpx

        if settings.groq_api_key:
            resp = httpx.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.groq_api_key}"},
                json={
                    "model": settings.groq_model,
                    "temperature": 0.2,
                    "messages": [{"role": "user",
                                  "content": ("Reformule en synthèse exécutive française, 5 lignes max, "
                                              f"pour un RSSI :\n{base}")}],
                },
                timeout=30,
            )
            resp.raise_for_status()
            return str(resp.json()["choices"][0]["message"]["content"]).strip()
    except Exception:  # noqa: BLE001
        return base
    return base
