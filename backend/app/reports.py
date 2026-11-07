"""F4 — Rapport unifié (JSON / Markdown / HTML / PDF). HTML autonome, style papier/encre."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from app.models import Finding, Scan

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_LABEL = {
    "critical": "CRITIQUE", "high": "ÉLEVÉE", "medium": "MOYENNE", "low": "BASSE", "info": "INFO",
}
_VERDICT_LABEL = {"confirme": "CONFIRMÉ", "incertain": "INCERTAIN", "faux_positif": "FAUX POSITIF"}


def _counts(findings: list[Finding]) -> dict[str, int]:
    out = dict.fromkeys(_SEV_ORDER, 0)
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def _security_score(findings: list[Finding]) -> tuple[int, str]:
    """Note de sécurité 0–100 (A→F) — ne compte QUE les findings confirmés par la couche IA."""
    weights = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
    score = 100
    for f in findings:
        if f.verdict != "confirme":
            continue
        score -= weights.get(f.severity, 0)
    score = max(0, score)
    letter = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return score, letter


def build_report_dict(scan: Scan, findings: list[Finding]) -> dict:
    score, letter = _security_score(findings)
    return {
        "meta": {
            "target": scan.target,
            "mode": scan.mode,
            "authorization_ref": scan.authorization_ref,
            "actor": scan.actor,
            "status": scan.status,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "notes": scan.notes,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "summary": {
            "total": len(findings),
            "by_severity": _counts(findings),
            "confirmed": sum(1 for f in findings if f.verdict == "confirme"),
            "uncertain": sum(1 for f in findings if f.verdict == "incertain"),
            "false_positive": sum(1 for f in findings if f.verdict == "faux_positif"),
            "security_score": score,
            "rating": letter,
        },
        "findings": [
            {
                "id": f.id, "source": f.source, "title": f.title, "severity": f.severity,
                "cve": f.cve, "verdict": f.verdict,
                "verdict_confidence": f.verdict_confidence,
                "rationale": f.rationale, "validator": f.validator,
                "evidence_url": f.evidence_url,
                "evidence_request": f.evidence_request,
                "evidence_response": f.evidence_response,
            }
            for f in sorted(findings, key=lambda x: _SEV_ORDER.index(x.severity))
        ],
    }


def build_json(scan: Scan, findings: list[Finding]) -> str:
    return json.dumps(build_report_dict(scan, findings), indent=2, ensure_ascii=False)


def build_markdown(scan: Scan, findings: list[Finding]) -> str:
    summary = build_report_dict(scan, findings)["summary"]
    lines = [
        f"# Rapport de diagnostic — {scan.target}",
        "",
        f"- Mode : `{scan.mode}`  ",
        f"- Autorisation : `{scan.authorization_ref}`  ",
        f"- Statut : `{scan.status}`  ",
        f"- Total : **{summary['total']}** findings — "
        f"{summary['confirmed']} confirmés / {summary['uncertain']} incertains / {summary['false_positive']} faux positifs",
        f"- Note de sécurité : **{summary.get('security_score', '—')}/100 ({summary.get('rating', '—')})** — findings confirmés (critique −25, haute −10, moyenne −4, basse −1)",
        "",
        "## Findings",
        "",
        "| # | Sévérité | Verdict | Titre | Source | CVE |",
        "|---|----------|---------|-------|--------|-----|",
    ]
    for i, f in enumerate(sorted(findings, key=lambda x: _SEV_ORDER.index(x.severity)), 1):
        lines.append(
            f"| {i} | {_SEV_LABEL.get(f.severity, f.severity)} | {_VERDICT_LABEL.get(f.verdict, f.verdict)} "
            f"| {f.title.replace('|', '/')} | {f.source} | {f.cve or '—'} |"
        )
    if scan.notes:
        lines += ["", "## Notes orchestrateur", "", scan.notes]
    return "\n".join(lines)


def _esc(value: str | None) -> str:
    return html.escape((value or "").replace("→", "->").replace("≥", ">=").replace("—", "-"))


def build_html(scan: Scan, findings: list[Finding]) -> str:
    ordered = sorted(findings, key=lambda x: _SEV_ORDER.index(x.severity))
    summary = build_report_dict(scan, findings)["summary"]
    rows = "".join(
        f"""<tr class="sev-{f.severity}">
  <td>{_esc(_SEV_LABEL.get(f.severity, f.severity))}</td>
  <td><span class="stamp stamp-{_esc(f.verdict)}">{_esc(_VERDICT_LABEL.get(f.verdict, f.verdict))}</span></td>
  <td>{_esc(f.title)}<br><small>{_esc(f.evidence_url)}</small></td>
  <td>{_esc(f.source)}</td>
  <td>{_esc(f.cve or "—")}</td>
</tr>"""
        for f in ordered
    )
    sev_chips = " · ".join(
        f"<span class='chip chip-{s}'>{_SEV_LABEL[s]} {summary['by_severity'][s]}</span>"
        for s in _SEV_ORDER if summary["by_severity"][s]
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport — {_esc(scan.target)}</title>
<style>
  @page {{ size: A4; margin: 18mm; }}
  body {{ font-family: Georgia, serif; background: #FAF7F2; color: #1C1B1A; font-size: 12px; line-height: 1.5; }}
  h1 {{ font-size: 26px; letter-spacing: -0.02em; margin: 0 0 4px; }}
  .meta {{ font-family: Consolas, monospace; font-size: 11px; color: #57544F; border-bottom: 1px solid #1C1B1A; padding-bottom: 10px; margin-bottom: 16px; }}
  .chips {{ margin: 10px 0 18px; }}
  .chip {{ font-family: Consolas, monospace; font-size: 10px; padding: 3px 10px; border: 1px solid #1C1B1A; border-radius: 999px; margin-right: 6px; }}
  .chip-critical, .chip-high {{ border-color: #B3261E; color: #B3261E; }}
  .chip-medium {{ border-color: #B26A00; color: #B26A00; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; }}
  th {{ text-align: left; font-family: Consolas, monospace; font-size: 10px; text-transform: uppercase; letter-spacing: .08em; border-bottom: 2px solid #1C1B1A; padding: 6px 8px; }}
  td {{ padding: 6px 8px; border-bottom: 1px solid #E4E0D8; vertical-align: top; }}
  .stamp {{ font-family: Consolas, monospace; font-size: 9px; letter-spacing: .1em; padding: 2px 8px; border: 1.5px solid currentColor; border-radius: 3px; white-space: nowrap; }}
  .stamp-confirme {{ color: #2E5E1E; }}
  .stamp-incertain {{ color: #B26A00; }}
  .stamp-faux_positif {{ color: #57544F; }}
  .accent {{ color: #E4572E; }}
  .rating-box {{ display: flex; align-items: center; gap: 16px; margin: 10px 0 18px; padding: 12px 16px; border: 2px solid #1C1B1A; border-radius: 6px; }}
  .rating-letter {{ font-family: Georgia, serif; font-size: 56px; font-weight: 900; width: 72px; height: 72px; line-height: 72px; text-align: center; border: 3px solid #1C1B1A; border-radius: 999px; }}
  .rating-score {{ font-family: Georgia, serif; font-size: 30px; font-weight: 900; margin: 0; letter-spacing: -0.02em; }}
  .rating-of {{ font-size: 15px; color: #57544F; margin-left: 4px; }}
  .rating-cap {{ font-family: Consolas, monospace; font-size: 9px; color: #57544F; margin: 4px 0 0; letter-spacing: .04em; }}
  footer {{ margin-top: 24px; font-family: Consolas, monospace; font-size: 9px; color: #8A867E; border-top: 1px solid #E4E0D8; padding-top: 8px; }}
</style>
</head>
<body>
  <h1>Diagnostic de sécurité — <span class="accent">{_esc(scan.target)}</span></h1>
  <div class="meta">autorisation: {_esc(scan.authorization_ref)} · mode: {_esc(scan.mode)} · statut: {_esc(scan.status)} · actor: {_esc(scan.actor)}</div>
  <div class="chips">{sev_chips}</div>
  <p>{summary['total']} findings bruts — <strong>{summary['confirmed']} confirmés</strong>, {summary['uncertain']} incertains, {summary['false_positive']} faux positifs.</p>
  <div class="rating-box">
    <div class="rating-letter">{summary.get('rating', '—')}</div>
    <div>
      <p class="rating-score">{summary.get('security_score', '—')}<span class="rating-of">/100</span></p>
      <p class="rating-cap">Note de sécurité — findings confirmés (A: 90+ | B: 75+ | C: 60+ | D: 40+ | sinon F)</p>
    </div>
  </div>
  <table>
    <thead><tr><th>Sévérité</th><th>Verdict IA</th><th>Finding</th><th>Scanner</th><th>CVE</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <footer>Généré par AEGIS — Plateforme de diagnostic de sécurité web · {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")} · Traçabilité : scan #{scan.id}</footer>
</body>
</html>"""


def build_pdf(scan: Scan, findings: list[Finding]) -> bytes:
    html_doc = build_html(scan, findings)
    try:
        from xhtml2pdf import pisa
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("xhtml2pdf non installé — pip install xhtml2pdf") from exc

    import io

    buffer = io.BytesIO()
    result = pisa.CreatePDF(html_doc, dest=buffer)
    if result.err:
        raise RuntimeError(f"Échec génération PDF (code {result.err}).")
    return buffer.getvalue()
