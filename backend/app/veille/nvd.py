"""Veille CVE — API NVD 2.0 (services.nvd.nist.gov). Sans clé : 5 req/30s (ok pour 1 run/jour).

Pipeline : fetch des CVE modifiées sur la fenêtre → upsert en base → marquage des
CVE couvertes par un template Nuclei local (nuclei-templates/CVE-*.yaml).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

import httpx
from sqlmodel import Session, select

from app.audit import log_audit
from app.config import get_settings
from app.models import CVEEntry

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {}) or {}
            score = data.get("baseScore")
            sev = (data.get("baseSeverity") or arr[0].get("baseSeverity") or "UNKNOWN").upper()
            try:
                score = float(score) if score is not None else None
            except (TypeError, ValueError):
                score = None
            return score, sev
    return None, "UNKNOWN"


def _cwes(weaknesses: list) -> str:
    cwes: set[str] = set()
    for w in weaknesses or []:
        for desc in w.get("description", []) or []:
            value = str(desc.get("value", ""))
            if value.upper().startswith("CWE-"):
                cwes.add(value.upper())
    return ",".join(sorted(cwes))


def _cpes(configurations: list) -> str:
    cpes: set[str] = set()
    for conf in configurations or []:
        for node in conf.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = str(match.get("criteria", ""))
                if criteria:
                    cpes.add(criteria)
    return ",".join(sorted(cpes))[:4000]


def _local_template_cves() -> set[str]:
    settings = get_settings()
    root = settings.nuclei_templates_path
    if not root or not root.exists():
        return set()
    found: set[str] = set()
    pattern = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    for path in root.rglob("*.yaml"):
        m = pattern.search(path.name)
        if m:
            found.add(m.group(0).upper())
    return found


def fetch_recent_cves(session: Session, *, days: int = 7, actor: str = "veille-job",
                      max_pages: int = 5) -> dict:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    from datetime import timedelta
    import time as _time

    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    known_templates = _local_template_cves()
    inserted = updated = total_fetched = 0

    for page in range(max_pages):
        params = {
            "lastModStartDate": _iso_z(now - timedelta(days=days)),
            "lastModEndDate": _iso_z(now),
            "startIndex": page * 2000,
            "resultsPerPage": 2000,
        }
        response = httpx.get(NVD_URL, params=params, headers=headers, timeout=60)
        response.raise_for_status()
        payload = response.json()
        total_results = payload.get("totalResults", 0)

        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", {}) or {}
            cve_id = str(cve.get("id", "")).upper()
            if not cve_id.startswith("CVE-"):
                continue

            descriptions = cve.get("descriptions", []) or []
            description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                               (descriptions[0].get("value", "") if descriptions else ""))
            cvss, severity = _cvss(cve.get("metrics", {}) or {})

            severity_norm = severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "UNKNOWN"
            template_available = cve_id in known_templates

            existing = session.exec(select(CVEEntry).where(CVEEntry.cve_id == cve_id)).first()
            if existing:
                existing.cvss, existing.severity = cvss, severity_norm
                existing.description = description[:2000]
                existing.published = str(cve.get("published", ""))
                existing.modified = str(cve.get("lastModified", ""))
                existing.cwes = _cwes(cve.get("weaknesses", []) or [])
                existing.cpes = _cpes(cve.get("configurations", []) or [])
                existing.template_available = template_available
                session.add(existing)
                updated += 1
            else:
                session.add(CVEEntry(
                    cve_id=cve_id, cvss=cvss, severity=severity_norm,
                    description=description[:2000],
                    published=str(cve.get("published", "")),
                    modified=str(cve.get("lastModified", "")),
                    cwes=_cwes(cve.get("weaknesses", []) or []),
                    cpes=_cpes(cve.get("configurations", []) or []),
                    template_available=template_available,
                ))
                inserted += 1
            total_fetched += 1

        session.commit()
        if (page + 1) * 2000 >= total_results:
            break
        if not settings.nvd_api_key:
            _time.sleep(6.5)  # respecter la limite 5 req / 30 s sans clé

    log_audit(session, actor=actor, action="cve_refresh", target="nvd.nist.gov",
              details=f"inserted={inserted} updated={updated} fetched={total_fetched} window_days={days}")
    return {"inserted": inserted, "updated": updated, "fetched": total_fetched}
