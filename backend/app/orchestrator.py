"""Orchestrateur — lance les plugins en parallèle (threads), normalise, déduplique,
persiste, puis annote les findings via la couche IA. Aucun plugin n'a le pouvoir de
faire échouer les autres."""
from __future__ import annotations

import asyncio
import hashlib
import time
from concurrent.futures import ThreadPoolExecutor

from sqlmodel import Session, select

from app.ai.synthesizer import synthesize
from app.ai.validator import Verdict, get_validator
from app.audit import log_audit
from app.config import get_settings
from app.db import engine
from app.models import Finding, Scan, utcnow
from app.plugins.base import SEVERITIES, PluginResult, ScannerPlugin, normalize_severity
from app.plugins.zap import ZapPlugin
from app.plugins.nuclei import NucleiPlugin
from app.plugins.wafw00f import Wafw00fPlugin
from app.plugins.passive import PassivePlugin
from app.plugins.nikto import NiktoPlugin
from app.scope import ScopeError, validate_target

_ALL_PLUGINS: list[ScannerPlugin] = [PassivePlugin(), ZapPlugin(), NucleiPlugin(), Wafw00fPlugin(), NiktoPlugin()]


def available_plugins() -> list[dict]:
    out: list[dict] = []
    for plugin in _ALL_PLUGINS:
        ok, reason = plugin.is_available()
        out.append({"name": plugin.name, "available": ok, "reason": reason})
    return out


def _dedup_key(source_title: str, cve: str | None, evidence_url: str) -> str:
    base = f"{source_title.strip().lower()}|{(cve or '').lower()}|{evidence_url.split('?')[0].lower()}"
    return hashlib.sha1(base.encode("utf-8")).hexdigest()[:24]


def _run_plugin(plugin: ScannerPlugin, target: str, mode: str) -> PluginResult:
    try:
        return plugin.run(target, mode)
    except Exception as exc:  # noqa: BLE001 — un plugin ne casse jamais la chaîne
        return PluginResult(plugin.name, "error", detail=str(exc)[:2000])


async def _run_all(plugins: list[ScannerPlugin], target: str, mode: str) -> list[PluginResult]:
    loop = asyncio.get_running_loop()
    timeout = get_settings().scan_timeout_seconds
    with ThreadPoolExecutor(max_workers=max(1, len(plugins))) as pool:
        tasks = [loop.run_in_executor(pool, _run_plugin, p, target, mode) for p in plugins]

        async def guard(coro, name: str) -> PluginResult:
            try:
                return await asyncio.wait_for(coro, timeout=timeout + 30)
            except asyncio.TimeoutError:
                return PluginResult(name, "timeout", detail=f"Plugin {name} interrompu (global timeout).")

        return await asyncio.gather(*[guard(t, p.name) for p, t in zip(plugins, tasks)])


def run_scan(scan_id: int) -> None:
    """Exécuté dans une BackgroundTask FastAPI — ouvre sa propre session."""
    start = time.monotonic()
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            return

        # Double vérification du périmètre côté serveur (jamais confiance au seul client)
        try:
            validate_target(scan.target, get_settings().scope_file)
        except ScopeError as exc:
            scan.status = "failed"
            scan.notes = f"Refusé : {exc}"
            scan.finished_at = utcnow()
            session.add(scan)
            log_audit(session, actor=scan.actor, action="scan_rejected", target=scan.target,
                      authorization_ref=scan.authorization_ref, details=str(exc))
            session.commit()
            return

        scan.status = "running"
        scan.started_at = utcnow()
        session.add(scan)
        log_audit(session, actor=scan.actor, action="scan_started", target=scan.target,
                  authorization_ref=scan.authorization_ref, details=f"mode={scan.mode}")
        session.commit()

        requested = [p.strip().lower() for p in (scan.plugins_requested or "").split(",") if p.strip()]
        plugins: list[ScannerPlugin] = []
        skipped: list[str] = []
        for plugin in _ALL_PLUGINS:
            if requested and plugin.name not in requested:
                skipped.append(f"{plugin.name} (non demandé)")
                continue
            ok, reason = plugin.is_available()
            if ok:
                plugins.append(plugin)
            else:
                skipped.append(f"{plugin.name} ({reason})")

        results = asyncio.run(_run_all(plugins, scan.target, scan.mode))

        # Normalisation + déduplication
        seen: set[str] = set()
        validator = get_validator()
        created = 0
        for result in results:
            for raw in result.findings:
                title = raw.title.strip()[:500]
                severity = normalize_severity(raw.severity)
                if severity not in SEVERITIES:
                    severity = "info"
                key = _dedup_key(title, raw.cve, raw.evidence_url)
                if key in seen:
                    continue
                seen.add(key)
                raw.source = result.name
                try:
                    verdict = validator.validate(raw)
                except Exception as exc:  # noqa: BLE001 — un échec de validation ne tue jamais le scan
                    verdict = Verdict("incertain", 0.5,
                                      f"Échec validateur ({exc}) — finding conservé, triage manuel requis.",
                                      "error")
                session.add(
                    Finding(
                        scan_id=scan_id,
                        source=result.name,
                        title=title,
                        severity=severity,
                        cve=raw.cve,
                        evidence_request=raw.evidence_request[:4000],
                        evidence_response=raw.evidence_response[:4000],
                        evidence_url=raw.evidence_url[:1000],
                        dedup_key=key,
                        verdict=verdict.verdict,
                        verdict_confidence=verdict.confidence,
                        rationale=verdict.rationale,
                        validator=verdict.validator,
                    )
                )
                created += 1
        session.commit()

        # Statut global : completed si tous les plugins OK, sinon partial
        failed = [r for r in results if r.status != "ok"]
        scan.status = "completed" if not failed else "partial"
        notes = [r.detail for r in results if r.detail]
        notes += [f"ignoré : {s}" for s in skipped]
        scan.notes = " | ".join(notes)[:4000]
        scan.finished_at = utcnow()
        session.add(scan)
        log_audit(
            session, actor=scan.actor, action="scan_finished", target=scan.target,
            authorization_ref=scan.authorization_ref,
            details=f"status={scan.status} findings={created} durée={time.monotonic()-start:.1f}s",
        )
        session.commit()

        # Synthèse (best effort — ne casse pas le scan si le LLM est down)
        findings = list(session.exec(select(Finding).where(Finding.scan_id == scan_id)))
        summary = synthesize(scan, findings)
        if summary:
            scan.notes = (scan.notes + f" | SYNTHÈSE: {summary}")[:4000]
            session.add(scan)
            session.commit()
