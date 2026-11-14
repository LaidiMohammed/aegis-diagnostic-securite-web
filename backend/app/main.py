"""API REST — POST /api/scan · GET /api/scan/{id} · GET /api/scan/{id}/results · GET /api/cve/latest"""
from __future__ import annotations

from datetime import datetime

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlmodel import Session, desc, select

from app import reports
from app.audit import log_audit
from app.config import get_settings
from app.db import get_session, init_db
from app.jwt_check import analyze_jwt
from app.models import AuditLog, CVEEntry, Finding, Scan
from app.orchestrator import available_plugins, run_scan
from app.scope import ScopeError, add_scope_entry, load_scope, remove_scope_entry, validate_target
from app.ai.synthesizer import template_summary
from app.veille.nvd import fetch_recent_cves

settings = get_settings()
app = FastAPI(title="AEGIS — Diagnostic de sécurité web", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup() -> None:
    init_db()


# ------------------------------------------------------------------- payloads
class ScanRequest(BaseModel):
    target: str = Field(min_length=4, max_length=2048)
    authorization_ref: str = Field(min_length=3, max_length=200,
                                   description="Référence de l'autorisation écrite — obligatoire")
    mode: str = Field(default="baseline", pattern="^(baseline|full)$")
    plugins: list[str] = Field(default_factory=list, description="Noms de plugins ; vide = tous disponibles")
    actor: str = Field(default="analyste", max_length=120)


class JWTRequest(BaseModel):
    token: str = Field(min_length=10, max_length=8192)


class ScopeRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    authorization_ref: str = Field(min_length=3, max_length=200)
    actor: str = Field(default="analyste", max_length=120)


# ------------------------------------------------------------------- endpoints
@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "time": datetime.now().isoformat()}


@app.get("/api/scope")
def scope_list() -> dict:
    return {"entries": load_scope(settings.scope_file)}


@app.post("/api/scope/add")
def scope_add(req: ScopeRequest, session: Session = Depends(get_session)) -> dict:
    try:
        added, entries = add_scope_entry(settings.scope_file, req.host,
                                         actor=req.actor, authorization_ref=req.authorization_ref)
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit(session, actor=req.actor, action="scope_add", target=req.host,
              authorization_ref=req.authorization_ref,
              details=f"added={added} entries={len(entries)}")
    return {"added": added, "entries": entries}


@app.post("/api/scope/remove")
def scope_remove(req: ScopeRequest, session: Session = Depends(get_session)) -> dict:
    try:
        removed, entries = remove_scope_entry(settings.scope_file, req.host)
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_audit(session, actor=req.actor, action="scope_remove", target=req.host,
              authorization_ref=req.authorization_ref,
              details=f"removed={removed} entries={len(entries)}")
    return {"removed": removed, "entries": entries}


@app.get("/api/scanners")
def scanners() -> dict:
    return {"plugins": available_plugins()}


@app.post("/api/scan", status_code=202)
def create_scan(req: ScanRequest, background: BackgroundTasks, session: Session = Depends(get_session)) -> dict:
    try:
        target = validate_target(req.target, settings.scope_file)
    except ScopeError as exc:
        log_audit(session, actor=req.actor, action="scan_rejected", target=req.target,
                  authorization_ref=req.authorization_ref, details=str(exc))
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    scan = Scan(
        target=target,
        mode=req.mode,
        authorization_ref=req.authorization_ref,
        actor=req.actor,
        plugins_requested=",".join(req.plugins),
        status="pending",
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)
    log_audit(session, actor=req.actor, action="scan_created", target=target,
              authorization_ref=req.authorization_ref, details=f"mode={req.mode} id={scan.id}")
    background.add_task(run_scan, scan.id)
    return {"scan_id": scan.id, "status": scan.status, "target": target}


@app.get("/api/scan")
def list_scans(limit: int = Query(20, le=100), session: Session = Depends(get_session)) -> dict:
    scans = list(session.exec(select(Scan).order_by(desc(Scan.created_at)).limit(limit)))
    return {"scans": [_scan_summary(s) for s in scans]}


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: int, session: Session = Depends(get_session)) -> dict:
    scan = _get_scan_or_404(scan_id, session)
    findings = list(session.exec(select(Finding).where(Finding.scan_id == scan_id)))
    return {
        "scan": _scan_summary(scan),
        "summary": reports.build_report_dict(scan, findings)["summary"],
        "notes": scan.notes,
    }


@app.get("/api/scan/{scan_id}/results")
def scan_results(scan_id: int, session: Session = Depends(get_session)) -> dict:
    scan = _get_scan_or_404(scan_id, session)
    findings = list(session.exec(select(Finding).where(Finding.scan_id == scan_id)))
    return reports.build_report_dict(scan, findings)


@app.get("/api/scan/{scan_id}/report")
def scan_report(scan_id: int, format: str = Query("json", pattern="^(json|markdown|md|html|pdf)$"),
                session: Session = Depends(get_session)):
    scan = _get_scan_or_404(scan_id, session)
    findings = list(session.exec(select(Finding).where(Finding.scan_id == scan_id)))

    if format == "json":
        return Response(reports.build_json(scan, findings), media_type="application/json")
    if format in ("markdown", "md"):
        return Response(reports.build_markdown(scan, findings), media_type="text/markdown; charset=utf-8")
    if format == "html":
        return Response(reports.build_html(scan, findings), media_type="text/html; charset=utf-8")
    # pdf
    try:
        pdf = reports.build_pdf(scan, findings)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="rapport-scan-{scan_id}.pdf"'})


@app.get("/api/scan/{scan_id}/summary")
def scan_summary(scan_id: int, session: Session = Depends(get_session)) -> dict:
    scan = _get_scan_or_404(scan_id, session)
    findings = list(session.exec(select(Finding).where(Finding.scan_id == scan_id)))
    return {"summary": template_summary(scan, findings)}


@app.get("/api/cve/latest")
def cve_latest(limit: int = Query(30, le=200), severity: str | None = None,
               session: Session = Depends(get_session)) -> dict:
    statement = select(CVEEntry).order_by(desc(CVEEntry.modified)).limit(limit)
    if severity:
        statement = select(CVEEntry).where(CVEEntry.severity == severity.upper()).order_by(
            desc(CVEEntry.modified)).limit(limit)
    entries = list(session.exec(statement))
    return {"cves": [_cve_dict(c) for c in entries], "count": len(entries)}


@app.post("/api/cve/refresh")
def cve_refresh(days: int = Query(1, ge=1, le=120), session: Session = Depends(get_session)) -> dict:
    try:
        return fetch_recent_cves(session, days=days)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"NVD injoignable : {exc}") from exc


@app.post("/api/jwt/analyze")
def jwt_analyze(req: JWTRequest, session: Session = Depends(get_session)) -> dict:
    result = analyze_jwt(req.token)
    log_audit(session, actor="ui", action="jwt_analyze", details=f"issues={len(result.get('issues', []))}")
    return result


class ManualFindingRequest(BaseModel):
    scan_id: int
    title: str = Field(min_length=4, max_length=500)
    severity: str = Field(pattern="^(critical|high|medium|low|info)$")
    verdict: str = Field(default="confirme", pattern="^(confirme|incertain|faux_positif)$")
    evidence_request: str = Field(default="", max_length=4000)
    evidence_response: str = Field(default="", max_length=4000)
    evidence_url: str = Field(default="", max_length=1000)
    rationale: str = Field(default="", max_length=2000)
    actor: str = Field(default="manuel", max_length=120)


@app.post("/api/finding/manual", status_code=201)
def add_manual_finding(req: ManualFindingRequest, session: Session = Depends(get_session)) -> dict:
    scan = session.get(Scan, req.scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan #{req.scan_id} introuvable.")
    finding = Finding(
        scan_id=req.scan_id,
        source="manuel",
        title=req.title,
        severity=req.severity,
        evidence_request=req.evidence_request,
        evidence_response=req.evidence_response,
        evidence_url=req.evidence_url,
        dedup_key=f"manual:{req.scan_id}:{req.title.lower()[:64]}",
        verdict=req.verdict,
        verdict_confidence=0.95 if req.verdict == "confirme" else 0.5,
        rationale=req.rationale,
        validator="manuel",
    )
    session.add(finding)
    log_audit(session, actor=req.actor, action="finding_manual", target=scan.target,
              authorization_ref=scan.authorization_ref, details=f"manual {req.title}")
    session.commit()
    session.refresh(finding)
    return {"finding_id": finding.id, "scan_id": req.scan_id}


@app.get("/api/audit")
def audit_trail(limit: int = Query(50, le=500), session: Session = Depends(get_session)) -> dict:
    entries = list(session.exec(select(AuditLog).order_by(desc(AuditLog.ts)).limit(limit)))
    return {"entries": [
        {"ts": e.ts.isoformat(), "actor": e.actor, "action": e.action,
         "target": e.target, "authorization_ref": e.authorization_ref, "details": e.details}
        for e in entries
    ]}


# ------------------------------------------------------------------- helpers
def _get_scan_or_404(scan_id: int, session: Session) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} introuvable.")
    return scan


def _scan_summary(scan: Scan) -> dict:
    return {
        "id": scan.id, "target": scan.target, "mode": scan.mode, "status": scan.status,
        "authorization_ref": scan.authorization_ref, "actor": scan.actor,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "plugins_requested": scan.plugins_requested,
    }


def _cve_dict(entry: CVEEntry) -> dict:
    return {
        "cve_id": entry.cve_id, "cvss": entry.cvss, "severity": entry.severity,
        "description": entry.description, "published": entry.published, "modified": entry.modified,
        "cwes": entry.cwes, "template_available": entry.template_available,
    }
