"""Modèles persistants — scans, findings bruts/validés, flux NVD, audit."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(SQLModel, table=True):
    __tablename__ = "scan"

    id: int | None = Field(default=None, primary_key=True)
    target: str
    mode: str = "baseline"  # baseline | full
    authorization_ref: str  # référence de l'autorisation écrite (obligatoire)
    actor: str = "analyste"  # qui lance le scan (traçabilité)
    status: str = Field(default="pending", index=True)  # pending|running|completed|failed|partial
    plugins_requested: str = ""  # liste CSV (vide = tous les disponibles)
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    notes: str = ""  # échecs de plugins, etc.


class Finding(SQLModel, table=True):
    __tablename__ = "finding"

    id: int | None = Field(default=None, primary_key=True)
    scan_id: int = Field(foreign_key="scan.id", index=True)
    source: str  # zap | nuclei | wafw00f | nmap | nikto | jwt
    title: str
    severity: str = "info"  # critical|high|medium|low|info
    cve: str | None = None
    evidence_request: str = ""
    evidence_response: str = ""
    evidence_url: str = ""
    dedup_key: str = Field(default="", index=True)
    verdict: str = "incertain"  # confirme | incertain | faux_positif
    verdict_confidence: float | None = None
    rationale: str = ""
    validator: str = "heuristic"  # heuristic | groq | gemini


class CVEEntry(SQLModel, table=True):
    __tablename__ = "cve_entry"

    id: int | None = Field(default=None, primary_key=True)
    cve_id: str = Field(index=True, unique=True)
    cvss: float | None = None
    severity: str = "UNKNOWN"  # CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN
    description: str = ""
    published: str = ""
    modified: str = ""
    cwes: str = ""  # CSV CWE-79, CWE-89…
    cpes: str = ""  # CSV des CPE (produit:version)
    template_available: bool = False  # un template Nuclei correspond à cette CVE
    fetched_at: datetime = Field(default_factory=utcnow)


class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_log"

    id: int | None = Field(default=None, primary_key=True)
    ts: datetime = Field(default_factory=utcnow, index=True)
    actor: str
    action: str  # scan_created | scan_started | scan_finished | cve_refresh | jwt_analyze …
    target: str = ""
    authorization_ref: str = ""
    details: str = ""
