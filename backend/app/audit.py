"""Traçabilité — journal d'audit inséré en base à chaque action sensible."""
from __future__ import annotations

from app.models import AuditLog, utcnow
from sqlmodel import Session


def log_audit(
    session: Session,
    *,
    actor: str,
    action: str,
    target: str = "",
    authorization_ref: str = "",
    details: str = "",
) -> AuditLog:
    entry = AuditLog(
        ts=utcnow(),
        actor=actor,
        action=action,
        target=target,
        authorization_ref=authorization_ref,
        details=details[:4000],
    )
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry
