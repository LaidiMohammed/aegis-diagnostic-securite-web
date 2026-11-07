"""Moteur DB — création des tables + sessions."""
from __future__ import annotations

from collections.abc import Generator

from sqlmodel import SQLModel, Session, create_engine

from app.config import get_settings

settings = get_settings()
_connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, echo=False, connect_args=_connect_args)


def init_db() -> None:
    # Importe les modèles pour les enregistrer dans SQLModel.metadata
    from app import models  # noqa: F401

    SQLModel.metadata.create_all(engine)


def get_session() -> Generator[Session, None, None]:
    with Session(engine) as session:
        yield session
