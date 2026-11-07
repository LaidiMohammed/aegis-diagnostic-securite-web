"""Configuration centrale — variables d'environnement (.env) avec valeurs par défaut."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_BACKEND_DIR / ".env", env_file_encoding="utf-8", extra="ignore")

    # Stockage — SQLite en dev ; Postgres (Supabase) via DATABASE_URL en soutenance
    database_url: str = f"sqlite:///{_BACKEND_DIR / 'aegis.db'}"

    # Périmètre légal — liste des cibles autorisées
    scope_file: Path = _REPO_ROOT / "scope.txt"

    # Couche IA — laissée vide = validateur heuristique hors-ligne
    llm_provider: str = "auto"  # auto | heuristic | groq | gemini
    groq_api_key: str = ""
    gemini_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    gemini_model: str = "gemini-2.0-flash"

    # Veille NVD
    nvd_api_key: str = ""  # sans clé : 5 req/30s — suffisant pour 1 run/jour
    nuclei_templates_path: Path | None = None  # ex: C:/nuclei-templates — pour mapper CVE → template

    # Comportement des scans
    scan_timeout_seconds: int = 1800  # budget global par plugin
    sqlmap_enabled: bool = False      # exploitation active : désactivé par défaut (éthique)
    max_zap_minutes: int = 10         # budget baseline ZAP

    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000,https://aegis-diagnostic-securite-web.vercel.app"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
