"""Contrat commun à tous les scanners — un scanner = un plugin, sans État global.

Cycle de vie : is_available() → run(target, mode) → normalize(raw) → findings unifiés.
Toute exception levée par un plugin est capturée par l'orchestrateur : les autres continuent.
"""
from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


def normalize_severity(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    aliases = {
        "critical": "critical", "crit": "critical", "c": "critical",
        "high": "high", "h": "high", "major": "high",
        "medium": "medium", "med": "medium", "moderate": "medium", "m": "medium",
        "low": "low", "minor": "low", "l": "low",
        "info": "info", "informational": "info", "information": "info", "note": "info", "unknown": "info",
        "3": "high", "2": "medium", "1": "low", "4": "critical", "0": "info",
    }
    return aliases.get(value, "info")


@dataclass
class FindingRaw:
    title: str
    severity: str = "info"
    source: str = ""
    evidence_request: str = ""
    evidence_response: str = ""
    evidence_url: str = ""
    cve: str | None = None
    extra: dict = field(default_factory=dict)


@dataclass
class PluginResult:
    name: str
    status: str  # ok | unavailable | error | timeout
    findings: list[FindingRaw] = field(default_factory=list)
    duration_s: float = 0.0
    detail: str = ""


def which(binary: str) -> str | None:
    """PATH + venv Scripts/bin + dossiers d'install courants Windows (nmap, etc.)."""
    found = shutil.which(binary)
    if found:
        return found

    import os
    import sys
    from pathlib import Path

    scripts = Path(sys.executable).parent
    candidates: list[Path] = [scripts / binary, scripts / f"{binary}.exe"]
    for envvar in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        root = os.environ.get(envvar)
        if root:
            base = Path(root)
            candidates += [base / binary / f"{binary}.exe", base / "Nmap" / f"{binary}.exe"]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def docker_available() -> bool:
    if which("docker") is None:
        return False
    try:
        proc = subprocess.run(["docker", "info"], capture_output=True, timeout=15)
        return proc.returncode == 0
    except Exception:
        return False


def host_for_container(url: str) -> str:
    """localhost/127.0.0.1 ne désignent rien depuis un conteneur → host.docker.internal."""
    return url.replace("://localhost", "://host.docker.internal").replace(
        "://127.0.0.1", "://host.docker.internal"
    )


class ScannerPlugin(ABC):
    name: str = "plugin"

    @abstractmethod
    def is_available(self) -> tuple[bool, str]:
        """(disponible?, raison si non). Ne lève jamais d'exception."""

    @abstractmethod
    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        """Exécute le scan. Peut lever une exception (capturée par l'orchestrateur)."""
