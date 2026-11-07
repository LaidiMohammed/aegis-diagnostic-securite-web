"""Nikto — audit rapide du serveur web (complémente ZAP côté recon). Binaire Perl/local."""
from __future__ import annotations

import subprocess
import time
from urllib.parse import urlparse

from app.config import get_settings
from app.plugins.base import FindingRaw, PluginResult, ScannerPlugin, which


class NiktoPlugin(ScannerPlugin):
    name = "nikto"

    def is_available(self) -> tuple[bool, str]:
        if which("nikto") is None:
            return False, "Binaire `nikto` introuvable (https://cirt.net/nikto2)."
        return True, ""

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        start = time.monotonic()
        host = urlparse(target)
        base = f"{host.scheme}://{host.hostname}" + (f":{host.port}" if host.port else "")
        try:
            proc = subprocess.run(
                ["nikto", "-h", base, "-nointeractive", "-ask", "no", "-maxtime", "180"],
                capture_output=True, text=True, timeout=min(200, settings.scan_timeout_seconds), check=False,
            )
        except subprocess.TimeoutExpired:
            return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start)

        findings: list[FindingRaw] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            # Les lignes de findings Nikto commencent par "+ "
            if not line.startswith("+ "):
                continue
            text = line[2:].strip()
            if text.lower().startswith(("target", "root", "server:")) or "host(s) tested" in text.lower():
                continue
            severity = "medium" if any(k in text.lower() for k in ("injection", "xss", "traversal", "upload")) else "info"
            findings.append(FindingRaw(title=text[:180], severity=severity, evidence_url=base,
                                       evidence_response=text))
        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"Nikto — {len(findings)} remarques.")
