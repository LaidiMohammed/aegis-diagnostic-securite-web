"""OWASP ZAP — DAST principal. Exécution conteneurisée via Docker (aucune install locale).

 baseline : spider AJAX + règles passives/actives ciblées (≤ ~10 min, respecte le budget < 30 min)
 full     : zap-full-scan.py (actif complet — long, à n'utiliser qu'en hors-démo)
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path

from app.config import get_settings
from app.plugins.base import (
    FindingRaw,
    PluginResult,
    ScannerPlugin,
    docker_available,
    host_for_container,
    normalize_severity,
)

_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"


class ZapPlugin(ScannerPlugin):
    name = "zap"

    def is_available(self) -> tuple[bool, str]:
        if not docker_available():
            return False, "Docker indisponible (Docker Desktop requis pour ZAP)."
        try:
            proc = subprocess.run(["docker", "image", "inspect", _IMAGE], capture_output=True, timeout=20)
            if proc.returncode != 0:
                return False, f"Image {_IMAGE} non tirée (docker pull {_IMAGE})."
        except Exception as exc:  # noqa: BLE001
            return False, f"docker image inspect échoué : {exc}"
        return True, ""

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        start = time.monotonic()
        scan_script = "zap-full-scan.py" if mode == "full" else "zap-baseline.py"
        container_target = host_for_container(target)

        with tempfile.TemporaryDirectory(prefix="zap-") as tmp:
            cmd = [
                "docker", "run", "--rm",
                "-v", f"{tmp}:/zap/wrk",
                _IMAGE,
                scan_script,
                "-t", container_target,
                "-J", "zap.json",
                "-I",  # ne pas échouer sur avertissements
            ]
            try:
                subprocess.run(
                    cmd, capture_output=True, text=True, timeout=settings.max_zap_minutes * 60, check=False
                )
            except subprocess.TimeoutExpired:
                return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start,
                                    detail=f"ZAP interrompu après {settings.max_zap_minutes} min.")

            report = Path(tmp) / "zap.json"
            if not report.exists():
                return PluginResult(self.name, "error", duration_s=time.monotonic() - start,
                                    detail="ZAP n'a pas produit zap.json (cible injoignable ?).")
            findings = self._parse(report.read_text(encoding="utf-8", errors="replace"))

        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"ZAP {mode} — {len(findings)} alertes brutes.")

    @staticmethod
    def _parse(payload: str) -> list[FindingRaw]:
        findings: list[FindingRaw] = []
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return findings

        for site in data.get("site", []) or []:
            for alert in site.get("alerts", []) or []:
                instances = alert.get("instances", []) or [{}]
                inst = instances[0]
                risk = str(alert.get("riskdesc") or alert.get("riskcode") or "").split()[0]
                cwe = alert.get("cweid")
                desc = alert.get("desc", "")
                title = str(alert.get("alert") or alert.get("name") or "ZAP finding")
                request = f"{inst.get('method', 'GET')} {inst.get('uri', '')}\nparam: {inst.get('param', '')}"
                response = (inst.get("evidence") or desc or "")[:4000]
                findings.append(
                    FindingRaw(
                        title=title,
                        severity=normalize_severity(risk),
                        evidence_request=request.strip(),
                        evidence_response=response,
                        evidence_url=str(inst.get("uri", "")),
                        extra={"cwe": cwe, "instances": len(instances)},
                    )
                )
        return findings
