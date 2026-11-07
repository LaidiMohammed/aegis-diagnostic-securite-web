"""Nuclei — couverture CVE/misconfig via templates YAML. Binaire Go local, aucune CG.

Idéalement : nuclei + nuclei-templates à jour (la veille tire `git pull` quotidien).
Sortie JSONL (un objet par ligne) parsée tolérance-zéro sur la sévérité.
"""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from app.config import get_settings
from app.plugins.base import FindingRaw, PluginResult, ScannerPlugin, normalize_severity, which


class NucleiPlugin(ScannerPlugin):
    name = "nuclei"

    def is_available(self) -> tuple[bool, str]:
        if which("nuclei") is None:
            return False, "Binaire `nuclei` introuvable sur le PATH (https://github.com/projectdiscovery/nuclei)."
        return True, ""

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        start = time.monotonic()
        out_file = Path(f"nuclei-{int(start)}.jsonl")
        severities = "critical,high,medium" if mode != "full" else "critical,high,medium,low"

        cmd = [
            "nuclei", "-u", target,
            "-severity", severities,
            "-jsonl", "-silent",
            "-timeout", "10", "-rl", "50",
            "-o", str(out_file),
        ]
        templates = settings.nuclei_templates_path
        if templates and templates.exists():
            cmd += ["-t", str(templates)]

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.scan_timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start,
                                detail=f"Nuclei interrompu après {settings.scan_timeout_seconds}s.")

        findings: list[FindingRaw] = []
        if out_file.exists():
            for line in out_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    findings.append(self._parse(json.loads(line)))
                except (json.JSONDecodeError, KeyError):
                    continue
            out_file.unlink(missing_ok=True)

        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"Nuclei — {len(findings)} findings. stderr: {proc.stderr.strip()[:300]}")

    @staticmethod
    def _parse(item: dict) -> FindingRaw:
        info = item.get("info", {}) or {}
        cve = None
        classification = info.get("classification", {}) or {}
        cve_ids = classification.get("cve-id") or []
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]
        if cve_ids:
            cve = cve_ids[0].upper()

        request = str(item.get("request", ""))[:4000]
        response = str(item.get("response", ""))[:4000]
        matcher = str(item.get("matcher-name", ""))
        title = info.get("name") or item.get("template-id", "Nuclei finding")

        return FindingRaw(
            title=str(title),
            severity=normalize_severity(str(info.get("severity", "info"))),
            evidence_request=request,
            evidence_response=f"{response}\nmatcher: {matcher}".strip(),
            evidence_url=str(item.get("matched-at", "")),
            cve=cve,
            extra={"template_id": item.get("template-id")},
        )
