"""wafw00f — détection WAF (équivalent rôle 'ECLIPSE' du spec). Binaire pip local."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

from app.config import get_settings
from app.plugins.base import FindingRaw, PluginResult, ScannerPlugin, which


class Wafw00fPlugin(ScannerPlugin):
    name = "wafw00f"

    def is_available(self) -> tuple[bool, str]:
        if which("wafw00f") is None:
            return False, "Binaire `wafw00f` introuvable (pip install wafw00f)."
        return True, ""

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="wafw00f-") as tmp:
            out = Path(tmp) / "waf.json"
            try:
                subprocess.run(
                    ["wafw00f", target, "-f", "json", "-o", str(out)],
                    capture_output=True, text=True, timeout=min(120, settings.scan_timeout_seconds), check=False,
                )
            except subprocess.TimeoutExpired:
                return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start)

            findings: list[FindingRaw] = []
            if out.exists():
                raw = out.read_text(encoding="utf-8", errors="replace").strip()
                findings = self._parse(raw, target)
        return PluginResult(self.name, "ok", findings=findings,
                            duration_s=time.monotonic() - start,
                            detail="WAF analysis terminée." if findings else "Aucun WAF détecté ou sortie illisible.")

    @staticmethod
    def _parse(raw: str, target: str) -> list[FindingRaw]:
        findings: list[FindingRaw] = []
        rows = None
        try:
            rows = json.loads(raw)
        except json.JSONDecodeError:
            # tolérance : sortie texte "The site … is behind <WAF>"
            m = re.search(r"(?i)behind ([^.\-\n]+)", raw)
            if m:
                findings.append(FindingRaw(title=f"WAF détecté : {m.group(1).strip()}", severity="info",
                                           evidence_url=target, evidence_response=raw[:2000]))
            return findings

        if isinstance(rows, dict):
            rows = [rows]
        for row in rows or []:
            firewall = row.get("firewall") or row.get("firewalldetected") or "inconnu"
            blocked = str(row.get("blocked", "")).lower() == "true"
            if str(firewall).lower() in ("none", "", "unknown"):
                findings.append(FindingRaw(title="Aucun WAF détecté", severity="low",
                                           evidence_url=target,
                                           evidence_response=f"blocked={blocked} {json.dumps(row)[:1500]}"))
            else:
                findings.append(FindingRaw(title=f"WAF détecté : {firewall}", severity="info",
                                           evidence_url=target,
                                           evidence_response=json.dumps(row)[:2000]))
        return findings
