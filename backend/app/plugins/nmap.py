"""Nmap — reconnaissance ports/services (complément ECLIPSE). Binaire local."""
from __future__ import annotations

import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from app.config import get_settings
from app.plugins.base import FindingRaw, PluginResult, ScannerPlugin, which


class NmapPlugin(ScannerPlugin):
    name = "nmap"

    def is_available(self) -> tuple[bool, str]:
        if which("nmap") is None:
            return False, "Binaire `nmap` introuvable (https://nmap.org)."
        return True, ""

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        start = time.monotonic()
        host = urlparse(target).hostname or target
        ports = "--top-ports 100" if mode != "full" else "-p-"
        with tempfile.TemporaryDirectory(prefix="nmap-") as tmp:
            out = Path(tmp) / "nmap.xml"
            cmd = ["nmap", "-sV", "-T4", "-oX", str(out), *ports.split(), host]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=min(600, settings.scan_timeout_seconds), check=False)
            except subprocess.TimeoutExpired:
                return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start)
            findings = self._parse_xml(out) if out.exists() else []
        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"Nmap — {len(findings)} ports ouverts/identifiés.")

    @staticmethod
    def _parse_xml(out: Path) -> list[FindingRaw]:
        findings: list[FindingRaw] = []
        try:
            root = ET.parse(out).getroot()
        except ET.ParseError:
            return findings
        for port in root.iter("port"):
            state = (port.find("state").attrib if port.find("state") is not None else {}).get("state", "")
            if state != "open":
                continue
            proto, pid = port.get("protocol", "tcp"), port.get("portid", "?")
            service = port.find("service")
            svc = (service.get("name", "unknown") if service is not None else "unknown")
            product = (service.get("product", "") if service is not None else "")
            version = (service.get("version", "") if service is not None else "")
            severity = "high" if pid in {"21", "23", "3389"} else "info"  # telnet/ftp/rdp : à signaler
            findings.append(
                FindingRaw(
                    title=f"Port {pid}/{proto} ouvert — {svc}",
                    severity=severity,
                    evidence_response=f"{product} {version}".strip() or svc,
                    evidence_url=f"port://{pid}",
                )
            )
        return findings
