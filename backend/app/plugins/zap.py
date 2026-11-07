"""OWASP ZAP — DAST principal. Deux modes d'exécution :

  DOCKER (si disponible) : image ghcr.io/zaproxy/zaproxy:stable via `docker run`
  NATIF  (fallback)       : JDK + zap-2.17.0.jar local (tools/zap/ZAP_2.17.0/) — même rapport JSON

 baseline : spider AJAX + règles passives/actives ciblées (≤ ~10 min)
 full     : scan actif complet (long — hors démo)
"""
from __future__ import annotations

import json
import os
import shutil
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
    which,
)

_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
_NATIVE_ENV = "ZAP_HOME"  # ex: C:\Users\pc\tools\zap\ZAP_2.17.0
_NATIVE_CANDIDATES = [Path(r"C:\Users\pc\tools\zap\ZAP_2.17.0")]
_JAVA_KNOWN = [
    Path(r"C:\Users\pc\AppData\Local\Programs\Microsoft\jdk-17.0.10.7-hotspot\bin\java.exe"),
    Path(r"C:\Program Files\Microsoft\jdk-17.0.10.7-hotspot\bin\java.exe"),
    Path(r"C:\Program Files\Java\jdk-17\bin\java.exe"),
    Path(r"C:\Program Files\Java\jdk-17.0.10\bin\java.exe"),
]


class ZapPlugin(ScannerPlugin):
    name = "zap"

    # ------------------------------------------------------------ natif
    def _native_zap(self) -> Path | None:
        """Localise le jar ZAP natif + un JDK 17. Chemins connus uniquement (pas de scan disque)."""
        env = os.environ.get(_NATIVE_ENV)
        candidates = ([Path(env)] if env else []) + _NATIVE_CANDIDATES
        for root in candidates:
            jar = root / "zap-2.17.0.jar"
            if jar.exists():
                return jar
        return None

    def _java(self) -> str:
        j = which("java")
        if j:
            return j
        for known in _JAVA_KNOWN:
            if known.exists():
                return str(known)
        return "java"

    def is_available(self) -> tuple[bool, str]:
        if docker_available():
            try:
                proc = subprocess.run(["docker", "image", "inspect", _IMAGE], capture_output=True, timeout=20)
                if proc.returncode == 0:
                    return True, ""
            except Exception:  # noqa: BLE001
                pass
        if self._native_zap() is not None:
            return True, ""
        return False, "ZAP indisponible (Docker ou ZAP Core natif + JDK requis)."

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        settings = get_settings()
        jar = self._native_zap()
        if docker_available() and self._docker_image_ok():
            if jar:
                return self._run_native(target, mode, jar, settings)
            return self._run_docker(target, mode, settings)
        if jar:
            return self._run_native(target, mode, jar, settings)
        raise RuntimeError("ZAP indisponible : ni Docker ni natif.")

    def _docker_image_ok(self) -> bool:
        try:
            proc = subprocess.run(["docker", "image", "inspect", _IMAGE], capture_output=True, timeout=20)
            return proc.returncode == 0
        except Exception:  # noqa: BLE001
            return False

    def _run_docker(self, target: str, mode: str, settings) -> PluginResult:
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
                "-I",
            ]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=settings.max_zap_minutes * 60, check=False)
            except subprocess.TimeoutExpired:
                return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start,
                                    detail=f"ZAP interrompu après {settings.max_zap_minutes} min.")

            report = Path(tmp) / "zap.json"
            if not report.exists():
                return PluginResult(self.name, "error", duration_s=time.monotonic() - start,
                                    detail="ZAP (docker) n'a pas produit zap.json.")
            findings = self._parse(report.read_text(encoding="utf-8", errors="replace"))

        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"ZAP {mode} (docker) — {len(findings)} alertes brutes.")

    def _run_native(self, target: str, mode: str, jar: Path, settings) -> PluginResult:
        start = time.monotonic()
        zap_home = jar.parent
        work_dir = jar.parent / "wrk-home"
        work_dir.mkdir(parents=True, exist_ok=True)
        report = Path(tempfile.gettempdir()) / f"aegis-zap-{int(start * 1000)}.json"

        cmd = [
            self._java(), "-jar", str(jar),
            "-cmd", "-dir", str(work_dir),
            "-silent",
            "-quickurl", target,
            "-quickout", str(report),
        ]
        if mode == "full":
            cmd.append("-quickprogress")
        else:
            # baseline = quick scan ZAP (spider + règles ciblées), même sortie JSON
            cmd.append("-quickprogress")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.max_zap_minutes * 60, check=False)
        except subprocess.TimeoutExpired:
            report.unlink(missing_ok=True)
            return PluginResult(self.name, "timeout", duration_s=time.monotonic() - start,
                                detail=f"ZAP natif interrompu après {settings.max_zap_minutes} min.")

        if not report.exists():
            return PluginResult(self.name, "error", duration_s=time.monotonic() - start,
                                detail=f"ZAP natif : pas de rapport. stderr: {proc.stderr.strip()[:300]}")
        findings = self._parse(report.read_text(encoding="utf-8", errors="replace"))
        report.unlink(missing_ok=True)
        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"ZAP {mode} (natif) — {len(findings)} alertes brutes.")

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
