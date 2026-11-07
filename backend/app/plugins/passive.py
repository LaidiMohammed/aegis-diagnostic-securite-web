"""Passive — vérification en lecture seule, équivalente à une navigation normale (~6 requêtes).

Aucun payload d'attaque, aucun bruteforce, aucun scan de ports : les preuves collectées
sont celles qu'un navigateur partagerait (en-têtes, TLS, contenu public).
C'est l'outil par défaut — il ne laisse pratiquement aucune trace exploitable dans les logs.
"""
from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.plugins.base import FindingRaw, PluginResult, ScannerPlugin

_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"
)


class PassivePlugin(ScannerPlugin):
    name = "passive"

    def is_available(self) -> tuple[bool, str]:
        return True, ""  # toujours disponible — aucune dépendance externe

    def run(self, target: str, mode: str = "baseline") -> PluginResult:
        start = time.monotonic()
        parsed = urlparse(target if "://" in target else f"http://{target}")
        base = f"{parsed.scheme}://{parsed.hostname}" + (f":{parsed.port}" if parsed.port else "")
        findings: list[FindingRaw] = []

        headers_client = httpx.Client(headers={"User-Agent": _UA}, follow_redirects=True, timeout=10)
        try:
            home = headers_client.get(base + "/")
        except Exception as exc:  # noqa: BLE001
            return PluginResult(self.name, "error", duration_s=time.monotonic() - start,
                                detail=f"Cible injoignable : {exc}")

        findings += self._check_headers(home, base)
        findings += self._check_cookies(home, base)
        findings += self._check_cors(base)
        findings += self._check_robots(headers_client, base)
        findings += self._check_tls(base) if parsed.scheme == "https" else self._check_redirect(headers_client, base)

        headers_client.close()
        return PluginResult(self.name, "ok", findings=findings, duration_s=time.monotonic() - start,
                            detail=f"Passive — {len(findings)} constats (lecture seule).")

    # -------------------------------------------------------------- checks
    @staticmethod
    def _check_headers(resp: httpx.Response, base: str) -> list[FindingRaw]:
        out: list[FindingRaw] = []
        h = {k.lower(): v for k, v in resp.headers.items()}
        req_line = f"GET / HTTP/1.1\nHost: {resp.request.url.host}"

        def evidence(note: str) -> str:
            headers = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:24])
            return f"{resp.status_code} OK — {note}\n\n{headers}"[:3500]

        checks = [
            ("content-security-policy", "Content-Security-Policy manquant", "medium"),
            ("x-frame-options", "X-Frame-Options manquant (clickjacking)", "medium"),
            ("x-content-type-options", "X-Content-Type-Options manquant (sniffing)", "low"),
            ("referrer-policy", "Referrer-Policy manquant", "low"),
            ("permissions-policy", "Permissions-Policy manquant", "low"),
        ]
        csp = h.get("content-security-policy", "")
        for header, title, severity in checks:
            if header == "x-frame-options" and "frame-ancestors" in csp:
                continue  # CSP frame-ancestors remplace XFO
            if header not in h:
                out.append(FindingRaw(title=title, severity=severity, evidence_request=req_line,
                                      evidence_response=evidence(f"en-tête absent : {header}"),
                                      evidence_url=base + "/"))

        server = h.get("server", "")
        if server:
            out.append(FindingRaw(title=f"Bannière Server exposée : {server}", severity="info",
                                  evidence_request=req_line, evidence_response=evidence(f"Server: {server}"),
                                  evidence_url=base + "/"))
        powered_by = h.get("x-powered-by", "")
        if powered_by:
            out.append(FindingRaw(title=f"X-Powered-By exposé : {powered_by}", severity="low",
                                  evidence_request=req_line, evidence_response=evidence(f"X-Powered-By: {powered_by}"),
                                  evidence_url=base + "/"))
        if "strict-transport-security" not in h and url_https(resp):
            out.append(FindingRaw(title="Strict-Transport-Security manquant", severity="low",
                                  evidence_request=req_line, evidence_response=evidence("en-tête absent : hsts"),
                                  evidence_url=base + "/"))
        return out

    @staticmethod
    def _check_cookies(resp: httpx.Response, base: str) -> list[FindingRaw]:
        out: list[FindingRaw] = []
        for raw in resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("set-cookie", "")]:
            if not raw:
                continue
            low = raw.lower()
            name = raw.split("=", 1)[0].strip()
            issues = []
            if "httponly" not in low:
                issues.append("HttpOnly")
            if "secure" not in low and url_https(resp):
                issues.append("Secure")
            if "samesite" not in low:
                issues.append("SameSite")
            if issues:
                out.append(FindingRaw(
                    title=f"Cookie {name} sans {', '.join(issues)}",
                    severity="medium" if "HttpOnly" in issues or "Secure" in issues else "low",
                    evidence_request="GET / HTTP/1.1", evidence_response=f"Set-Cookie: {raw}"[:1500],
                    evidence_url=base + "/"))
        return out

    @staticmethod
    def _check_cors(base: str) -> list[FindingRaw]:
        out: list[FindingRaw] = []
        try:
            resp = httpx.get(base + "/", headers={"User-Agent": _UA, "Origin": "https://passive-check.invalid"},
                             timeout=10)
        except Exception:  # noqa: BLE001
            return out
        allow_origin = resp.headers.get("access-control-allow-origin", "")
        allow_creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
        if allow_origin == "https://passive-check.invalid" or allow_origin == "*":
            if allow_creds:
                out.append(FindingRaw(title="CORS : origine acceptée + credentials (arbitraire)", severity="high",
                                      evidence_request="GET / HTTP/1.1\nOrigin: https://passive-check.invalid",
                                      evidence_response=f"Access-Control-Allow-Origin: {allow_origin}\nAccess-Control-Allow-Credentials: true",
                                      evidence_url=base + "/"))
            else:
                out.append(FindingRaw(title="CORS : origine arbitraire acceptée", severity="low",
                                      evidence_request="GET / HTTP/1.1\nOrigin: https://passive-check.invalid",
                                      evidence_response=f"Access-Control-Allow-Origin: {allow_origin}",
                                      evidence_url=base + "/"))
        return out

    @staticmethod
    def _check_robots(client: httpx.Client, base: str) -> list[FindingRaw]:
        out: list[FindingRaw] = []
        try:
            resp = client.get(base + "/robots.txt")
        except Exception:  # noqa: BLE001
            return out
        if resp.status_code == 200 and ("disallow" in resp.text.lower() or "sitemap" in resp.text.lower()):
            out.append(FindingRaw(title="robots.txt exposé (indice de surface)", severity="info",
                                  evidence_request="GET /robots.txt HTTP/1.1",
                                  evidence_response=resp.text[:1500], evidence_url=base + "/robots.txt"))
        return out

    @staticmethod
    def _check_tls(base: str) -> list[FindingRaw]:
        out: list[FindingRaw] = []
        host_port = urlparse(base).hostname or ""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host_port, 443), timeout=6) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host_port) as tls_sock:
                    cert = tls_sock.getpeercert()
                    version = tls_sock.version()
        except Exception as exc:  # noqa: BLE001
            out.append(FindingRaw(title="TLS handshake impossible", severity="medium",
                                  evidence_response=f"Erreur : {exc}", evidence_url=base))
            return out

        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 14:
                out.append(FindingRaw(title=f"Certificat TLS expire dans {days_left} j", severity="high",
                                      evidence_response=f"notAfter: {not_after}", evidence_url=base))
            elif days_left < 30:
                out.append(FindingRaw(title=f"Certificat TLS expire dans {days_left} j", severity="medium",
                                      evidence_response=f"notAfter: {not_after}", evidence_url=base))

        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        if subject.get("commonName") and subject.get("commonName") == issuer.get("commonName"):
            out.append(FindingRaw(title="Certificat TLS auto-signé", severity="medium",
                                  evidence_response=f"issuer == subject ({subject.get('commonName')})", evidence_url=base))

        if version and version in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(FindingRaw(title=f"Protocole obsolète : {version}", severity="high",
                                  evidence_response=f"négocié : {version}", evidence_url=base))
        return out

    @staticmethod
    def _check_redirect(client: httpx.Client, base: str) -> list[FindingRaw]:
        http_base = base.replace("https://", "http://", 1)
        try:
            resp = client.get(http_base + "/", follow_redirects=False)
        except Exception:  # noqa: BLE001
            return [FindingRaw(title="HTTP non joignable", severity="info",
                               evidence_response="Connexion HTTP refusée — possiblement OK si HTTPS-only.",
                               evidence_url=http_base)]
        if resp.status_code not in (301, 302, 307, 308) or "https://" not in resp.headers.get("location", ""):
            return [FindingRaw(title="Pas de redirection HTTP → HTTPS", severity="medium",
                               evidence_request="GET / HTTP/1.1",
                               evidence_response=f"HTTP {resp.status_code} sans Location https://",
                               evidence_url=http_base)]
        return []


def url_https(resp: httpx.Response) -> bool:
    return str(resp.request.url).startswith("https")
