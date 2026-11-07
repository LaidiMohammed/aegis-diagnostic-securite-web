"""JWT analyzer — PyJWT. Contrôles : alg=none, exp absent/expiré, kid suspect,
secrets HS256 faibles (dictionnaire local), signaux de confusion HS/RS."""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timezone

import jwt

_WEAK_SECRETS = [
    "secret", "password", "changeme", "change-me", "key", "private", "test",
    "jwtsecret", "jwt-secret", "your-256-bit-secret", "supersecret", "admin",
    "secretkey", "s3cret", "root", "123456", "letmein",
]


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def analyze_jwt(token: str) -> dict:
    issues: list[dict] = []
    raw = (token or "").strip().removeprefix("Bearer ").strip()
    parts = raw.split(".")
    if len(parts) != 3:
        return {
            "valid_format": False,
            "header": None, "payload": None,
            "issues": [{"title": "Format JWT invalide", "severity": "high",
                        "detail": f"Attendu 3 segments, reçu {len(parts)}."}],
        }

    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        return {"valid_format": False, "header": None, "payload": None,
                "issues": [{"title": "JWT illisible", "severity": "high", "detail": str(exc)}]}

    alg = str(header.get("alg", "")).lower()

    # 1) alg=none
    if alg in ("none", ""):
        issues.append({"title": "Algorithme 'none' accepté par la structure", "severity": "critical",
                       "detail": "L'en-tête déclare alg=none : le jeton n'est pas signé."})

    # 2) kid suspect — injection de chemin / SQL
    kid = str(header.get("kid", ""))
    if kid and any(tok in kid for tok in ("../", "..\\", "/etc/", "'", '"', "--", ";", "sleep(")):
        issues.append({"title": "Paramètre kid suspect", "severity": "high",
                       "detail": f"kid={kid!r} ressemble à une injection (chemin/SQL)."})

    # 3) expiration
    now = int(datetime.now(timezone.utc).timestamp())
    exp = payload.get("exp")
    if exp is None:
        issues.append({"title": "Aucune expiration (exp)", "severity": "high",
                       "detail": "Le jeton est valable indéfiniment — vol = accès persistant."})
    elif isinstance(exp, (int, float)) and exp < now:
        issues.append({"title": "Jeton expiré", "severity": "info",
                       "detail": f"exp dépassé depuis {datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()}."})

    # 4) confusion HS/RS — note informative
    if alg.startswith(("rs", "es", "ps")):
        issues.append({"title": "Vérifier la confusion HS/RS côté serveur", "severity": "medium",
                       "detail": f"L'algorithme {alg.upper()} (asymétrique) est légitime, mais un serveur qui accepte aussi HS256 avec la clé publique est vulnérable. À tester manuellement."})

    # 5) secrets HS faibles — bruteforce dictionnaire
    if alg.startswith("hs"):
        for secret in _WEAK_SECRETS:
            try:
                key = {255: None, 256: "HS256", 384: "HS384", 512: "HS512"}[ int(alg[2:] or 256) ]
                jwt.decode(raw, secret, algorithms=[key] if key else ["HS256"])
                issues.append({"title": "Secret HMAC faible", "severity": "critical",
                               "detail": f"La signature est valide avec le secret {secret!r} (dictionnaire courant)."})
                break
            except jwt.InvalidTokenError:
                continue
            except Exception:  # noqa: BLE001 — alg exotique, on ignore
                break

    if not issues:
        issues.append({"title": "Aucun problème évident détecté", "severity": "info",
                       "detail": "Structure saine côté client ; la robustesse réelle dépend de la vérification serveur."})

    return {
        "valid_format": True,
        "header": header,
        "payload": payload,
        "issues": issues,
    }
