"""Enforcement du périmètre légal — scope.txt. Toute cible hors périmètre est refusée.

Format scope.txt :
  - une entrée par ligne : hôte exact (`localhost`), IPv4 (`127.0.0.1`), ou wildcard (`*.exemple.com`)
  - les lignes vides et celles commençant par `#` sont ignorées
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


class ScopeError(ValueError):
    """La cible est hors périmètre autorisé."""


def load_scope(scope_file) -> list[str]:
    entries: list[str] = []
    try:
        with open(scope_file, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip().lower()
                if line:
                    entries.append(line)
    except FileNotFoundError:
        return []
    return entries


def _host_allowed(host: str, entries: list[str]) -> bool:
    host = host.lower().strip(".")
    for entry in entries:
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif host == entry:
            return True
        else:
            # tolérance : 127.0.0.1 vs localhost traités séparément ; CIDR simples autorisés
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                continue
    return False


def validate_target(target: str, scope_file) -> str:
    """Normalise la cible (ajoute https:// si absent) et lève ScopeError si hors périmètre."""
    if not target or any(ch in target for ch in " \t\n"):
        raise ScopeError("Cible vide ou contenant des espaces interdites.")

    candidate = target if "://" in target else f"http://{target}"
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        raise ScopeError(f"Schéma non autorisé : {parsed.scheme!r} (http/https uniquement).")
    host = parsed.hostname
    if not host:
        raise ScopeError(f"Hôte illisible dans la cible : {target!r}.")

    entries = load_scope(scope_file)
    if not entries:
        raise ScopeError("scope.txt absent ou vide — aucun périmètre autorisé.")
    if not _host_allowed(host, entries):
        raise ScopeError(f"Hors périmètre : {host!r} n'est pas dans scope.txt. Refus.")
    return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
