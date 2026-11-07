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


def _normalize_entry(raw: str) -> str:
    """Normalise une entrée de périmètre ; lève ScopeError si syntaxe invalide."""
    import re

    text = raw.strip().lower()
    wildcard = text.startswith("*.")
    body = text[2:] if wildcard else text
    # tolère https://host/path → host
    body = body.removeprefix("http://").removeprefix("https://").split("/")[0].split(":")[0].strip(".")
    if not body:
        raise ScopeError(f"Entrée de périmètre vide : {raw!r}")

    if re.fullmatch(r"[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*", body):
        return f"*.{body}" if wildcard else body

    try:
        if wildcard:
            raise ScopeError("wildcard sur IP non supporté — utilisez CIDR (ex. 192.168.0.0/24).")
        try:
            return str(ipaddress.ip_address(body))
        except ValueError:
            return str(ipaddress.ip_network(body, strict=False))
    except ValueError as exc:
        raise ScopeError(f"Entrée de périmètre invalide : {raw!r}") from exc


def add_scope_entry(scope_file, raw: str, *, actor: str, authorization_ref: str) -> tuple[bool, list[str]]:
    """Ajoute une entrée au périmètre. Retourne (ajouté?, entrée finales).

    L'opération est auditée par l'appelant (contient la référence d'autorisation).
    Refuse silencieusement les doublons (déjà présent) — idempotent.
    """
    entry = _normalize_entry(raw)
    entries = load_scope(scope_file)
    if entry in entries:
        return False, entries

    with open(scope_file, "a", encoding="utf-8") as fh:
        fh.write(f"{entry}  # ajouté par {actor} — réf {authorization_ref}\n")
    return True, load_scope(scope_file)


def remove_scope_entry(scope_file, raw: str) -> tuple[bool, list[str]]:
    entry = _normalize_entry(raw)
    entries = load_scope(scope_file)
    if entry not in entries:
        return False, entries

    lines = open(scope_file, encoding="utf-8").read().splitlines()
    kept = [ln for ln in lines if ln.split("#", 1)[0].strip().lower() != entry]
    open(scope_file, "w", encoding="utf-8").write("\n".join(kept) + ("\n" if kept else ""))
    return True, load_scope(scope_file)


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
