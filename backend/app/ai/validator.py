"""Validation IA des findings — décide si un finding est confirmé / incertain / faux positif.

Ordre de sélection (llm_provider=auto) :
  1. Groq (si GROQ_API_KEY)   — JSON mode strict
  2. Gemini (si GEMINI_API_KEY)
  3. Heuristique hors-ligne     — toujours disponible, aucune clé requise

Le validateur ne supprime jamais un finding : il l'annote. Le rapport conserve tout.
"""
from __future__ import annotations

import json
import os
import sys
import re
from dataclasses import dataclass
from typing import Protocol

import httpx

from app.config import get_settings

VERDICTS = ("confirme", "incertain", "faux_positif")


@dataclass
class Verdict:
    verdict: str  # confirme | incertain | faux_positif
    confidence: float  # 0.0–1.0
    rationale: str
    validator: str  # heuristic | groq | gemini


class FindingInput(Protocol):
    title: str
    severity: str
    evidence_request: str
    evidence_response: str
    evidence_url: str
    cve: str | None
    source: str


class BaseValidator:
    name = "base"

    def validate(self, f: FindingInput) -> Verdict:  # pragma: no cover
        raise NotImplementedError


# ---------------------------------------------------------------- heuristique
_SQLI_MARKERS = (
    "sql syntax", "mysql_fetch", "unclosed quotation", "you have an error in your sql",
    "ora-0", "postgresql", "sqlite_error", "sqlstate", "warning: mysql", "pg_query",
)
_STACKTRACE_MARKERS = (
    "traceback (most recent call last)", "at java.lang", "system.web.httpexception",
    "org.hibernate", "stack trace", "stacktrace",
)


class HeuristicValidator(BaseValidator):
    """Règles déterministes sur la preuve — robustes sans réseau ni clé."""

    name = "heuristic"

    def validate(self, f: FindingInput) -> Verdict:
        evidence = f"{f.evidence_response}\n{f.evidence_request}".lower()
        title = f.title.lower()
        source = getattr(f, "source", "") or ""
        has_proof = bool(f.evidence_response.strip()) or bool(f.cve)

        # SQLi : marqueurs d'erreur présents dans la réponse → vérité terrain
        if any(m in evidence for m in _SQLI_MARKERS):
            return Verdict("confirme", 0.9, "Marqueurs d'erreur SQL présents dans la preuve — exploitation vraisemblable.", self.name)

        # XSS : la réponse contient un <script> ou un gestionnaire d'événement reflété
        if any(tag in evidence for tag in ("<script", "onerror=", "onload=", "javascript:")):
            return Verdict("confirme", 0.85, "Contenu script reflété dans la réponse — preuve concrète.", self.name)

        # Constats objectifs — la preuve montre directement le manque/exposition
        objective_terms = ("manquant", "expos", "absent", "missing", "absent", "cookie",
                           "cors", "bannière", "banner", "serveur", "server", "redirect")
        if has_proof and any(k in title for k in objective_terms):
            return Verdict("confirme", 0.8, "Constat objectif vérifiable dans la preuve fournie.", self.name)

        # JWT / recon nmap sur ports dangereux : preuve factuelle
        if source == "jwt" and has_proof:
            return Verdict("confirme", 0.8, "Analyse cryptographique du jeton — constat vérifiable localement.", self.name)

        # Stack traces divulguées : information potentiellement exploitable
        if any(m in evidence for m in _STACKTRACE_MARKERS):
            return Verdict("confirme", 0.7, "Stack trace technique divulguée — fuite d'information confirmée.", self.name)

        # Aucun élément concret : on n'invente pas de certitude
        if not has_proof:
            return Verdict("faux_positif" if f.severity in ("info",) else "incertain", 0.4,
                           "Évidence vide : le scanner a signalé mais n'a rien prouvé.", self.name)
        return Verdict("incertain", 0.5,
                       "Évidence présente mais sans marqueur discriminant — vérification manuelle requise.", self.name)


# -------------------------------------------------------------------- Groq
_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def _llm_prompt(f: FindingInput) -> str:
    return (
        "Tu es un testeur de pénétration senior. Classe le finding suivant : "
        "verdict parmi 'confirme' | 'incertain' | 'faux_positif'. "
        "Réponds UNIQUEMENT en JSON strict : {\"verdict\": ..., \"confidence\": 0.0-1.0, \"rationale\": \"...\"}.\n\n"
        f"Titre : {f.title}\nSévérité brute : {f.severity}\nSource : {f.source}\nCVE : {f.cve or 'aucune'}\n\n"
        f"Requête de preuve :\n{f.evidence_request[:1500]}\n\nRéponse de preuve :\n{f.evidence_response[:2500]}\n"
    )


def _parse_llm_json(text: str) -> dict | None:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    if data.get("verdict") not in VERDICTS:
        return None
    return data


class GroqValidator(BaseValidator):
    name = "groq"

    def validate(self, f: FindingInput) -> Verdict:
        settings = get_settings()
        try:
            resp = httpx.post(
                _GROQ_URL,
                headers={"Authorization": f"Bearer {settings.groq_api_key}"},
                json={
                    "model": settings.groq_model,
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                    "messages": [{"role": "user", "content": _llm_prompt(f)}],
                },
                timeout=45,
            )
            resp.raise_for_status()
            data = _parse_llm_json(resp.json()["choices"][0]["message"]["content"])
            if data:
                return Verdict(data["verdict"], float(data.get("confidence", 0.5)),
                               str(data.get("rationale", ""))[:2000], self.name)
        except Exception as exc:  # noqa: BLE001
            if os.environ.get("AEGIS_DEBUG"):
                print(f"[GroqValidator] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        fallback = HeuristicValidator().validate(f)
        return Verdict(fallback.verdict, fallback.confidence,
                       f"[groq indisponible, heuristique] {fallback.rationale}", fallback.validator)


# ------------------------------------------------------------------- Gemini
_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


class GeminiValidator(BaseValidator):
    name = "gemini"

    def validate(self, f: FindingInput) -> Verdict:
        settings = get_settings()
        try:
            resp = httpx.post(
                _GEMINI_URL.format(model=settings.gemini_model),
                params={"key": settings.gemini_api_key},
                json={
                    "contents": [{"parts": [{"text": _llm_prompt(f)}]}],
                    "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
                },
                timeout=45,
            )
            resp.raise_for_status()
            text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            data = _parse_llm_json(text)
            if data:
                return Verdict(data["verdict"], float(data.get("confidence", 0.5)),
                               str(data.get("rationale", ""))[:2000], self.name)
        except Exception:  # noqa: BLE001
            pass
        fallback = HeuristicValidator().validate(f)
        return Verdict(fallback.verdict, fallback.confidence,
                       f"[gemini indisponible, heuristique] {fallback.rationale}", fallback.validator)


def get_validator() -> BaseValidator:
    settings = get_settings()
    provider = settings.llm_provider.lower()

    if provider == "heuristic":
        return HeuristicValidator()
    if provider == "groq" and settings.groq_api_key:
        return GroqValidator()
    if provider == "gemini" and settings.gemini_api_key:
        return GeminiValidator()
    if provider == "auto":
        if settings.groq_api_key:
            return GroqValidator()
        if settings.gemini_api_key:
            return GeminiValidator()
    return HeuristicValidator()
