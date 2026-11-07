"""Harnais de benchmark AEGIS — mesures avant/après IA sur OWASP Juice Shop.

Prérequis : Docker (absent de la machine où ce script a été écrit — à exécuter
sur la machine d'audit), Juice Shop local via `docker compose up -d juice-shop`,
backend AEGIS lancé (`uvicorn app.main:app --port 8000`), scope.txt déclarant la cible.

Usage :
    python scripts/benchmark_scan.py --base http://localhost:8000 \
        --target http://localhost:3000 \
        --authorization-ref LAB-JUICESHOP-2026-001 --runs 3 --mode baseline

Deux passes pour l'avant/après IA :
    1. heuristique seule  : backend lancé SANS GROQ_API_KEY / GEMINI_API_KEY
    2. IA activée          : backend lancé AVEC la clé

Sortie : une ligne JSON par run sur stdout + résumé de fin. Aucune écriture ailleurs ;
les résultats sont à recopier dans docs/BENCHMARK.md.

Stdlib uniquement (urllib) — aucun pip requis.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

POLL_SECONDS = 2.0
POLL_TIMEOUT = 900.0


def _req(method: str, url: str, body: dict | None = None, timeout: float = 30.0) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}
    except urllib.error.URLError as exc:
        sys.exit(f"ERREUR : backend injoignable ({exc.reason}) — uvicorn lancé ?")


def _wait_scan(base: str, scan_id: int) -> dict:
    deadline = time.time() + POLL_TIMEOUT
    while time.time() < deadline:
        _, scan = _req("GET", f"{base}/api/scan/{scan_id}")
        status = str(scan.get("status") or scan.get("scan", {}).get("status") or "")
        if status in ("completed", "failed", "partial"):
            return scan
        time.sleep(POLL_SECONDS)
    sys.exit(f"TIMEOUT : le scan {scan_id} n'a pas terminé en {int(POLL_TIMEOUT)}s.")


def _verdict_counts(findings: list[dict]) -> dict:
    out = {"confirme": 0, "incertain": 0, "faux_positif": 0}
    for f in findings:
        v = str(f.get("verdict", "incertain"))
        out[v] = out.get(v, 0) + 1
    return out


def _severity_counts(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity", "info"))
        out[s] = out.get(s, 0) + 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Benchmark AEGIS — FP avant/après IA")
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--target", default="http://localhost:3000")
    ap.add_argument("--authorization-ref", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--mode", default="baseline", choices=["baseline", "full"])
    ap.add_argument("--actor", default="benchmark")
    args = ap.parse_args()

    rows = []
    for i in range(1, args.runs + 1):
        started = time.time()
        code, created = _req(
            "POST",
            f"{args.base}/api/scan",
            {
                "target": args.target,
                "authorization_ref": args.authorization_ref,
                "mode": args.mode,
                "plugins": [],
                "actor": args.actor,
            },
        )
        if code not in (200, 202):
            sys.exit(f"Échec création scan : HTTP {code} — {created}")
        scan_id = created.get("id") or created.get("scan_id") or created.get("scan", {}).get("id")
        if scan_id is None:
            sys.exit(f"Réponse inattendue, pas d'id de scan : {created}")

        scan = _wait_scan(args.base, int(scan_id))
        _, results = _req("GET", f"{args.base}/api/scan/{scan_id}/results")
        findings = results.get("findings", results if isinstance(results, list) else [])
        if isinstance(findings, dict):
            findings = findings.get("items", [])
        duration = time.time() - started
        rows.append(
            {
                "run": i,
                "scan_id": scan_id,
                "mode": args.mode,
                "status": str(scan.get("status") or scan.get("scan", {}).get("status") or "?"),
                "duration_s": round(duration, 1),
                "findings_total": len(findings),
                "by_severity": _severity_counts(findings),
                "by_verdict": _verdict_counts(findings),
                "validators": sorted({str(f.get("validator", "?")) for f in findings}),
            }
        )
        print(json.dumps(rows[-1], ensure_ascii=False))

    # résumé
    total = sum(r["findings_total"] for r in rows)
    fps = sum(r["by_verdict"].get("faux_positif", 0) for r in rows)
    confirmes = sum(r["by_verdict"].get("confirme", 0) for r in rows)
    durs = sum(r["duration_s"] for r in rows)
    print("\n=== RÉSUMÉ (à reporter dans docs/BENCHMARK.md) ===")
    print(f"runs={len(rows)} mode={args.mode} findings_total={total}")
    print(f"confirmes={confirmes} faux_positifs={fps} FP_rate={fps / total:.1%}" if total else "FP_rate=n/a (aucun finding)")
    print(f"duration_totale={durs:.0f}s durée_moyenne={durs / len(rows):.1f}s")


if __name__ == "__main__":
    main()
