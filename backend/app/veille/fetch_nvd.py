"""CLI de veille — `python -m app.veille.fetch_nvd --days 7`

Planification quotidienne :
  Windows : Planificateur de tâches → python -m app.veille.fetch_nvd --days 1
  Linux   : crontab → 0 6 * * * cd /opt/projet-b/backend && python -m app.veille.fetch_nvd --days 1
"""
from __future__ import annotations

import argparse
import json

from sqlmodel import Session

from app.db import engine, init_db
from app.veille.nvd import fetch_recent_cves


def main() -> None:
    parser = argparse.ArgumentParser(description="Import des CVE NVD récentes en base.")
    parser.add_argument("--days", type=int, default=1, help="Fenêtre glissante (défaut: 1 jour)")
    args = parser.parse_args()

    init_db()
    with Session(engine) as session:
        stats = fetch_recent_cves(session, days=args.days)
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
