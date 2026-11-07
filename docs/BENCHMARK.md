# Benchmark AEGIS — faux positifs avant/après IA (Juice Shop)

*Document de protocole — **aucune mesure Juice Shop n'est consignée ici** (Docker était absent de la machine d'écriture le 2026-11-07). À remplir après exécution réelle.*

> **Vérification mécanique (2026-11-07)** : le harnais a été exécuté contre un stub HTTP local émulant `POST /api/scan`, `GET /api/scan/{id}` et `GET /api/scan/{id}/results` — POST→202, polling→`completed`, comptages par sévérité/verdict et `FP_rate=50%` correctement produits sur données artificielles. Cela valide la mécanique du script, **pas** les performances de ZAP/Nuclei — ces chiffres restent à mesurer sur Juice Shop.

## Cible

**OWASP Juice Shop** local uniquement, via `docker compose up -d juice-shop` (déjà configuré dans `docker-compose.yml`). Cible de test autorisée — voir `scope.txt` (`localhost`, `127.0.0.1`, `juice-shop`, `host.docker.internal`). Ne jamais lancer ce benchmark contre une cible hors scope.

## Protocole

Deux passes de 3 runs chacune, en alternant rien (ordre identique), sur backend frais (même `aegis.db` seedé, cache Nuclei conservé entre runs pour refléter l'usage réel) :

| Passe | Condition | Commande |
|---|---|---|
| **Avant IA** — heuristique | backend lancé sans `GROQ_API_KEY` / `GEMINI_API_KEY` → `validator=heuristic` | `python scripts/benchmark_scan.py --target http://localhost:3000 --authorization-ref LAB-JUICESHOP-2026-001 --runs 3 --mode baseline` |
| **Après IA** — LLM | backend relancé avec `GROQ_API_KEY` (ou `GEMINI_API_KEY`) | même commande, dans un terminal avec la clé exportée |

`baseline` = ZAP baseline + Nuclei + plugins d'enquête, `full` = idem + ZAP full (plus lent, plus bruyant). Pour le mémoire : retenir `baseline` d'abord (comparabilité), `full` en complément si le temps le permet.

Métriques consignées par run (sortie JSON du harnais) :

- `duration_s` — temps total de bout en bout (création → `completed|partial`)
- `findings_total`, `by_severity{critical,high,medium,low,info}`
- `by_verdict{confirme,incertain,faux_positif}` — le validateur IA classe ; le FP rate = `faux_positifs / findings_total`
- `validators` — vérifie que la passe est bien `heuristic` / `groq` (ou `gemini`)

**Avant/après IA**, comparaison honnête : même cible, mêmes runs, seul le validateur change. Ne pas comparer `-mode` différents, ne pas mélanger baseline et full.

## Résultats (à compléter après exécution)

| Passe | Run | Durée (s) | Total | Crit | High | Med | Low | Confirmes | FP | FP rate | Validateur |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Heuristique | 1 | | | | | | | | | | heuristic |
| Heuristique | 2 | | | | | | | | | | heuristic |
| Heuristique | 3 | | | | | | | | | | heuristic |
| IA | 1 | | | | | | | | | | groq/gemini |
| IA | 2 | | | | | | | | | | groq/gemini |
| IA | 3 | | | | | | | | | | groq/gemini |

**Synthèse** : durée moyenne par passe · FP rate avant (incertain+FP non traités en avant-IA = à définir opérationnellement : verdicts heuristiques) · FP rate après (verdict `faux_positif` du validateur IA) · delta.

## Menaces à la validité (à écrire dans le mémoire)

- Juice Shop = cible connue des scanners ; les findings ne sont pas transférables à un SI réel sans précaution.
- Cache Nuclei conservé → masse constante ; un run à froid serait plus lent.
- `partial` (un plugin en échec) peut biaiser les compteurs — vérifier `status` par run et le noter.
- Le validateur heuristique et le validateur LLM n'ont pas la même définition de « faux positif » — comparer les FP rates, pas seulement les totaux.
- 3 runs = petit échantillon ; présenter les chiffres comme descriptifs, pas inférentiels.

## Fichiers

- `scripts/benchmark_scan.py` — harnais (stdlib, aucun pip requis)
- Résultats bruts : coller la sortie JSON + l'`id` de chaque scan (rejouable via `/api/scan/{id}/report?format=pdf`)
