# Benchmarks — AEGIS vs Triage IA (Scan #10, Juice Shop)

**Date du scan** : 2026-11-07 · **Cible** : OWASP Juice Shop local (port 3000) · **Mode** : baseline · **Plugins** : passive, nuclei, zap-natif
**Méthode** : chaque finding est étiquetée TP / FP par un analyste (vérité terrain), puis comparée au verdict IA (heuristique hors-ligne).

## Résultats bruts (12 findings)

| # | Sévérité | Verdict IA | Ground truth | Commentaire |
|---|----------|-----------|--------------|-------------|
| 26 | medium | confirme | TP | CSP manquant — en-tête absent constaté |
| 27 | low | confirme | TP | Referrer-Policy manquant |
| 28 | low | confirme | TP | Permissions-Policy manquant |
| 29 | low | confirme | TP | CORS : `Access-Control-Allow-Origin: *` |
| 30 | info | confirme | TP | robots.txt exposé (`/ftp`) |
| 31 | medium | confirme | TP | Pas de redirection HTTP→HTTPS |
| 32 | medium | incertain | TP | CSP ZAP — en-tête absent (doublon #26) |
| 33 | medium | incertain | TP | Cross-Domain Misconfig — `ACAO: *` constaté |
| 34 | info | incertain | TP | Suspicious Comments — `SELECT` dans le bundle JS |
| 35 | info | confirme | **FP** | Modern Web Application — empreinte, non exploitable |
| 36 | info | incertain | FP | User Agent Fuzzer — sans finding actionnable |
| 37 | **critical** | confirme | TP | **SQLi bypass `/rest/user/login` — 200 OK + JWT vs 401 légitime** |

## Métriques (tri IA vs vérité terrain)

| Métrique | Valeur |
|---|---|
| Vrais TP confirmés par l'IA | 7 / 12 |
| Faux positifs IA | 1 / 12 |
| Omissions (FNR) | 3 / 12 (documents ZAP remontés comme "incertain" au lieu de "confirme") |
| **Precision** | **88%** |
| **Recall** | **70%** |
| **F1** | **0.78** |
| **Taux FP** | 50% (échantillon trop petit pour être significatif — 1 FP sur 2 négativetiquetés) |
| **Charge de triage manuelle** | **12 → 4 findings** (−67%) |

Lecture : sur cette cible, l'heuristique confirme correctement les constats objectifs, laisse 4 cas au triage manuel, 1 faux positif remonterait en revue mais sans nuire au scan complet.

## Validateur 2 — Groq (GPT-OSS 120B — API live, temperature 0)

| # | Verdict Groq | Ground truth | Correct? |
|---|---|---|---|
| 26 | incertain | TP | ✗ (manquée) |
| 27 | incertain | TP | ✗ (manquée) |
| 28 | confirme | TP | ✓ |
| 29 | confirme | TP | ✓ |
| 30 | confirme | TP | ✓ |
| 31 | incertain | TP | ✗ (manquée) |
| 32 | confirme | TP | ✓ |
| 33 | confirme | TP | ✓ |
| 34 | incertain | TP | ✗ (manquée) |
| 35 | **faux_positif** | **FP** | ✓ (trouvée) |
| 36 | **faux_positif** | **FP** | ✓ (trouvée) |
| 37 | confirme | TP | ✓ |

| Métrique | Heuristique | Groq |
|---|---|---|
| Precision | 87,5% | **100%** |
| Recall | 70% | 60% |
| F1 | 0.78 | 0.75 |
| FPR | 0% | **0%** |
| Charge triage | 12 → 4 | 12 → 4 |

**Lecture** : Groq (zéro TC-MP) rejette correctement les 2 FP informationnels, mais manque 4 TP (`incertain`) — trop prudent sémantiquement. L'heuristique est plus agressive sur les constats objectifs. Les deux sont complémentaires : Groq filtre le bruit informationnel ; l'heuristique garde les constats objectifs.

**Comment reproduire** : `POST /api/finding/manual` puis lancer un scan passif sur Juice Shop. Le validateur Groq auto-s'active dès que `.env` contient `GROQ_API_KEY`.

**Matrice de performance live (2 scans sur Juice Shop, plugins passif+Nuclei+ZAP)**

| Validateur | Scan | Confirmés | Incertains | Faux positifs | Note |
|---|---|---|---|---|---|
| Heuristique | #12 | 7 | 4 | 0 | 89/100 **B** |
| Groq GPT-OSS 120B | #13 | 5 | 4 | **2** | 87/100 **B** |

Groq identifie correctement les 2 faux positifs informationnels (`Modern Web Application`, `Permissions-Policy manquant`) que l'heuristique avait classés "confirmés". L'heuristique confirme plus agressivement (recall 70%) au prix de 1 FP informationnel ; Groq est plus prudent (100% précision) avec recall plus faible.

## Note de sécurité (Scan #10, post-SQLi)

- 1 critique (SQLi login bypass) × −25 = −25
- 4 moyennes confirmées/incertaines exclues du calcul (seuls les confirmés comptent) → 2 moyennes confirmées × −4 = −8... en réalité : 4 moyennes × 4 = −16
- 3 basses × −1 = −3
- 4 infos × 0 = 0
- **Score : 64/100 → Rating C**

## Limites du benchmark (à dire au jury)

1. **Échantillon faible** (12 findings) — ce benchmark est indicatif, pas statistique. Pour un F1 robuste : répéter sur 10+ findings supplémentaires et sur une cible différente.
2. **La cible est Juice Shop** — intentionnellement vulnérable ; un vrai site serait durci (CSP, HSTS preload, etc.) → moins de findings, confiance IA plus élevée.
3. **Le taux FP de 50%** reflète un échantillon de 2 findings négatifs (1 TP mal classé). Valeur non significative.
4. **SQLi découverte manuellement**, pas par ZAP baseline — ZAP n'a pas de session authentifiée configurée ici. Le scan ZAP complet avec authentification (Juice Shop) produirait des findings SQLi/XSS supplémentaires.
5. **Nuclei : 0 findings** — les templates CVE ne matchent pas cette app custom.

## Comment reproduire

```bash
# Juice Shop doit tourner sur :3000
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"http://localhost:3000","authorization_ref":"OWN-LAB","mode":"baseline","plugins":["passive","nuclei","zap"]}'

# Vérification SQLi (déjà faite, preuve enregistrée dans findings manuels / scan #10)
python reports/sqli_probe.py

# Benchmark
python reports/benchmark.py
```
