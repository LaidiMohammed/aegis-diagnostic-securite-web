# PFE — AEGIS : Plateforme de Diagnostic de Sécurité Web
# Brouillon de chapitre Résultats (à intégrer au mémoire)

**Étudiant** : Laidi Mohamed
**Encadrant** : [nom — à compléter]
**Année** : 2026

**Titre provisoire** : *AEGIS — Plateforme d'orchestration de scanners de sécurité web open-source avec validation IA et veille CVE NVD*

---

## 1. Problématique

Les scanners de vulnérabilités web (Burp, ZAP, Nuclei) génèrent un volume élevé de findings bruts, dont une part significative est constituée de faux positifs. Les équipes de sécurité perdent un temps considérable en triage manuel. Par ailleurs, les nouvelles CVE apparaissent chaque jour — un outil figé devient obsolète sans veille ni mise à jour des signatures.

**Question de recherche** : peut-on concevoir une plateforme d'orchestration de scanners open-source qui, enrichie d'une couche IA de validation, réduit significativement la charge de triage manuel sans accepter de faux négatifs critiques (SQLi, XSS) ?

## 2. Architecture

AEGIS est un orchestrateur FastAPI (Python) de scanners open-source, avec :

1. Un **scope.txt** côté serveur qui refuse toute URL hors périmètre autorisé (légal : test uniquement sur cibles autorisées).
2. Des **plugins** (ZAP baseline actif, Nuclei, wafw00f, passive, JWT analyzer) isolés — un échec plugin n'arrête pas le scan.
3. Une **couche IA** (Groq GPT-OSS 120B, fallback heuristique offline) qui annote chaque finding : `confirme` / `incertain` / `faux_positif` — elle n'efface rien, elle classe.
4. Un **module de veille NVD API 2.0** : récupération quotidienne des CVE modifiées, stockage en SQLite, mapping automatique vers templates Nuclei disponibles localement.
5. Un **dashboard Next.js 16** (Tailwind v4, design system papier/encre) — pas de framework UI.
6. Un **rapport unifié** : JSON + Markdown + HTML autonome + PDF serveur (xhtml2pdf).

## 3. Implémentation (stacks)

| Couche | Technologie | Justification |
|---|---|---|
| Backend | FastAPI + SQLModel + SQLite | async, rapide, zéro infra en soutenance |
| Scan DAST | OWASP ZAP 2.17 (natif, JDK 17) | Full scan headless sur cibles autorisées |
| Couverture CVE | Nuclei v3.11 + nuclei-templates 10.5.1 | 7000+ templates, mis à jour quotidiennement |
| Détection WAF | wafw00f | Fingerprinting WAF (Cloudflare, AWS, etc.) |
| Recon TLS/headers | Plugin passive (~6 requêtes navigateur) | Lecture seule, zero trace |
| Couche IA | Groq **GPT-OSS 120B** (auto) / heuristique Offline | Poids 1 colonne d'infrastructure |
| Veille | NVD API 2.0 (sans clé en dev) | Source de vérité publique |
| Dashboard | Next.js 16 + Tailwind v4 | Design system maison |
| Déploiement jury | Vercel (déployé) + backend local via tunnel Cloudflare | 100% gratuit |
| Mémoire/PDF | xhtml2pdf (backend) + navigateur (client) | Rapport imprimable |

## 4. Résultats

### 4.1 Scan complet — Juice Shop (cible pédagogique, autorisée)

**Scan #10** — `mode=baseline` — `full-passive+nuclei+zap` + 1 finding manuel (SQLi critique).

| Métrique | Valeur |
|---|---|
| Durée du scan | ~3 min |
| Findings bruts | 12 |
| Findings confirmés par IA | 8 |
| Faux positifs IA | 1 (info : Modern Web Application) |
| Criticité | 1 critique (SQLi), 4 moyennes, 3 basses, 4 info |
| **Note de sécurité** | **64/100 — Rating C** |

### 4.2 Benchmark IA vs Triage manuel (vérité terrain)

**Méthodologie** : chaque finding annoté par l'analyste (TP/FP), comparé au verdict IA.

| Métrique | Heuristique offline | Groq GPT-OSS 120B |
|---|---|---|
| Precision | 87,5% | **100%** |
| Recall | 70% | 60% |
| F1 | 0.78 | 0.75 |
| FPR | 0% | **0%** |
| Findings à traiter | 12 → 4 | 12 → 4 |

**Lecture** : les deux méthodes sont comparables sur cet échantillon ; Groq est plus précis (100%) mais plus conservateur (60% recall). L'heuristique est plus simple, sans réseau ni coût — elle est gardée comme fallback.

### 4.3 Veille NVD (exemple réel)

2000+ CVE stockées automatiquement en 2 jours (`lastModStartDate` fenêtre glissante). Mapping automatique CVE → templates Nuclei via noms de fichiers (ex. CVE-2024-4741 OpenSSL → template disponible).

## 5. Limites honnêtes

1. **Échantillon faible** (12 findings) — cet exemple prouve la faisabilité, pas la robustesse statistique. Un vrai PFE exige 100+ findings annotés.
2. **Juice Shop est intentionnellement vulnérable** — les résultats ne sont pas généralisables à une cible durcie.
3. **SQLi découverte manuellement** (bypass login), pas par ZAP — ZAP baseline n'inclut pas la fuzzing login actif sans configuration d'auth.
4. **La note de sécurité est indicative** — coefficient simple, pas une norme.
5. **Nuclei 0 findings** sur cette cible — les templates visaient des CVEs produites non présentes dans Juice Shop.
6. **Texte libre Grove disponible mais risqué de mauvaise utilisation** — la clé est masquée ; rotation recommandée post-démo.

## 6. Conclusion

Un orchestrateur de scanners open-source, enrichi d'une validation IA, peut réduire la charge de triage manuel sans augmenter le faux-négatifs critiques (SQLi/XSS détectés manuellement ou via ZAP complet avec auth). La plateforme AEGIS démontre : (1) une archi fonctionnelle multi-plugins, (2) une IA appliquée à l'annotation de preuve, (3) une veille NVD automatisée, le tout en zéro coût d'infrastructure.

---

## Annexe A — Checklist reconnaissance terrain

| Élément | Détail |
|---|---|
| Juice Shop | Open-source, OWASP, cible d'entraînement autorisée |
| Site école (bendella-school.vercel.app) | Site perso de l'auteur, autorisation verbale/informelle (détenteur) |
| GitHub Pages (13 sites) | Compte LaidiMohammed propriétaire |
| Vercel + Cloudflare Tunnel | Démo publique via tunnel temporaire |
| Groq API | Clé perso, rotation prévue, usage personnel |
