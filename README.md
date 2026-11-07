# AEGIS — Plateforme de Diagnostic de Sécurité Web à Apprentissage Continu

🚀 **Démo live : https://aegis-diagnostic-securite-web.vercel.app** — 🔒 **accès restreint (phrase jury requise) — repo et site privés**

**Scan réel 100% :** le backend tourne sur la machine de l'opérateur, exposé par tunnel Cloudflare → Vercel sert `NEXT_PUBLIC_API_URL=<tunnel>`. Tant que la machine + `uvicorn` + `cloudflared` sont actifs, le bouton « Lancer le scan » scanne pour de vrai (résultats, rapport et veille NVD live).

Relancer le tunnel après un redémarrage (URL éphémère, change à chaque fois) :

```powershell
cd backend; .venv\Scripts\Activate.ps1
uvicorn app.main:app --port 8000            # terminal 1
cloudflared tunnel --url http://127.0.0.1:8000 --no-autoupdate   # terminal 2 — noter l'URL affichée
vercel env add NEXT_PUBLIC_API_URL production --value <url-du-tunnel> --yes --cwd dashboard
vercel deploy --prod --yes                   # depuis dashboard/
```

Sans tunnel / backend injoignable : le dashboard retombe gracieusement sur les données de démo embarquées.

PFE — Orchestrateur de scanners de sécurité web open-source avec couche IA de validation des findings et module de veille CVE (NVD).

> ⚠️ **Périmètre légal** : la plateforme ne scanne **que** des cibles présentes dans `scope.txt`.
> Toute autre URL est refusée côté backend. Les tests sont effectués sur **OWASP Juice Shop**, en local, avec une autorisation écrite référencée à chaque scan (`authorization_ref`).

## Architecture

```
┌─────────────┐   HTTPS    ┌──────────────────────────────┐
│  Dashboard  │ ─────────► │  Backend FastAPI (orchestrateur)
│  Next.js    │            │                              │
│  (Vercel)   │ ◄───────── │  ┌─────────┬───────────────┐ │
└─────────────┘   JSON     │  │ Plugins │ ZAP · Nuclei  │ │
                           │  │         │ wafw00f · Nikto│ │
                           │  │         │ passive · JWT │ │
                           │  ├─────────┼───────────────┤ │
                           │  │ Couche  │ heuristique / │ │
                           │  │ IA      │ Groq · Gemini │ │
                           │  ├─────────┼───────────────┤ │
                           │  │ Veille  │ NVD API 2.0 → │ │
                           │  │         │ SQLite +      │ │
                           │  │         │ templates     │ │
                           │  └─────────┴───────────────┘ │
                           └──────────────────────────────┘
                                          │
                                    SQLite (dev) / Supabase Postgres (soutenance)
```

## Scanner plugins (tous réels, gratuits, headless)

| Rôle du cahier des charges | Outil réel intégré |
|---|---|
| KageSec (DAST principal) | **OWASP ZAP** — baseline / full scan via `ghcr.io/zaproxy/zaproxy:stable` |
| ECLIPSE (recon + WAF) | **passive** (headers/TLS/cookies/CORS) + **wafw00f** + **Nikto** (audit SSL/TLS intégré au plugin passif) |
| CyberScan Pro (couverture + JWT) | **Nuclei** + **JWT analyzer** (PyJWT : alg=none, confusion HS/RS, expiration) |

Un scanner absent de la machine est marqué `unavailable` dans le rapport — les autres continuent (résilience).

## Quickstart

### 1. Cible de test (Docker requis)

```bash
docker compose up -d juice-shop   # http://localhost:3000
```

### 2. Backend

```bash
cd backend
python -m venv .venv && .venv\Scripts\activate   # Windows
pip install -r requirements.txt
copy .env.example .env                            # optionnel, sans clés ça marche
uvicorn app.main:app --reload --port 8000
# docs : http://localhost:8000/docs
```

Pour activer ZAP : installer Docker Desktop (WSL2) puis `docker pull ghcr.io/zaproxy/zaproxy:stable`.
Nuclei : `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` (ou binaire GitHub releases).
Sans ces outils, les plugins sont marqués `unavailable` et le scan continue (résilience).

### 3. Veille NVD (optionnel)

```bash
python -m app.veille.fetch_nvd --days 7
```

### 4. Dashboard

```bash
cd dashboard
npm install && npm run dev       # http://localhost:3000
npm run build && npm start       # production locale
```

Sans `NEXT_PUBLIC_API_URL`, le dashboard tourne en **mode démo** (données Juice Shop embarquées — ce que le jury verra sur Vercel).
Avec `NEXT_PUBLIC_API_URL=http://localhost:8000`, le formulaire « Nouveau scan » appelle le vrai backend.
Design : système maison papier/encre/accent signal — Fraunces + Manrope + JetBrains Mono (aucune librairie UI).

## Livrables PFE

- [x] Plan architecture validé (cf. `docs/PLAN.md`)
- [ ] Backend FastAPI + plugins + résilience
- [ ] Couche IA (heuristique hors-ligne + Groq/Gemini)
- [ ] Module veille NVD
- [ ] Dashboard Next.js (design system papier/encre/accent signal)
- [ ] Benchmarks Juice Shop (temps de scan, FP avant/après IA)
- [ ] Mémoire + rapport PDF

## Références outils

- OWASP ZAP — https://www.zaproxy.org/
- Nuclei — https://github.com/projectdiscovery/nuclei
- wafw00f — https://github.com/EnableSecurity/wafw00f
- NVD API 2.0 — https://nvd.nist.gov/developers/vulnerabilities
- OWASP Juice Shop — https://owasp.org/www-project-juice-shop/
