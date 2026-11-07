# AEGIS — Dashboard

Interface Next.js 16 + Tailwind v4 du PFE AEGIS (diagnostic de sécurité web continu).
Design system maison : papier teinté / encre / accent signal (`#E4572E`) — Fraunces, Manrope, JetBrains Mono.
Aucun composant UI tiers ; icônes absentes par choix (typographie uniquement).

## Développement

```bash
npm install
npm run dev          # http://localhost:3000
npm run build && npm start   # production locale
```

Sans `NEXT_PUBLIC_API_URL`, le dashboard tourne en **mode démo** (scan Juice Shop embarqué dans `src/lib/demo-data.ts`) — c'est ce que verra le jury sur Vercel.
Avec `NEXT_PUBLIC_API_URL=http://localhost:8000`, le formulaire « Nouveau scan » appelle le vrai backend FastAPI.

## Structure

- `src/app/` — Vue d'ensemble (`/`), Nouveau scan (`/nouveau-scan`), Résultats (`/resultats`, `/resultats/[id]`), Veille CVE (`/veille`), Rapport (`/rapport`)
- `src/components/` — `Sidebar`, `MobileNav`, `SeverityChip`, `Stamp` (verdict — élément signature)
- `public/images/ops-mesh.svg` — œuvre vectorielle « constellation réseau » (fond de la console, écran Vue d'ensemble) ; généré par `scripts/make-ops-mesh.py`, régénérable après retouche

Vérifier avant commit : `npm run build` puis `npm run lint`.
