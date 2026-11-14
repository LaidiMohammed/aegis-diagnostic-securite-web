# AUTORISATION DE TESTS DE SÉCURITÉ
# À imprimer, remplir et faire signer par le propriétaire du site avant tout scan actif.

**Date** : ____________________

**Document de référence** : scope.txt (fichier de périmètre AEGIS — copie jointe)

**Cibles couvertes** (dénomination technique, pas d'URL publique) :
- [ ] Juice Shop (OWASP) — http://localhost:3000 — cible d'entraînement
- [ ] Site école : ____________________
- [ ] Site personnel : ____________________
- [ ] Autre : ____________________

**Type de tests autorisés** :
- [ ] Scan passif lecture seule (headers, cookies, TLS, CORS, robots.txt)
- [ ] Scan actif ZAP baseline (Spider + règles ciblées)
- [ ] Scan actif complet (full scan — AVANT de signer, vérifier :)
  - les données ne seront pas détruites
  - les tests ne seront pas utilisés pour autre chose que l'audit
- [ ] Validation IA des findings (Groq, heuristique, ou LLM externe)
- [ ] Veille NVD (récupération CVE API publique)

**Périmètre exclu** : tests DDoS, exploitation zero-day, tests sur des cibles non listées, aucun test sur des données personnelles.

**Responsabilités** : La plateforme AEGIS refuse automatiquement toute URL hors périmètre `scope.txt`. Chaque scan est horodaté et lié à cette autorisation via le champ `authorization_ref`.

**Signatures** :

Personne autorisant les tests : ____________________

Laidi Mohamed (étudiant / opérateur) : ____________________

**Référence dans scope.txt** : ____________________ (ligne facultative à ajouter dans `scope.txt` avec un commentaire `# autorisation № XXX`)

---

## Proforma — Checklist pour l'examinateur

| Preuve | Fichier/Dépôt |
|---|---|
| `scope.txt` avec cibles exactes | `projetsi2/scope.txt` |
| Audit log des scans | `/api/audit` (backend, base SQLite) |
| Rapport unifié | `/api/scan/{id}/report` (JSON/MD/HTML/PDF) |
| Code source | Git privé `aegis-diagnostic-securite-web` |
