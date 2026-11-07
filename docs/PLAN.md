# PLAN — PROJET B : Plateforme de Diagnostic de Sécurité Web

## Corrections par rapport au cahier des charges initial

| Spec initial | Réalité | Décision |
|---|---|---|
| KageSec, ECLIPSE, CyberScan Pro | Outils publics introuvables tels que décrits | Substitution : OWASP ZAP (DAST), wafw00f+Nmap+Nikto (recon), Nuclei + JWT analyzer |
| Streamlit/Flask | Dashboard à rendre "human-made" | Next.js 15 + Tailwind v4 (design system maison) |
| Supabase obligatoire | Frugalité pour le dev | SQLite en dev, Supabase Postgres via `DATABASE_URL` pour la soutenance |
| HF Spaces | Backend impossible (Docker requis) | Dashboard sur Vercel + backend local (tunnel ngrok en démo live) |
| LLM toujours disponible | Aucune clé au démarrage | Validateur heuristique hors-ligne + Groq/Gemini pluggeables |

## 14 semaines

| S | Contenu | Jalon |
|---|---|---|
| 1–2 | Scaffold, docker-compose Juice Shop, scope.txt, vérif outils | Scan ZAP + Nuclei manuels OK |
| 3 | Benchmark manuel (temps, findings, FP) | Tableau comparatif initial |
| 4–5 | Orchestrateur : plugins ZAP/Nuclei, normalisation, dédup, SQLite | POST /scan end-to-end |
| 6 | + plugins wafw00f/Nmap/Nikto/JWT, timeouts, isolation d'échec | 6+ plugins |
| 7 | API complète + audit + tests pytest | Backend MVP |
| 8–9 | Couche LLM (validation + synthèse) + fallback heuristique | IA opérationnelle |
| 10 | Module veille NVD + scheduler + GET /cve/latest | Veille quotidienne |
| 11 | Benchmarks FP avant/après | Chiffres mémoire |
| 12–13 | Dashboard Next.js complet + export PDF | Démo fonctionnelle |
| 14 | Vercel + mémoire PDF | Livrables |
