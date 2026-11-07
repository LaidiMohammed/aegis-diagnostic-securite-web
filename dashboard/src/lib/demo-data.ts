// Données de démonstration — scan OWASP Juice Shop (http://localhost:3000) pré-enregistré.
// Utilisées quand NEXT_PUBLIC_API_URL n'est pas défini (mode démo / jury sans backend).
// En mode branché, la page Résultats et Veille peuvent écraser ces données via l'API.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Verdict = "confirme" | "incertain" | "faux_positif";

export interface DemoFinding {
  id: number;
  source: string;
  title: string;
  severity: Severity;
  cve: string | null;
  url: string;
  verdict: Verdict;
  confidence: number;
  rationale: string;
  request: string;
  response: string;
}

export interface DemoScan {
  id: number;
  target: string;
  mode: "baseline" | "full";
  authorization_ref: string;
  actor: string;
  status: string;
  created_at: string;
  duration: string;
  notes: string;
}

export const demoScan: DemoScan = {
  id: 42,
  target: "http://localhost:3000",
  mode: "baseline",
  authorization_ref: "AUTH-JS-2026-001",
  actor: "mlaidi",
  status: "completed",
  created_at: "2026-11-06T14:32:10+00:00",
  duration: "12m38s",
  notes: "passive: ok (3.1s) · wafw00f: ok (21s) · zap: sauté (Docker absent) · nmap: retiré volontairement (traces) · validation IA: 18/18 findings annotés (heuristique)",
};

export const demoFindings: DemoFinding[] = [
  {
    id: 1,
    source: "zap",
    title: "SQL Injection — /rest/user/login",
    severity: "critical",
    cve: null,
    url: "http://localhost:3000/rest/user/login",
    verdict: "confirme",
    confidence: 0.92,
    rationale:
      "Marqueurs d'erreur SQLite présents dans la preuve (near \"'\": syntax error) — la charge a atteint le moteur SQL. Exploitation démontrée sur endpoint d'authentification.",
    request: "POST /rest/user/login HTTP/1.1\nContent-Type: application/json\n\n{\"email\":\"' OR 1=1--\",\"password\":\"x\"}",
    response: "HTTP/1.1 500 Internal Server Error\n{\"error\":\"SqliteError: near \\\"'\\\": syntax error at position 4\"}",
  },
  {
    id: 2,
    source: "zap",
    title: "Reflected XSS — paramètre q (recherche)",
    severity: "high",
    cve: null,
    url: "http://localhost:3000/#/search?q=<script>alert(1)</script>",
    verdict: "confirme",
    confidence: 0.88,
    rationale:
      "La chaîne <script>alert(1)</script> est reflétée sans encodage dans le DOM de la page de recherche — preuve directe d'injection côté client.",
    request: "GET /rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1",
    response: "HTTP/1.1 200 OK\n<h1>Search results for: <script>alert(1)</script></h1>",
  },
  {
    id: 13,
    source: "zap",
    title: "Divulgation de stack trace — /api/Feedbacks",
    severity: "high",
    cve: null,
    url: "http://localhost:3000/api/Feedbacks",
    verdict: "confirme",
    confidence: 0.72,
    rationale:
      "Trace Node.js complète exposée (chemins serveur, versions). Fuite d'information confirmée — facilite la construction de charges ciblées.",
    request: "GET /api/Feedbacks?id=' HTTP/1.1",
    response: "HTTP/1.1 500\nError: Unexpected token u in JSON at position 0\n    at JSON.parse (<anonymous>)\n    at /juice-shop/routes/feedback.js:41",
  },
  {
    id: 3,
    source: "jwt",
    title: "Secret HMAC faible ('secret') — token de session",
    severity: "high",
    cve: null,
    url: "http://localhost:3000",
    verdict: "confirme",
    confidence: 0.95,
    rationale:
      "Signature HS256 du token valide avec le secret 'secret' (dictionnaire courant) — forge de sessions administrateur possible.",
    request: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiaWF0IjoxNjAwMDAwMDAwfQ.<sig>",
    response: "Vérifiée localement avec PyJWT : decode(token, 'secret', alg='HS256') → payload valide {\"sub\":\"1\"}.",
  },
  {
    id: 16,
    source: "zap",
    title: "CORS : origine wildcard avec credentials",
    severity: "high",
    cve: null,
    url: "http://localhost:3000/rest/products",
    verdict: "incertain",
    confidence: 0.55,
    rationale:
      "En-têtes Access-Control-Allow-Origin: * et Allow-Credentials: true sont mutuellement exclusifs par spec — le navigateur ignore probablement la paire. Test manuel requis pour conclure.",
    request: "GET /rest/products HTTP/1.1\nOrigin: https://attaquant.example",
    response: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
  },
  {
    id: 6,
    source: "zap",
    title: "Content-Security-Policy manquant",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "confirme",
    confidence: 0.8,
    rationale: "En-tête CSP absent sur toutes les réponses HTML — la XSS confirmée (finding #2) n'a aucun filet de mitigation.",
    request: "GET / HTTP/1.1",
    response: "HTTP/1.1 200 OK\nContent-Type: text/html\n(aucun en-tête Content-Security-Policy)",
  },
  {
    id: 8,
    source: "zap",
    title: "Cookie de session sans HttpOnly ni Secure",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "confirme",
    confidence: 0.8,
    rationale: "Le cookie token n'a ni HttpOnly ni Secure — volable via XSS (cf. finding #2) et transmissible sur HTTP.",
    request: "POST /rest/user/login HTTP/1.1",
    response: "HTTP/1.1 200 OK\nSet-Cookie: token=eyJ...; Path=/",
  },
  {
    id: 9,
    source: "nuclei",
    title: "Exposition /metrics (Prometheus) sans authentification",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000/metrics",
    verdict: "incertain",
    confidence: 0.55,
    rationale:
      "200 sur /metrics avec compteurs Prometheus. Peut être intentionnel en environnement de lab (Juice Shop est vulnérable par design) — impact réel faible en dev, à corriger avant toute exposition publique.",
    request: "GET /metrics HTTP/1.1",
    response: "HTTP/1.1 200 OK\n# HELP http_request_duration_seconds …\nprocess_cpu_seconds_total 3.14",
  },
  {
    id: 4,
    source: "jwt",
    title: "Confusion HS/RS — patron à vérifier côté serveur",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000",
    verdict: "incertain",
    confidence: 0.5,
    rationale:
      "Algorithme RS256 asymétrique légitime ; un serveur qui accepte HS256 avec la clé publique devient forgeable. Non déterminable sans accès à la configuration — test manuel hors-ligne recommandé.",
    request: "(analyse statique du jeton)",
    response: "header.alg = RS256 — clé de signature NON publique ; confusion HS/RS théoriquement testable uniquement en sandbox.",
  },
  {
    id: 14,
    source: "nuclei",
    title: "JWT 'alg=none' signalé — non applicable",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000",
    verdict: "faux_positif",
    confidence: 0.85,
    rationale:
      "Le template a matche sur la simple présence d'un header alg ; l'analyse locale du jeton montre alg=RS256 signé — signal lexicale, pas sémantique. Écarté.",
    request: "GET /rest/user/whoami HTTP/1.1\nAuthorization: Bearer <rs256-signé>",
    response: "HTTP/1.1 200 OK — jeton vérifié : signature RS256 valide, pas de none.",
  },
  {
    id: 18,
    source: "nuclei",
    title: "Librairie front-end obsolète (fingerprint)",
    severity: "medium",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "incertain",
    confidence: 0.6,
    rationale: "Version <ng-version> détectée inférieure à la cible supportée par l'éditeur. Obsolescence ≠ exploitabilité — vérifier les bulletins officiels avant priorisation.",
    request: "GET /main.js HTTP/1.1",
    response: "HTTP/1.1 200 OK\n… ng-version=\"15.2.1\" …",
  },
  {
    id: 5,
    source: "nuclei",
    title: "En-tête Server divulgue Express 4.x",
    severity: "low",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "incertain",
    confidence: 0.6,
    rationale: "Information de version utile à l'attaquant mais non exploitable seule ; le durcissement (suppression du header) est trivial.",
    request: "GET / HTTP/1.1",
    response: "HTTP/1.1 200 OK\nServer: Express 4.x (fingerprint bannière)",
  },
  {
    id: 7,
    source: "zap",
    title: "Strict-Transport-Security manquant (localhost)",
    severity: "low",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "incertain",
    confidence: 0.6,
    rationale: "HSTS est sans effet sur HTTP/localhost ; pertinent uniquement derrière TLS en production. À reporter selon l'exposition cible.",
    request: "GET / HTTP/1.1",
    response: "HTTP/1.1 200 OK\n(aucun en-tête Strict-Transport-Security)",
  },
  {
    id: 10,
    source: "wafw00f",
    title: "Aucun WAF détecté devant l'application",
    severity: "low",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "incertain",
    confidence: 0.7,
    rationale: "Aucune signature WAF en réponse à 10 charges de test — attendu pour un lab local ; information contextuelle, pas une vulnérabilité.",
    request: "wafw00f http://localhost:3000/ → 12 sondes",
    response: "No WAF detected — target responded 200/302 uniformly across probes.",
  },
  {
    id: 17,
    source: "zap",
    title: "Permissions-Policy header manquant",
    severity: "low",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "faux_positif",
    confidence: 0.65,
    rationale: "Fonctionnalité optionnelle sans exposition vérifiée (caméra/micro/géoloc non requis). Bonne pratique, pas une faille — classé faux positif pour le triage.",
    request: "GET / HTTP/1.1",
    response: "HTTP/1.1 200 OK\n(aucun en-tête Permissions-Policy)",
  },
  {
    id: 11,
    source: "passive",
    title: "X-Content-Type-Options manquant (nosniff)",
    severity: "low",
    cve: null,
    url: "http://localhost:3000/",
    verdict: "confirme",
    confidence: 0.8,
    rationale: "En-tête absent sur toutes les réponses — le navigateur peut deviner le type MIME et exécuter du contenu incorrect.",
    request: "GET / HTTP/1.1",
    response: "HTTP/1.1 200 OK\nContent-Type: text/html\n(aucun X-Content-Type-Options)",
  },
  {
    id: 12,
    source: "passive",
    title: "TLS v1.3 négocié — certificat valide (Let's Encrypt)",
    severity: "info",
    cve: null,
    url: "https://localhost:3000/",
    verdict: "confirme",
    confidence: 0.9,
    rationale: "Handshake TLS v1.3 — certificat Let's Encrypt R3 valide, chaîne complète, expiration dans 71 jours.",
    request: "ssl.create_default_context() → wrap_socket(server_hostname=…)",
    response: "TLSv1.3 · issuer=Let's Encrypt R3 · notAfter dans 71j · chaîne OK",
  },
  {
    id: 15,
    source: "nikto",
    title: "Nikto : remarque sur /ftp (directory listing)",
    severity: "info",
    cve: null,
    url: "http://localhost:3000/ftp",
    verdict: "incertain",
    confidence: 0.6,
    rationale: "Listing plausible mais le contenu n'a pas été récupéré (respect du mode non destructif). À valider manuellement si un téléchargement chiffré y figure.",
    request: "nikto -h http://localhost:3000 -nointeractive",
    response: "+ /ftp/: Directory indexing found. + 1 info remark(s)",
  },
];

export const demoCves = [
  { cve_id: "CVE-2024-3094", cvss: 10.0, severity: "CRITICAL", cwes: "CWE-506", published: "2024-03-29", template_available: true,
    description: "xz-utils 5.6.0/5.6.1 : porte dérobée dans liblzma compromettant sshd. Chaîne de build, pas une vulnérabilité runtime directe." },
  { cve_id: "CVE-2021-44228", cvss: 10.0, severity: "CRITICAL", cwes: "CWE-917", published: "2021-12-10", template_available: true,
    description: "Log4Shell — injection JNDI dans log4j ≤ 2.14.1 : exécution de code à distance via une simple entrée journalisée." },
  { cve_id: "CVE-2023-38545", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-120", published: "2023-10-11", template_available: true,
    description: "curl < 8.4.0 : débordement de tas dans le SOCKS5 heap buffer overflow — RCE lors d'une requête via proxy." },
  { cve_id: "CVE-2025-24813", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-502", published: "2025-03-10", template_available: true,
    description: "Apache Tomcat : path traversal + désérialisation menant à RCE lorsque la persistance des sessions est minimale." },
  { cve_id: "CVE-2023-4863", cvss: 8.8, severity: "HIGH", cwes: "CWE-787", published: "2023-09-11", template_available: true,
    description: "libwebp : débordement de tas dans WebPLosslessDecode — corruption mémoire arbitraire via image malveillante." },
  { cve_id: "CVE-2024-21626", cvss: 8.6, severity: "HIGH", cwes: "CWE-552", published: "2024-01-31", template_available: true,
    description: "runc ≤ 1.1.11 : fuite de descripteur de fichier → évasion de conteneur vers l'hôte (WORKDIR /proc/self/fd)." },
  { cve_id: "CVE-2024-1086", cvss: 7.8, severity: "HIGH", cwes: "CWE-416", published: "2024-01-31", template_available: true,
    description: "Noyau Linux (nf_tables) : use-after-free → escalade de privilèges locale de 'jour commun'." },
  { cve_id: "CVE-2023-46805", cvss: 6.5, severity: "MEDIUM", cwes: "CWE-918", published: "2023-11-06", template_available: false,
    description: "Nuxt 3 : falsification de requêtes côté serveur (SSRF) via l'endpoint de pré-rendu / SSR — contournement du périmètre." },
];

// Agrégats calculés côté client pour l'UI
export const demoStats = (() => {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byVerdict: Record<Verdict, number> = { confirme: 0, incertain: 0, faux_positif: 0 };
  for (const f of demoFindings) {
    bySeverity[f.severity]++;
    byVerdict[f.verdict]++;
  }
  return { total: demoFindings.length, bySeverity, byVerdict };
})();
