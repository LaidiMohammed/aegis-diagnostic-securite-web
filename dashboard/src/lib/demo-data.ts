// Données embarquées — VRAI scan AEGIS #10 contre OWASP Juice Shop (http://localhost:3000),
// exporté du backend (findings, verdicts IA, veille NVD réelle). Utilisé quand le backend est
// injoignable (Jury — /rapport et /resultats restent fidèles aux résultats réels du 07/11/2026).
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
  id: 10,
  target: "http://localhost:3000",
  mode: "baseline",
  authorization_ref: "AUTH-JS-2026-001",
  actor: "analyste",
  status: "completed",
  created_at: "2026-11-07T17:01:49+00:00",
  duration: "2m28s",
  notes: "passive: ok | nuclei: ok | zap natif: ok (5 alertes) | finding manuel: SQLi bypass /rest/user/login — 12 findings, 8 confirmés (1 critique), synthèse IA + rating C",
};

export const demoFindings: DemoFinding[] = [
  {
    id: 37,
    source: 'manuel',
    title: "SQLi - contournement d'authentification /rest/user/login",
    severity: 'critical',
    cve: null,
    url: "http://localhost:3000/rest/user/login",
    verdict: 'confirme',
    confidence: 0.95,
    rationale: "SQLi confirmee : le backend authentifie malgre un mot de passe invalide  -  injection directe dans la requete SQL du login (SQLite). Bypass obtenu avec le payload OR 1=1--.",
    request: "POST /rest/user/login HTTP/1.1\nContent-Type: application/json\n\n{\"email\":\"' OR 1=1--\",\"password\":\"x\"}",
    response: "HTTP/1.1 200 OK\n{\"authentication\":{\"token\":\"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9....\"}}\n\nControle : login legitime (nobody@exemple.com) -> HTTP 401 'Invalid email or password.'",
  },
  {
    id: 26,
    source: 'passive',
    title: "Content-Security-Policy manquant",
    severity: 'medium',
    cve: null,
    url: "http://localhost:3000/",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET / HTTP/1.1\nHost: localhost",
    response: "200 OK  -  en-tete absent : content-security-policy\n\naccess-control-allow-origin: *\nx-content-type-options: nosniff\nx-frame-options: SAMEORIGIN\nfeature-policy: payment 'self'\nx-recruiting: /#/jobs\naccept-ranges: bytes\ncache-control: public, max-age=0\nlast-modified: Sat, 07 Nov 2026 16:54:23 GMT\netag: W/\"2721-1a1b6eec454\"\ncontent-type: text/html; charset=UTF-8\nvary: Accept-Encoding\ncontent-encoding: gzip\ndate: Sat, 07 Nov 2026 17:01:50 GMT\nconnection: keep-alive\nkeep-alive: timeout=5\ntransfer-encoding: chunked",
  },
  {
    id: 31,
    source: 'passive',
    title: "Pas de redirection HTTP  HTTPS",
    severity: 'medium',
    cve: null,
    url: "http://localhost:3000",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET / HTTP/1.1",
    response: "HTTP 200 sans Location https://",
  },
  {
    id: 32,
    source: 'zap',
    title: "Content Security Policy (CSP) Header Not Set",
    severity: 'medium',
    cve: null,
    url: "http://localhost:3000",
    verdict: 'incertain',
    confidence: 0.5,
    rationale: "Evidence presente mais sans marqueur discriminant  -  verification manuelle requise.",
    request: "GET http://localhost:3000\nparam:",
    response: "<p>Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page  -  covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.</p>",
  },
  {
    id: 33,
    source: 'zap',
    title: "Cross-Domain Misconfiguration",
    severity: 'medium',
    cve: null,
    url: "http://localhost:3000/chunk-1qQQGal7.js",
    verdict: 'incertain',
    confidence: 0.5,
    rationale: "Evidence presente mais sans marqueur discriminant  -  verification manuelle requise.",
    request: "GET http://localhost:3000/chunk-1qQQGal7.js\nparam:",
    response: "Access-Control-Allow-Origin: *",
  },
  {
    id: 27,
    source: 'passive',
    title: "Referrer-Policy manquant",
    severity: 'low',
    cve: null,
    url: "http://localhost:3000/",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET / HTTP/1.1\nHost: localhost",
    response: "200 OK  -  en-tete absent : referrer-policy\n\naccess-control-allow-origin: *\nx-content-type-options: nosniff\nx-frame-options: SAMEORIGIN\nfeature-policy: payment 'self'\nx-recruiting: /#/jobs\naccept-ranges: bytes\ncache-control: public, max-age=0\nlast-modified: Sat, 07 Nov 2026 16:54:23 GMT\netag: W/\"2721-1a1b6eec454\"\ncontent-type: text/html; charset=UTF-8\nvary: Accept-Encoding\ncontent-encoding: gzip\ndate: Sat, 07 Nov 2026 17:01:50 GMT\nconnection: keep-alive\nkeep-alive: timeout=5\ntransfer-encoding: chunked",
  },
  {
    id: 28,
    source: 'passive',
    title: "Permissions-Policy manquant",
    severity: 'low',
    cve: null,
    url: "http://localhost:3000/",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET / HTTP/1.1\nHost: localhost",
    response: "200 OK  -  en-tete absent : permissions-policy\n\naccess-control-allow-origin: *\nx-content-type-options: nosniff\nx-frame-options: SAMEORIGIN\nfeature-policy: payment 'self'\nx-recruiting: /#/jobs\naccept-ranges: bytes\ncache-control: public, max-age=0\nlast-modified: Sat, 07 Nov 2026 16:54:23 GMT\netag: W/\"2721-1a1b6eec454\"\ncontent-type: text/html; charset=UTF-8\nvary: Accept-Encoding\ncontent-encoding: gzip\ndate: Sat, 07 Nov 2026 17:01:50 GMT\nconnection: keep-alive\nkeep-alive: timeout=5\ntransfer-encoding: chunked",
  },
  {
    id: 29,
    source: 'passive',
    title: "CORS : origine arbitraire acceptee",
    severity: 'low',
    cve: null,
    url: "http://localhost:3000/",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET / HTTP/1.1\nOrigin: https://passive-check.invalid",
    response: "Access-Control-Allow-Origin: *",
  },
  {
    id: 30,
    source: 'passive',
    title: "robots.txt expose (indice de surface)",
    severity: 'info',
    cve: null,
    url: "http://localhost:3000/robots.txt",
    verdict: 'confirme',
    confidence: 0.8,
    rationale: "Constat objectif verifiable dans la preuve fournie.",
    request: "GET /robots.txt HTTP/1.1",
    response: "User-agent: *\nDisallow: /ftp",
  },
  {
    id: 34,
    source: 'zap',
    title: "Information Disclosure - Suspicious Comments",
    severity: 'info',
    cve: null,
    url: "http://localhost:3000/chunk-1qQQGal7.js",
    verdict: 'incertain',
    confidence: 0.5,
    rationale: "Evidence presente mais sans marqueur discriminant  -  verification manuelle requise.",
    request: "GET http://localhost:3000/chunk-1qQQGal7.js\nparam:",
    response: "SELECT",
  },
  {
    id: 35,
    source: 'zap',
    title: "Modern Web Application",
    severity: 'info',
    cve: null,
    url: "http://localhost:3000",
    verdict: 'confirme',
    confidence: 0.85,
    rationale: "Contenu script reflete dans la reponse  -  preuve concrete.",
    request: "GET http://localhost:3000\nparam:",
    response: "<script>\n    window.addEventListener(\"load\", function(){\n      window.cookieconsent.initialise({\n        \"palette\": {\n          \"popup\": { \"background\": \"var(--theme-primary)\", \"text\": \"var(--theme-text)\" },\n          \"button\": { \"background\": \"var(--theme-accent)\", \"text\": \"var(--theme-text)\" }\n        },\n        \"theme\": \"classic\",\n        \"position\": \"bottom-right\",\n        \"content\": { \"message\": \"This website uses fruit cookies to ensure you get the juiciest tracking experience.\", \"dismiss\": \"Me want it!\", \"link\": \"But me wait!\", \"href\": \"https://www.youtube.com/watch?v=9PnbKL3wuH4\" }\n      })});\n  </script>",
  },
  {
    id: 36,
    source: 'zap',
    title: "User Agent Fuzzer",
    severity: 'info',
    cve: null,
    url: "http://localhost:3000/assets",
    verdict: 'incertain',
    confidence: 0.5,
    rationale: "Evidence presente mais sans marqueur discriminant  -  verification manuelle requise.",
    request: "GET http://localhost:3000/assets\nparam: Header User-Agent",
    response: "<p>Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.</p>",
  },
];

export const demoCves = [
  { cve_id: "CVE-2025-55187", cvss: 9.9, severity: "CRITICAL", cwes: "CWE-269", published: "2025-11-04", template_available: false,
    description: "DriveLock 24.1.4/24.2.5/25.1.2 : élévation de privilèges via une mauvaise gestion des accès." },
  { cve_id: "CVE-2025-57601", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-798", published: "2025-11-06", template_available: false,
    description: "AiKaan Cloud Controller : clé SSH privée unique en dur et utilisateur proxyuser pour l'accès terminal à distance." },
  { cve_id: "CVE-2025-57432", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-306", published: "2025-10-30", template_available: true,
    description: "Blackmagic Web Presenter 3.3 : service Telnet non authentifié sur le port 9977 acceptant des commandes." },
  { cve_id: "CVE-2025-57441", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-200", published: "2025-10-30", template_available: true,
    description: "Blackmagic ATEM Mini Pro 2.7 : exposition non authentifiée des configurations appareil et flux." },
  { cve_id: "CVE-2024-4741", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-787", published: "2024-10-08", template_available: true,
    description: "OpenSSL SSL_free_buffers : libération du tampon SSL avec accès hors limites de la mémoire." },
  { cve_id: "CVE-2025-9230", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-787", published: "2025-10-14", template_available: false,
    description: "OpenSSL : déchiffrement de messages CMS chiffrés par mot de passe pouvant déclencher un accès mémoire invalide." },
  { cve_id: "CVE-2025-52053", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-77", published: "2025-10-08", template_available: true,
    description: "TOTOLINK X6000R 9.4.0cu.1360_B20241207 : injection de commande OS non authentifiée." },
  { cve_id: "CVE-2023-38545", cvss: 9.8, severity: "CRITICAL", cwes: "CWE-120", published: "2023-10-11", template_available: true,
    description: "curl < 8.4.0 : débordement de tas dans le SOCKS5 — RCE lors d'une requête via proxy." },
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
