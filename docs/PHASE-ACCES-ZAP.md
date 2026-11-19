# Phase d'accès — scan ZAP authentifié (preuve technique)

Date : 19/11/2026
Cible : `http://localhost:3000` (OWASP Juice Shop — laboratoire autorisé, référence `OWN-LAB`)
Outil : OWASP ZAP 2.17.0 (daemon, `127.0.0.1:8090`)
Objectif : démontrer qu'AEGIS/ZAP peut auditer des **zones protégées** après authentification, et pas seulement la surface publique.

---

## 1. Compte de test et jeton

| Élément | Valeur |
|---|---|
| Compte | `admin@juice-sh.op` |
| Mot de passe | `admin123` (compte de démonstration Juice Shop) |
| Login | `POST /rest/user/login` → HTTP 200, JWT RS256 (`authentication.token`) |
| En-tête utilisé | `Authorization: Bearer <JWT>` |

Le JWT Juice Shop ne porte pas de claim `exp` : il reste valide pendant la durée de la campagne.

---

## 2. Pourquoi une injection de header plutôt que l'auth native ZAP

- L'authentification **JSON-based** de ZAP sait envoyer le POST de login et gérer les cookies de session, mais **ne propage pas un Bearer JWT** dans les requêtes suivantes.
- L'authentification **Script-based** nécessite un moteur de script (GraalJS/Nashorn), absent de cette installation.
- Solution retenue, documentée par ZAP (« Handling Authentication Yourself ») : **règle Replacer** `REQ_HEADER` qui ajoute `Authorization: Bearer <JWT>` à toutes les requêtes dont l'URL correspond à `http://localhost:3000.*`.

C'est une authentification **réelle** : le jeton est obtenu par un vrai login, et ZAP le renvoie au serveur à chaque requête.

---

## 3. Preuve d'accès (avant / après)

| Requête | Sans le header | Avec ZAP + Replacer |
|---|---|---|
| `GET /rest/user/authentication-details` | **401** `No Authorization header was found` | **200** + liste des 13 comptes (admin inclus) |
| `GET /rest/user/whoami` | 401 | **200** |
| `GET /rest/basket/1` | 401 | **200** |
| `GET /api/Users` | 401 | **200** |
| `GET /api/Feedbacks` | 401 | **200** |
| `GET /api/Products` | 401 | **200** |
| `GET /rest/admin/application-configuration` | 401 | **200** |

12 endpoints protégés ont été validés en HTTP 200 via ZAP.

---

## 4. Périmètre et couverture

- Contexte ZAP : `JuiceShop` (include `http://localhost:3000.*`), contexte en scope.
- **Spider authentifié** : 49 URLs découvertes.
- **Scan actif authentifié** : **1 769 messages** inspectés.
- Alertes ZAP : **152** (instances confondues).

### Répartition

| Risque | Nombre |
|---|---|
| High | 1 |
| Medium | 70 |
| Low | 13 |
| Informational | 68 |

### Alertes principales

| Risque | Alerte | Occurrences |
|---|---|---|
| High | **SQL Injection** | 1 |
| Medium | Cross-Domain Misconfiguration (CORS `*`) | 49 |
| Medium | Content Security Policy (CSP) Header Not Set | 21 |
| Low | Application Error Disclosure | 7 |
| Low | Timestamp Disclosure - Unix | 5 |
| Info | User Agent Fuzzer | 60 |

---

## 5. Vulnérabilité confirmée — injection SQL

Alerte ZAP :

- `pluginId` **40018**, `CWE-89`, risque **High**, confiance *Low*
- URL : `http://localhost:3000/rest/products/search?q=apple%27`
- Paramètre : `q` — attaque : `apple'`
- Évidence ZAP : `HTTP/1.1 500 Internal Server Error`

Vérification manuelle (deux preuves indépendantes) :

1. **Erreur SQL explicite**
   - `GET /rest/products/search?q=apple` → **200**
   - `GET /rest/products/search?q=apple'` → **500** avec `SQLITE_ERROR: near "'%'": syntax error`
2. **Contournement d'authentification**
   - `POST /rest/user/login` avec `{"email":"' OR 1=1--","password":"x"}` → **200** + JWT admin
   - Login avec mauvais mot de passe → **401**

Impact : fuite de données et prise de contrôle de compte.

---

## 6. Intégration AEGIS

- Finding manuel **#127** créé sur le scan **#22** (source `manuel`, verdict `confirme`, sévérité `critical`), avec requête/réponse en preuve.
- Résultat du scan #22 après intégration : **12 findings** (1 critique, 4 moyennes, 3 basses, 4 info), **5 confirmés**, score **65/100 → C**.
- Rapport PDF : `reports/aegis-scan-22-rapport-final.pdf`
- Sauvegarde brute des alertes : `reports/evidence/zap-auth-juiceshop-alerts.json`

---

## 7. Limites assumées

- La confiance ZAP sur la SQLi est *Low* (détection par erreur serveur) : elle a été **confirmée manuellement**, d'où le verdict `confirme`.
- Aucune alerte XSS active : Juice Shop est une SPA Angular ; le spider classique n'exécute pas le JavaScript, et la XSS DOM du laboratoire sort du périmètre du scan actif HTTP. Une campagne dédiée (navigateur headless / AJAX spider) serait nécessaire — piste d'amélioration documentée.
- L'injection de header est liée à la campagne : le jeton n'est jamais écrit dans le rapport ni dans les findings (données de preuve expurgées).

---

## 8. Reproductibilité (API ZAP)

```text
1. POST /rest/user/login                          → récupérer authentication.token
2. /JSON/context/action/newContext?contextName=JuiceShop
3. /JSON/context/action/includeInContext?contextName=JuiceShop&regex=http://localhost:3000.*
4. /JSON/replacer/action/addRule?description=AEGIS+Bearer+JWT&enabled=true
      &matchType=REQ_HEADER&matchRegex=false&matchString=Authorization
      &replacement=Bearer+<JWT>&url=http://localhost:3000.*
5. /JSON/core/action/accessUrl?url=http://localhost:3000/rest/user/authentication-details  → 200
6. /JSON/spider/action/scan?url=http://localhost:3000&recurse=true&contextName=JuiceShop
7. /JSON/ascan/action/scan?url=http://localhost:3000&recurse=true&inScopeOnly=true
8. /JSON/core/view/alerts?baseurl=http://localhost:3000
```
