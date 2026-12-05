# Changelog

**FR** Toutes les évolutions notables du paquet sont listées ici. Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le projet respecte le [versionnage sémantique](https://semver.org/lang/fr/).

**EN** All important changes of the package are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-05

### Corrigé / Fixed

- **FR** CSP : `default-src` n'est plus lu quand `script-src` existe, `'unsafe-inline'` est ignoré avec un nonce, un hash ou `'strict-dynamic'`, la casse ne compte plus et plusieurs politiques sont évaluées chacune.
  **EN** CSP: `default-src` is no longer read when `script-src` exists, `'unsafe-inline'` is ignored next to a nonce, hash or `'strict-dynamic'`, case no longer matters and several policies are each evaluated.
- **FR** `frame-ancestors *` (ou `https:`) ne compte plus comme une protection contre le clickjacking.
  **EN** `frame-ancestors *` (or `https:`) no longer counts as clickjacking protection.
- **FR** Une vulnérabilité OSV sans gravité connue est un avertissement, plus un échec, et les avis retirés sont ignorés.
  **EN** An OSV vulnerability with no known severity is a warning, no longer a failure, and withdrawn advisories are ignored.
- **FR** Le listage de répertoires n'affiche plus « OK » quand aucune requête n'a abouti.
  **EN** Directory listing no longer reports a pass when no request succeeded.
- **FR** La pagination OSV s'arrête après 20 pages ou sur un jeton répété.
  **EN** OSV pagination stops after 20 pages or on a repeated token.
- **FR** La page est décodée selon son charset, une page tronquée à 10 Mo est signalée, l'hôte IPv6 fonctionne pour le contrôle TLS.
  **EN** The page is decoded with its charset, a page cut at 10 MB is reported, and IPv6 hosts work for the TLS check.
- **FR** Une URL avec identifiant ou mot de passe est refusée, pour ne pas les recopier dans le rapport.
  **EN** A URL with a user name or password is refused, so they are not copied into the report.
- **FR** Un seul résultat par nom de cookie, `meta googlebot noindex` est détecté.
  **EN** One finding per cookie name, `meta googlebot noindex` is detected.
- **FR** Un dossier du site nommé comme une bibliothèque (`/vue/1.0.0/app.js`) n'est plus pris pour cette bibliothèque.
  **EN** A site folder named like a library (`/vue/1.0.0/app.js`) is no longer taken for that library.
- **FR** Node.js 22.18 minimum, nécessaire pour lancer les tests TypeScript.
  **EN** Node.js 22.18 minimum, needed to run the TypeScript tests.

### Modifié / Changed

- **FR** Fichiers sensibles, répertoires et requêtes OSV sont lancés en parallèle.
  **EN** Sensitive files, directories and OSV queries run in parallel.

## [0.1.0] - 2026-10-08

### Ajouté / Added

- **FR** Commande `site-audit <url>` avec `--only`, `--json`, `--fail-on` et `--timeout`, sortie en français avec un score sur 100 par axe, rapport JSON et codes de sortie pour la CI.
  **EN** `site-audit <url>` command with `--only`, `--json`, `--fail-on` and `--timeout`, French output with a score out of 100 per axis, JSON report and exit codes for CI.
- **FR** SEO : statut, redirections, passage de HTTP à HTTPS, title, meta description, h1, lang, viewport, canonical, noindex, robots.txt, sitemap, Open Graph, alt des images, temps de réponse, poids, compression, en-têtes de cache.
  **EN** SEO: status, redirects, HTTP to HTTPS redirect, title, meta description, h1, lang, viewport, canonical, noindex, robots.txt, sitemap, Open Graph, image alt, response time, size, compression, cache headers.
- **FR** Sécurité : HTTPS, certificat TLS (refusé par les navigateurs, expiration, émetteur, protocole), HSTS, CSP, nosniff, clickjacking, Referrer-Policy, Permissions-Policy, drapeaux des cookies, fuites d'informations techniques, contenu mixte, security.txt.
  **EN** Security: HTTPS, TLS certificate (refused by browsers, expiry, issuer, protocol), HSTS, CSP, nosniff, clickjacking, Referrer-Policy, Permissions-Policy, cookie flags, technical information leaks, mixed content, security.txt.
- **FR** Un certificat refusé qui bloque la page, directement ou après une redirection depuis HTTP, donne un rapport de sécurité au lieu d'un échec.
  **EN** A refused certificate that blocks the page, directly or after a redirect from HTTP, gives a security report instead of a failure.
- **FR** L'interception du HTTPS par un antivirus ou un proxy (Norton, Avast, Kaspersky, ESET, Bitdefender, Zscaler...) est signalée ; l'expiration et le protocole ne sont alors pas notés.
  **EN** HTTPS interception by an antivirus or proxy (Norton, Avast, Kaspersky, ESET, Bitdefender, Zscaler...) is reported; expiry and protocol are then not scored.
- **FR** Vulnérabilités : fichiers sensibles exposés avec protection contre les fausses 404, listing de dossier, meta generator, bibliothèques JavaScript vérifiées dans la base OSV (toutes les pages de résultats).
  **EN** Vulnerabilities: exposed sensitive files with soft 404 protection, directory listing, meta generator, JavaScript libraries checked against the OSV database (every page of results).
