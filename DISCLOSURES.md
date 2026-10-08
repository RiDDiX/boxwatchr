# Disclosures

This file covers privacy, credential storage, third-party software licenses, and security reporting for boxwatchr.

---

## Privacy and Data Handling

boxwatchr runs entirely on your own infrastructure. It connects to services you configure (your IMAP servers) and services bundled inside the container (rspamd, Redis, Unbound). It has no connection to any server operated by the upstream author (nulcraft) or by the maintainer of this fork.

- No analytics, telemetry, usage tracking, or error reporting of any kind is collected.
- Nobody involved in boxwatchr has any visibility into who is running it, how it is configured, or what email it processes.
- All data, including emails, processing logs, and configuration, stays on the host where the container runs.

boxwatchr and the services bundled with it make these connections to servers outside your own infrastructure:

- **Version check.** A request to the GitHub Releases API of this fork (`RiDDiX/boxwatchr`) to see whether a newer version is available, at most once an hour. It is subject to [GitHub's Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). No account data, email content, or identifying information is sent. It can be disabled in the application config.
- **DNS lookups.** rspamd checks senders, IP addresses and links in incoming mail against DNS blocklists (Spamhaus, URIBL and others). The bundled Unbound resolver sends these queries straight to the authoritative DNS servers, so the blocklist operators see the names being looked up, as they would for any mail server using their lists. DNS blocklists can be turned off on the rspamd page.
- **Blocklist feeds.** The feeds enabled on the Blocklists page are downloaded from their URLs on their refresh schedule, with a `boxwatchr/<version>` User-Agent. Two built-in feeds are enabled by default: disposable-email-domains (from GitHub) and StopForumSpam toxic domains (from stopforumspam.com). Disable them if you don't want these downloads.
- **rspamd version check.** The rspamd page asks the GitHub Releases API of `rspamd/rspamd` for the latest rspamd version, at most every 6 hours. It is skipped when the version check is disabled in the application config.

---

## Credential Storage

All passwords stored by boxwatchr are protected at rest.

- IMAP passwords are encrypted using Fernet symmetric encryption (provided by the `cryptography` library) before being written to the SQLite database. They are never stored in plaintext.
- The web dashboard password is stored as a PBKDF2-SHA256 hash with 600,000 iterations, never in plaintext.

The encryption key for IMAP passwords is a random Fernet key generated on first use and stored in `data/secret.key`, readable only by the user boxwatchr runs as. It is never transmitted outside the container. Anyone who can read both `data/secret.key` and the database can decrypt the stored IMAP passwords, so protect and back up the `data/` folder accordingly. If the key file is lost, the stored passwords cannot be recovered and have to be entered again.

---

## Third-Party Software

boxwatchr bundles the following third-party software. Each component is used as described and is covered by its own license.

### Python Dependencies

| Package | Version | License | Purpose |
|---|---|---|---|
| IMAPClient | 3.1.0 | BSD-3-Clause | IMAP connection management and IDLE push notifications |
| Flask | 3.1.3 | BSD-3-Clause | Web framework for the dashboard |
| Werkzeug | 3.1.9 | BSD-3-Clause | WSGI toolkit and request/response layer (Flask dependency) |
| Jinja2 | 3.1.6 | BSD-3-Clause | HTML templating engine for dashboard pages (Flask dependency) |
| MarkupSafe | 3.0.3 | BSD-3-Clause | Safe HTML escaping (Jinja2 dependency) |
| itsdangerous | 2.2.0 | BSD-3-Clause | Secure session cookie signing (Flask dependency) |
| click | 8.3.1 | BSD-3-Clause | CLI argument parsing (Flask dependency) |
| colorama | 0.4.6 | BSD-3-Clause | ANSI color output support on Windows (click dependency) |
| blinker | 1.9.0 | MIT | Signal/event dispatch (Flask dependency) |
| requests | 2.34.2 | Apache 2.0 | HTTP client for the rspamd API, blocklist feed downloads and the rspamd release check |
| urllib3 | 2.8.0 | MIT | HTTP connection pooling (requests dependency) |
| certifi | 2026.2.25 | MPL 2.0 | Mozilla CA certificate bundle for TLS verification (requests dependency) |
| charset-normalizer | 3.4.6 | MIT | HTTP response charset detection (requests dependency) |
| idna | 3.20 | BSD-3-Clause | Internationalized domain name handling (requests dependency) |
| cryptography | 50.0.2 | Apache 2.0 / BSD | Fernet symmetric encryption for IMAP password storage |
| tldextract | 5.3.1 | BSD-3-Clause | Extracts the registrable domain from email sender addresses for rule matching |
| filelock | 3.25.2 | MIT | File locking for tldextract's local TLD cache (tldextract dependency) |
| requests-file | 3.0.1 | Apache 2.0 | `file://` URL support used by tldextract for its offline TLD list (tldextract dependency) |

### Bundled Frontend Assets

These are served from the image itself. The dashboard does not load anything from a CDN.

| Component | Version | License | Purpose |
|---|---|---|---|
| Bootstrap | 5.3.3 | MIT | CSS framework and JavaScript components for the dashboard |
| Bootstrap Icons | 1.11.3 | MIT | Icon font used in the navigation and page headers |

### Bundled System Services

These services are installed into the Docker image at build time and run as background processes managed by Supervisor.

| Component | License | Purpose |
|---|---|---|
| Debian (trixie-slim) | Various (see [Debian license information](https://www.debian.org/legal/licenses/)) | Base container OS |
| rspamd | Apache 2.0 | Spam scoring engine; scores incoming messages and provides Bayes learning |
| Redis | BSD-3-Clause | In-memory data store used by rspamd to persist Bayes training data |
| Unbound | BSD-3-Clause | Local DNS resolver used by rspamd to query DNS blocklists without leaking queries to upstream resolvers |
| Supervisor | Repoze Public License | Process manager that starts and monitors all services inside the container |

---

## Security Vulnerabilities

To report a security vulnerability, please use [GitHub's private security advisory feature](https://github.com/RiDDiX/boxwatchr/security/advisories/new) rather than opening a public issue. This keeps the details private until a fix is available.

---

## No Warranty

boxwatchr is provided as-is under the GNU General Public License v3.0. There is no warranty of any kind, express or implied. The full license text is in [LICENSE](LICENSE).
