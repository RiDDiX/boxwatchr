# Disclosures

This file covers privacy, credential storage, third-party software licenses, and security reporting for boxwatchr.

---

## Privacy and Data Handling

boxwatchr runs entirely on your own infrastructure. It connects to services you configure (your IMAP servers, and optionally notification channels, an SMTP server, identity providers and the lookup services below) and services bundled inside the container (rspamd, Redis, Unbound). It has no connection to any server operated by the upstream author (nulcraft) or by the maintainer of this fork.

- No analytics, telemetry, usage tracking, or error reporting of any kind is collected.
- Nobody involved in boxwatchr has any visibility into who is running it, how it is configured, or what email it processes.
- All data, including emails, processing logs, and configuration, stays on the host where the container runs.

boxwatchr and the services bundled with it make these connections to servers outside your own infrastructure:

- **Version check.** A request to the GitHub Releases API of this fork (`RiDDiX/boxwatchr`) to see whether a newer version is available, at most once an hour. It is subject to [GitHub's Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). No account data, email content, or identifying information is sent. It can be disabled under Settings > General.
- **DNS lookups.** rspamd checks senders, IP addresses and links in incoming mail against DNS blocklists (Spamhaus, URIBL and others). The bundled Unbound resolver sends these queries straight to the authoritative DNS servers, so the blocklist operators see the names being looked up, as they would for any mail server using their lists. DNS blocklists can be turned off on the rspamd page.
- **Blocklist feeds.** The global Feed catalog downloads the sources you preview, refresh or enable with a `boxwatchr/<version>` User-Agent. New installations start with optional feeds off. Upgrades keep previous selections. URLhaus and ThreatFox require an abuse.ch key. The feed provider receives download requests. Historical review runs only when an operator starts it.
- **rspamd version check.** The rspamd page asks the GitHub Releases API of `rspamd/rspamd` for the latest rspamd version, at most every 6 hours. It is skipped when the version check is disabled under Settings > General.

The following connections only happen once you turn the feature on or configure it. Detection lookups are switched on under Settings > Processing; everything else is set up in the dashboard by you.

| Destination | When | What is sent |
|---|---|---|
| `https://rdap.org/domain/<domain>`, redirected to the registry's RDAP server | Domain age lookups (`nrd_enabled`) | The registrable domain of a sender. Cached 30 days. |
| Team Cymru DNS (`<reversed IP>.origin.asn.cymru.com`, `AS<n>.asn.cymru.com`), through the container's system resolver | Sending country and network (`geo_enabled`) | The first public IP address in the message's `Received` headers, as a DNS name. Cached a day. |
| `https://hashlookup.circl.lu` (CIRCL) | Attachment hash lookups (`hash_lookup_enabled`) | The SHA-256 of attachments, never the files. Cached 7 days. |
| `https://mb-api.abuse.ch` (MalwareBazaar, abuse.ch) | Attachment hash lookups | The same SHA-256, with your Auth-Key if you set one. |
| `https://www.virustotal.com` | Attachment hash lookups with a VirusTotal key | The same SHA-256 and your API key. |
| Your Ollama server (the LLM URL, by default the optional `https://ollama-tls:11443` Compose endpoint) | Local LLM (`llm_enabled`) | From, Reply-To, To, Subject and Date of each message and the first 2000 characters of its text. Nothing leaves your network unless you point the URL elsewhere. |
| OpenAI, through the official `codex` command-line tool | LLM provider Codex (`llm_provider` `codex`, image built with `LLM_CLIS`) | The same headers and text, under your ChatGPT account. The tool also does its own sign-in and token refreshes; boxwatchr runs it with its analytics switch off (`analytics.enabled=false`), and other traffic of the tool is left as it is. |
| Anthropic, through the official `claude` command-line tool | LLM provider Claude Code (`llm_provider` `claude`, image built with `LLM_CLIS`) | The same headers and text, under your Claude account. The tool also does its own sign-in and token refreshes; boxwatchr sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, which switches off its telemetry, error reporting and auto-updates. |
| Your notification channels: webhook URL, ntfy server (ntfy.sh by default), Telegram Bot API (`api.telegram.org`), your Matrix homeserver | A channel is enabled | The event text: account name, sender, subject and score of a message for the mail events, counts for the digest. |
| Your SMTP server | E-mail channels, the digest mail, mailto unsubscribes | The same notification text, or the unsubscribe mail. |
| `login.microsoftonline.com`, `accounts.google.com`, `oauth2.googleapis.com`, or the administrator’s configured IMAP OAuth provider | An account signs in with OAuth2 | The authorization code exchange and token refreshes, with your app's client id and secret. |
| Your OpenID Connect provider (the issuer URL) | Single sign-on is configured | Discovery, the code exchange and the userinfo request of a login. |
| Your CardDAV server | You import an address book | The URL, user and password you enter; the contacts come back. |
| The `List-Unsubscribe` link of a newsletter | You click Unsubscribe | A one-click `POST` with `List-Unsubscribe=One-Click` and a `boxwatchr/<version>` User-Agent. |
| Your scanners on the rspamd page | ClamAV is switched on there | Besides rspamd's own scans: the files of encrypted archives that boxwatchr opened with a password from the message, over a local Unix socket. |

---

## Credential Storage

All passwords stored by boxwatchr are protected at rest.

- IMAP passwords are encrypted using Fernet symmetric encryption (provided by the `cryptography` library) before being written to the SQLite database. They are never stored in plaintext.
- The same applies to OAuth2 access and refresh tokens and client secrets of IMAP accounts, the SMTP password, notification channel tokens and passwords, the OIDC client secret, the TOTP secret, and the VirusTotal and MalwareBazaar keys. The dashboard never shows them again after they are saved.
- The web dashboard password is stored as a PBKDF2-SHA256 hash with 600,000 iterations, never in plaintext.
- API tokens and TOTP recovery codes are stored as SHA-256 hashes; only the last four characters of a token are kept in clear to tell them apart.
- A CardDAV password is only kept, encrypted, for the duration of the import job.
- The optional Codex and Claude Code command-line tools keep their own sign-in in `data/codex` and `data/claude` (mode 0700, owned by the user boxwatchr runs as). boxwatchr never reads, copies or sends these files; it only starts the tools. A `CLAUDE_CODE_OAUTH_TOKEN` set in the container environment is visible there like any other variable; boxwatchr passes it only to the `claude` tool, and never to `codex`.

The encryption key is a random Fernet key generated on first use and stored in `data/secret.key`, readable only by the user boxwatchr runs as. It is never transmitted outside the container, and a backup only contains it when you tick that option. Anyone who can read both `data/secret.key` and the database can decrypt the stored secrets, so protect and back up the `data/` folder accordingly. If the key file is lost, the stored secrets cannot be recovered and have to be entered again.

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
| requests | 2.34.2 | Apache 2.0 | HTTP client for the rspamd API, blocklist feed downloads, the rspamd release check, RDAP, hash lookups, OAuth2 tokens, Ollama, CardDAV and one-click unsubscribes |
| urllib3 | 2.8.0 | MIT | HTTP connection pooling (requests dependency) |
| certifi | 2026.10.19 | MPL 2.0 | Mozilla CA certificate bundle for TLS verification (requests dependency) |
| charset-normalizer | 3.4.6 | MIT | HTTP response charset detection (requests dependency) |
| idna | 3.20 | BSD-3-Clause | Internationalized domain name handling (requests dependency) |
| cryptography | 50.0.2 | Apache 2.0 / BSD | Fernet symmetric encryption for stored passwords, tokens and keys |
| tldextract | 5.3.1 | BSD-3-Clause | Extracts the registrable domain from email sender addresses for rule matching |
| filelock | 4.2.1 | MIT | File locking for tldextract's local TLD cache (tldextract dependency) |
| requests-file | 3.0.1 | Apache 2.0 | `file://` URL support used by tldextract for its offline TLD list (tldextract dependency) |
| apprise | 2.0.1 | BSD-2-Clause | Delivery of notifications to webhooks, ntfy, Telegram and Matrix |
| Markdown | 3.11 | BSD-3-Clause | Message formatting (apprise dependency) |
| PyYAML | 6.0.3 | MIT | YAML config support (apprise dependency) |
| requests-oauthlib | 2.0.0 | ISC | OAuth for requests (apprise dependency) |
| oauthlib | 4.0.1 | BSD-3-Clause | OAuth 1 and 2 helpers (requests-oauthlib dependency) |
| Authlib | 1.9.1 | BSD-3-Clause | OpenID Connect sign-in to the dashboard |
| joserfc | 1.7.6 | BSD-3-Clause | JWT and JWK handling (Authlib dependency) |
| qrcode | 8.2 | BSD | QR code (SVG) for setting up two-factor login |
| Pillow | 13.0.0 | MIT-CMU | Image decoding for QR code detection in attachments |
| pyzbar | 0.1.9 | MIT | QR code decoding, through the zbar library |
| pyzipper | 0.4.0 | MIT | Opening AES-encrypted zip attachments |
| pycryptodomex | 3.24.0 | BSD-2-Clause and Public Domain | AES (pyzipper and py7zr dependency) |
| py7zr | 1.1.3 | LGPL-2.1-or-later | Opening 7z attachments |
| backports.zstd | 1.7.0 | PSF-2.0 | Zstandard codec (py7zr dependency, Python below 3.14) |
| Brotli | 1.2.1 | MIT | Brotli codec (py7zr dependency) |
| inflate64 | 1.0.4 | LGPL-2.1-or-later | Deflate64 codec (py7zr dependency) |
| multivolumefile | 0.2.3 | LGPL-2.1-or-later | Split archives (py7zr dependency) |
| psutil | 7.2.2 | BSD-3-Clause | Memory checks (py7zr dependency) |
| pybcj | 1.0.8 | LGPL-2.1-or-later | BCJ filter (py7zr dependency) |
| pyppmd | 1.3.1 | LGPL-2.1-or-later | PPMd codec (py7zr dependency) |
| texttable | 1.7.0 | MIT | Archive listings (py7zr dependency) |

The LGPL-licensed packages are used unmodified, as installed by pip, and can be replaced in the image like any other Python package.

### Bundled Frontend Assets

These are served from the image itself. The dashboard does not load anything from a CDN.

| Component | Version | License | Purpose |
|---|---|---|---|
| Bootstrap | 5.3.3 | MIT | CSS framework and JavaScript components for the dashboard |
| Bootstrap Icons | 1.11.3 | MIT | Icon font used in the navigation and page headers |
| Chart.js | 4.5.1 | MIT | Charts on the dashboard (`static/vendor/chartjs/`, with its license) |

### Bundled System Services

These services are installed into the Docker image at build time and run as background processes managed by Supervisor.

| Component | License | Purpose |
|---|---|---|
| Debian (trixie-slim) | Various (see [Debian license information](https://www.debian.org/legal/licenses/)) | Base container OS |
| rspamd | Apache 2.0 | Spam scoring engine; scores incoming messages and provides Bayes learning |
| Redis | BSD-3-Clause | In-memory data store used by rspamd to persist Bayes training data |
| Unbound | BSD-3-Clause | Local DNS resolver used by rspamd to query DNS blocklists without leaking queries to upstream resolvers |
| OpenSSL | Apache 2.0 | Generates local TLS certificates for the dashboard and rspamd |
| Supervisor | Repoze Public License | Process manager that starts and monitors all services inside the container |
| zbar (`libzbar0t64`) | LGPL-2.1-or-later | QR code decoding library used by pyzbar |
| Tesseract OCR (`tesseract-ocr`, `-eng`, `-deu`) | Apache 2.0 | Text recognition in images. Only in images built with `WITH_OCR=true`; the published image doesn't contain it. |
| Codex command-line tool (`openai/codex` release binary) | Apache 2.0 | LLM provider Codex. Only in images built with `LLM_CLIS` containing `codex`. |
| Claude Code (native binary from `downloads.claude.ai`, checksum from its release manifest) | Proprietary, © Anthropic PBC, [Commercial Terms of Service](https://www.anthropic.com/legal/commercial-terms) | LLM provider Claude Code. Only in images built with `LLM_CLIS` containing `claude`. |

### Optional Containers

`docker-compose.yml` defines these services behind compose profiles. They only run when you start them with `--profile av` or `--profile llm`, and they are separate images under their own licenses, not part of the boxwatchr image.

| Service | Image | License | Purpose |
|---|---|---|---|
| clamav | `clamav/clamav:stable` | GPL-2.0 | Virus scanner rspamd (and boxwatchr, for encrypted archives) hands attachments to. freshclam inside it downloads signatures from the ClamAV mirrors. |
| olefy | `ghcr.io/mailcow/olefy:1.15` | Apache 2.0 (olefy), BSD-2-Clause (oletools) | Macro analysis of Office documents for rspamd |
| ollama-tls | `nginx:stable-alpine` plus OpenSSL | BSD-2-Clause (nginx), Apache 2.0 (OpenSSL) | TLS endpoint for the Compose Ollama service |
| ollama | `ollama/ollama:latest` | MIT | Local language model server for the optional LLM check. `ollama pull` downloads models from the Ollama registry; each model comes with its own license. |

---

## Security Vulnerabilities

To report a security vulnerability, please use [GitHub's private security advisory feature](https://github.com/RiDDiX/boxwatchr/security/advisories/new) rather than opening a public issue. This keeps the details private until a fix is available.

---

## No Warranty

boxwatchr is provided as-is under the GNU General Public License v3.0. There is no warranty of any kind, express or implied. The full license text is in [LICENSE](LICENSE).
