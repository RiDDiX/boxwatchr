# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions up to 1.0.15 come from the upstream project, [nulcraft/boxwatchr](https://github.com/nulcraft/boxwatchr). 2.0.0 and later are releases of this fork.

## [Unreleased]

## [3.2.0] - 2026-12-20

### Added

- Every message's detail page and drawer show the message itself in the same sandboxed preview as the quarantine. It is fetched live from the mailbox and not stored.
- The LLM check can use your own ChatGPT or Claude subscription instead of Ollama, through the official Codex or Claude Code command-line tool (new setting `llm_provider`). Build the image with `--build-arg LLM_CLIS="codex claude"`. Settings > Processing signs Codex in with a ChatGPT device code and shows the terminal command for Claude Code; the tools keep their sign-in in `data/codex` and `data/claude`. The tools run in an empty temporary directory, for up to 60 seconds per mail and one mail at a time, with an answer schema and without any tool that runs commands, reads files or searches the web.
- **Test the saved provider** on Settings > Processing asks the LLM about a short sample mail and shows the verdict or the error.

### Fixed

- The preview looks for a message in the quarantine folder, the folder of its last move and the folder it arrived in. Messages without a Message-ID are found by subject, sender and date, as release and delete do. A stored UID is only used while the folder's UIDVALIDITY is unchanged.
- Spam and ham learning from the quarantine finds a message in its quarantine folder, the folder it was last moved to or its original folder.
- Messages larger than 10 MiB are not downloaded for the preview or for learning.
- A message that cannot be parsed shows a notice in the preview, and a broken history or detection entry no longer breaks the detail page.
- An Ollama error answer is logged with its HTTP status; only a redirect still asks for the direct HTTPS URL. The answer is read up to 64 KiB.

### Security

- Inline styles in the preview keep only an allowlist of font, text, color, spacing, border, size and display properties and no positioning, so a message cannot place content over the page.
- The preview's Content-Security-Policy adds `sandbox`, `base-uri 'none'` and `form-action 'none'`. The dashboard's adds `base-uri 'self'` and `object-src 'none'`.
- An LLM model name has to start with a letter or digit.

## [3.1.0] - 2026-12-11

### Added

- A responsive glass-style dashboard shell and a Protection area for the global feed catalog, account lists and rules.
- A feed selection workflow with custom feed previews, provider requirements and separate historical review.
- Rspamd protection diagnostics for Spamhaus DBL access and Bayesian training readiness.

### Changed

- Fresh installations start with optional feeds off. Upgrades keep previous subscriptions, including archived sources. Feed updates no longer launch historical mail jobs. Unfinished legacy retro-scan jobs are cancelled on upgrade because older versions did not record who requested them.
- Matching the same sender domain in both the envelope and the From header contributes its score once. The historical header symbol remains available to account rules.
- Fresh installations use supervised Bayes training. Preview and retrospective classification suppress automatic learning. The status panel reports the effective running configuration.
- Recommended presets respect account prerequisites. Selections, generated rules and action overrides are saved together.

## [3.0.0] - 2026-12-11

### Added

- Provider-first mailbox setup for Gmail, Outlook / Microsoft 365 and providers configured by admins through `IMAP_OAUTH_PROVIDERS`. Manual IMAP supports verified implicit TLS and STARTTLS.
- First-run browser sign-in lets admins finish dashboard setup in dry run before adding a mailbox. Interrupted mailbox sign-in can be resumed from Accounts.

### Changed

- The dashboard has translucent navigation and responsive provider cards that respect the browser's reduced-transparency preference.
- The dashboard serves HTTPS on port 8143 and Compose publishes it on loopback by default. The Thunderbird report add-on is now version 2.0 and requires HTTPS.
- The optional ClamAV and olefy services use local Unix sockets. Boxwatchr reaches the optional Ollama service through a verified HTTPS proxy. The proxy's HTTP connection to Ollama stays on loopback inside their shared network namespace.

### Security

- IMAP OAuth grants and refreshes are committed atomically only if the account and app settings still match. Mailbox authentication uses the provider's configured IMAP host over verified TLS. OAuth token exchange and OIDC sign-in use verified HTTPS and reject redirects on credential-bearing requests.
- Rspamd scanning, training and controller requests use verified HTTPS. SMTP requires implicit TLS or mandatory STARTTLS. HTTP integrations such as webhooks, feeds and CardDAV require HTTPS.
- Updated `filelock` to 4.3.0 to address multiple security advisories. [Upstream release](https://github.com/tox-dev/filelock/releases/tag/4.3.0)

### Upgrade notes

- Update dashboard and API URLs, proxy upstreams, and OAuth and OIDC callback registrations to HTTPS. Verify the generated loopback certificate for local use or supply your own certificate and CA trust for remote access. Update the Thunderbird add-on and its saved server URL.
- Migrate plaintext IMAP, SMTP and integration settings to supported TLS options. Update optional scanner and Ollama settings to the Compose socket paths and HTTPS URL. See [the upgrade instructions](README.md#upgrading-from-an-older-version).

## [2.6.0] - 2026-11-08

### Fixed
- Batched log writes are committed in one transaction, so a failure rolls back the whole batch.
- OIDC providers that send `email_verified` as the string `"true"` are accepted.
- OAuth2 token refresh takes a lock per account, so a hung provider stalls only its own accounts.
- An unknown log level in the database keeps the previous level instead of breaking logging.
- The encryption key file is written to a temporary file and renamed, so a crash never leaves a partial key.
- Lookup caches drop entries older than 30 days.
- Quarantine finds messages without a Message-ID by subject, sender and date.
- No bare `EXPUNGE` on servers without UIDPLUS; every scan searches `UNDELETED` only.
- Short subject keywords in rules match whole words only.
- A matched rule whose move folder is missing stops rule evaluation; earlier matched rules still apply.
- The newsletter recount skips parked rows and keeps going when a folder is missing.
- A failed restore puts back the database, key and rspamd files it already wrote.
- The rescan checkpoint stops at the first failed message, so a resumed job retries it.
- Training stops after 10 failures in a row.
- The supervisorctl output of a restart from the stopped state is detected as a restart.
- The DNS cache keeps empty answers like failures.
- Times in the dashboard follow daylight saving time.
- The rule test run checks UIDVALIDITY before using stored UIDs.
- Bulk release uses one IMAP connection per account.
- Domain lists accept punycode TLDs (`xn--`).
- Unclosed `<script>` or `<style>` tags no longer hide the rest of an HTML mail from the detectors.
- The LLM check has a 5 s connect timeout; the read timeout is 20 s.
- A digest that reaches no channel is logged as an error.
- A scanner secret that can no longer be decrypted turns that scanner off instead of resetting all rspamd settings.

### Changed
- Recovery codes are 21 characters long.
- A blocklist update that would shrink a feed by more than 90% is refused once and accepted when the next download is as small; mailbox provider domains are skipped.
- CardDAV import refuses XML that is not UTF-8.
- Held notifications are capped at 10 per wave, the rest are counted.
- The dashboard shows a banner when no web password is set.
- Campaign search by subject needs at least 4 characters.
- OIDC sign-in starts are rate limited per IP in their own bucket, apart from password attempts.
- The compose healthcheck is removed in favour of the image's own; the admin token label lists the three API routes it opens.

### Removed
- The legacy `POST /config` endpoint.
- Unused API token helpers.

### Security
- Backups are written with mode 0600 in a 0700 directory.
- ReDoS fixes: input caps and bounded regex repeats for passwords, display names and Authentication-Results headers, and an HTML parser instead of a regex for mail bodies.
- Scanning of encrypted archives is capped.
- A report never adds the account's own address to a list.
- Scanner API keys are stored encrypted.
- OCR skips images above a pixel limit.
- The LLM prompt wraps the mail in markers the mail cannot open or close itself.
- Dependency updates for the vulnerabilities pip-audit reports: Authlib 1.9.1, oauthlib 4.0.1, joserfc 1.7.6.

## [2.5.1] - 2026-10-26

### Fixed
- URLhaus and ThreatFox failed with HTTP 410: abuse.ch retired the keyless downloads, and the old URLs stay gone even with an `Auth-Key` header. The built-in feeds now use the exports that take the key in the path (`https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt`, the same under `threatfox-api.abuse.ch`). A `{auth_key}` in any feed URL is replaced with the feed's key, or the abuse.ch Auth-Key from Settings > Processing for abuse.ch hosts; without a key the feed fails with "needs an auth key" and is not downloaded, and the Blocklists page says so. The key is masked as `***` in feed errors. Database schema v11 rewrites the two built-in URLs when they still point at the old downloads.
- The URL of a feed, built-in ones included, can be changed under **Auth key**, for another export file of the same feed. A new URL drops the cached ETag and the last error.
- Quoted CSV lines (URLhaus `recent.csv`) are read: the host of the first URL on the line is used, header rows are skipped.

## [2.5.0] - 2026-10-26

### Added
- Auth keys for blocklist feeds. abuse.ch now wants an `Auth-Key` header on the URLhaus and ThreatFox downloads, so every feed, built-in ones included, takes an optional header name (`Auth-Key` by default) and key on the Blocklists page, when adding a feed or later under **Auth key**. Keys are stored encrypted, never shown again, and dropped when a redirect leads to another host. abuse.ch feeds without a key of their own use the abuse.ch Auth-Key from Settings > Processing (the former MalwareBazaar Auth-Key). Database schema v10.

### Security
- Dependency updates for the vulnerabilities pip-audit reports: certifi 2026.10.19, filelock 4.2.1, pillow 13.0.0, brotli 1.2.1.

## [2.4.1] - 2026-10-09

### Added
- Missing folders are created. A rule or preset that moves mail to a folder the server does not have (the spam folder of a fresh mailbox, for example) gets the folder created when the watcher connects or the rule is saved, and a manual quarantine or release creates its target folder too. Created folders are subscribed, so mail clients list them, and carry their special-use role (`\Junk`, `\Trash`, `\Archive` by name) on servers that let a client set it (`CREATE-SPECIAL-USE`: Cyrus, Stalwart; not Dovecot, Gmail or Microsoft, where clients go by the name). **Settings > Processing > Create missing folders**, on by default; off keeps the 2.4.0 behaviour of skipping such rules.
- DNS fallback for hosts that block outbound DNS: when the root DNS servers are unreachable at startup and `DNS_FORWARDERS` is not set, the built-in resolver forwards to the resolvers in the container's `/etc/resolv.conf` (the host's) and logs it. `DNS_FORWARDERS` still chooses the resolver, and a loopback forwarder such as Docker's `127.0.0.11` now works.
- Unraid Community Applications template in `contrib/unraid/boxwatchr.xml`: ports, paths, `PUID`/`PGID`, `TZ`, `DNS_FORWARDERS` and the advanced variables as template fields.

### Fixed
- `database is locked` from a dashboard write (enabling presets, saving rules) while a watcher was writing at the same moment. Write transactions now take the lock up front, so the 30 s busy timeout applies instead of failing at once.

### Changed
- The quarantine's Release button says where the message goes: **Move back to INBOX** (the folder it came from, or the watched folder when that is not known).
- The DNS hint on the dashboard, the rspamd page and in the README names the `DNS_FORWARDERS` container variable instead of a `.env` file; Unraid, Portainer and `docker run` users never had one.

## [2.4.0] - 2026-10-08

### Added
- 30 detection fields for the rules, worked out for every message and stored with it (`emails.enrich`): sender history (`sender_first_seen_days`, `sender_message_count`, `sender_is_new`), trusted contacts (`sender_in_contacts`), lookalikes of contacts and own domains (`sender_lookalike_of_contact`, `display_name_impersonates_contact`, `display_name_impersonates_own`, `domain_lookalike_of_own`, confusable letters plus similarity or edit distance), `auth_spf`/`auth_dkim`/`auth_dmarc` from the account's trusted Authentication-Results or rspamd's symbols, `own_domain_unauthenticated`, domain age from RDAP (`domain_age_days`, `domain_is_new`), sending country and AS from Team Cymru DNS (`sending_country`, `sending_asn`), `language`, `html_smuggling`, QR code links in images (`qr_code_url`, `qr_code_host`), encrypted zip/7z/rar archives with a password in the text (`encrypted_archive`, `archive_password_in_body`, `archive_scan_result` through ClamAV), attachment hash lookups at CIRCL hashlookup, MalwareBazaar and VirusTotal (`attachment_hash_verdict`), `is_bounce`, `backscatter`, `thread_hijack`, OCR of image-only mail (`ocr_text_hit`) and a second opinion from a local Ollama model (`llm_verdict`, `llm_reason`). Every check that contacts an outside service is off until switched on under Settings > Processing (`nrd_enabled`, `geo_enabled`, `hash_lookup_enabled`, `ocr_enabled`, `llm_enabled`, with `llm_url`, `llm_model`, `hash_vt_key`, `hash_mb_key`). Number fields take the number operators, yes/no fields equals.
- Reports from the mail client's junk buttons: `$Junk`, `Junk` or `$Phishing` set on a message in the watched folder that boxwatchr processed without it, or on a message the user moved to the spam folder, reports spam; `$NotJunk` or `NonJunk` reports not spam only on the way back from spam (the message carried a spam keyword, boxwatchr moved it as spam, or it is in the spam folder), so a client's own junk filter marking untouched mail NonJunk is no report. Moving a message boxwatchr filed as spam back to the watched folder reports not spam. Keywords a message arrives with are remembered and never count. Keyword reports teach rspamd and move the message but never change the block and allow lists. Moves to the Trash folder never count. Gmail accounts use the spam folder instead. Per account ("Learn from the junk buttons of mail clients"): on for new accounts, off for accounts upgraded from 2.3. The watcher passes keyword changes it sees while idling; the report thread searches both folders every poll.
- Shadow mode per rule, per account and for everything (`shadow_mode_global`): rules are evaluated and recorded with "Shadow: would have ..." notes and audit entries, nothing runs. Shown as a pill in the top bar, a filter on the Emails page and a separate count on the dashboard.
- Moves per run per account (default 200), enforced in the watcher's scans and retries, rescans, retro-scans, campaigns and bulk actions; reaching it stops the run with an audit entry and the `move_limit` notification.
- "Send rule moves to the Trash folder instead of the spam folder" per account: a rule's move to the spam folder goes to the Trash folder when one is known.
- Audit trail of every move, flag, learn, report, release, quarantine, shadow decision and job, with an explanation sentence on each email's page and an Activity page.
- Quarantine page: every move by a rule, report or campaign with its origin folder; release, release and allow the sender, learn as spam or ham, delete to Trash, undo a move of the last 10 minutes, bulk actions, and a safe preview in a sandboxed frame.
- Background jobs (two workers, one job per account at a time, kept in the `jobs` table and resumed after a restart): rescans of whole folders as a dry run or applied, optionally since a date (Trash, Sent, Drafts, All Mail, Important and Flagged/Starred are left out unless named); retro-scans of the last `retro_scan_days` (default 7) after a feed download that changed entries, or on demand. A rescan of mail boxwatchr already processed runs only new decisions (an action already recorded, such as a move, mark read, flag or learn, is not repeated), keeps `processed_at` and sets `rescanned_at`; campaign search across all accounts by sender, domain, link host, attachment SHA-256 or subject, with "Quarantine all" for the same 500 matches the page shows, leaving mail the user released or reported as not spam where it is; bulk actions from the Emails page; newsletter cleanup; Sent folder scan; CardDAV import.
- Newsletters page: grouped by list and sender with counts and unread (recounted from the server at most every 5 minutes when the page is opened, and after a cleanup), RFC 8058 one-click unsubscribe or a mailto unsubscribe through SMTP, unsubscribe and block, cleanup of old issues to Trash with a preview. The cleanup follows shadow mode, moves the emails rows along and records each move in the audit trail.
- Senders page: sender history, trusted contacts from the Sent folder, a CardDAV address book or by hand, and lookalike warnings.
- Notifications to webhooks (JSON), ntfy, Telegram, Matrix (through apprise) and e-mail (SMTP settings), for the events `watcher_down`, `watcher_auth_failed`, `feed_failed`, `bayes_low`, `high_score_kept`, `move_limit`, `quarantined`, `job_done` and `digest`, with rate limits, retries and a test button. Daily or weekly digest.
- OAuth2 sign-in for IMAP accounts at Microsoft 365 / Outlook.com and Gmail: authorization-code flow with PKCE, client id and secret per account or once for all under Settings > Security (with the Microsoft tenant, `oauth_microsoft_tenant`, default `common`), tokens encrypted, refreshed before they expire, XOAUTH2 login.
- Two-factor login with TOTP (QR code, 10 single-use recovery codes, replay protection), single sign-on through OpenID Connect with a list of allowed addresses and domains, server-side sessions that can be signed out one by one, and API tokens with the scopes `report`, `read` and `admin`.
- `GET /api/stats?range=24h|7d|30d|90d&account=` and `GET /api/search?q=` for a session or a `read` token.
- Backup and restore under Settings > Maintenance: database (SQLite backup API), Bayes data, rspamd files, optionally the encryption key, and a manifest. A restore is checked before anything changes, keeps `.pre-restore` copies, and stages the Bayes data in `data/restore/` for the entrypoint to swap in at the next container start. Also VACUUM, log levels per module, update check and a restart button.
- New dashboard: sidebar navigation, account switcher, global search, dark and light theme, keyboard shortcuts, toasts. The Dashboard has KPI tiles with trends and the change against the previous period, mail volume and action charts (Chart.js 4.5.1, bundled), the score distribution, top rules, symbols and domains, service status and recent activity, for 24 hours, 7, 30 or 90 days.
- Emails page with filters (spam, kept, pending, in quarantine, shadow, reported, released, matched a rule, newsletters), keyset paging, a detail drawer and bulk actions (move to spam, release, learn, block, allow, run rules again).
- Rule builder with templates, detection fields with hints, a "Try it" dry run against the last 50 to 1000 stored messages (`POST /rules/test`), drag and drop ordering, matches of the last 7 days per rule and a shadow switch.
- Account settings: Sent folder, Trash folder (both picked from the server's folder list, or detected), own domains, trusted Authentication-Results (authserv-id), moves per run, keyword reports, trash first, shadow mode, sign-in type.
- `docker-compose.yml`: optional `ollama` service behind the `llm` profile. Dockerfile: `libzbar0t64` for QR codes, and tesseract (English, German) behind the build argument `WITH_OCR=true`.
- New logo, an eye in an envelope, with a favicon.

### Changed
- Database schema v9, migrated automatically: new columns on emails (quarantine, release, report and shadow state, spam flag `is_spam`, `rescanned_at`, detection results, link hosts, attachment hashes, list id), rules (shadow) and accounts (shadow, moves per run, trash first, sign-in type and OAuth2 tokens, Sent and Trash folder, keyword reports, own domains, authserv-id), new tables `audit`, `senders`, `trusted_senders`, `sent_index`, `domain_age`, `hash_lookups`, `jobs`, `notifications`, `sessions`, `api_tokens`, `newsletter_senders` and `keyword_state`, and indexes for the dashboard queries.
- The per-account report token of 2.3 is now a `report` token in `api_tokens`; it keeps working. Creating a new one on the account page revokes only the previous token of the account page, not report tokens made under Settings > Security.
- The Config page is replaced by Settings (`/settings/general`, `processing`, `protection`, `notifications`, `security`, `maintenance`, `about`). `GET /config` redirects to `/settings/general`, and the old `POST /config` form still works. The web password moved to Settings > Security.
- The Blocklists page is called Feeds in the navigation.
- Dashboard sessions are stored on the server, so every 2.3 session has to sign in once more.
- The report thread of an account also runs without report folders when keyword reports are on.
- Email history retention also removes quarantine entries; Log retention also removes audit entries.
- Every rule move records the quarantine folder and the origin folder, so it can be released or undone.
- Spam on the dashboard and the Emails page's Spam filter: moved to the spam folder or the Trash, learned as spam, or rspamd's reject, add header or rewrite subject. Sorting moves (Newsletters, Archive) are not spam.
- Detection checks that use the network skip a service for 30 minutes after 3 failures in a row, remember failed hash and Team Cymru lookups for an hour, and stop starting lookups 10 seconds into a message (the remaining fields stay unknown).
- Lookalike checks leave big mailbox providers (gmail.com, outlook.com, gmx.de, web.de, posteo.de and others) and the same name under another TLD alone.
- The sender history keeps the first public IP of the Received headers (`senders.last_ip`).
- Run Rule uses the stored detection fields, and a shadowed rule or account only notes what it would do (`[SHADOW]`).
- README rewritten for the new pages; the Thunderbird add-on README says reporting works without it.

### Fixed
- A rule's move to the folder the message is already in (for example the watched folder itself) is skipped instead of sent to the server as a move.
- The job workers start right after the first-run setup, not only after a restart, and a job that fails or cannot be written back no longer ends a worker.
- A CardDAV import that waits to resume after a restart keeps its encrypted password until it has run.
- A message quarantined again after a release is no longer listed as released.
- A mailto unsubscribe whose subject carries a line break fails with a message instead of an error page.
- Expired dashboard sessions are removed once an hour.
- A transient rspamd failure (connection refused, timeout) is logged as a warning while the message waits for its retry; only a permanent one is an error.

### Security
- Server-side sessions: signing out, a password change or revoking a session on the security page ends it on the server, not just in the browser. The table keeps only the SHA-256 of each session id.
- Backups leave out the sessions, the session secret and the setup token, so an archive signs nobody in. A restore starts a new session secret, checks the unpacked size (at most 2 GB) and accepts only the files a backup has, before anything is written.
- When the stored TOTP secret cannot be decrypted (the encryption key changed), codes from the app are refused and only recovery codes work, with a warning on the security page. A new encryption key is only created when no password, token or secret encrypted with the old one is stored.
- OIDC: an `@domain` entry needs `email_verified` true from the provider, discovery redirects must lead to public addresses, at most 200 sign-ins wait at once, and starting a sign-in counts against the login rate limit.
- TOTP codes are accepted once (the last used time step is stored), recovery codes are stored as hashes and work once, and the second-factor step expires after 5 minutes. Wrong codes count against the login rate limit, like wrong current passwords on the security page.
- OAuth2 and OIDC callbacks accept only a single-use state of 10 minutes and use PKCE. The OIDC issuer must be `https://`.
- API tokens are stored as SHA-256 with a 4-character hint, scoped, and a token bound to an account never sees another account's stats or search results.
- OAuth2 tokens, SMTP password, notification tokens, the OIDC client secret, the TOTP secret and the hash lookup keys are stored Fernet-encrypted with the IMAP password key and never shown again.
- The quarantine preview is a sandboxed frame with its own Content-Security-Policy and an allowlist HTML cleaner: no scripts, no remote images, no fonts.
- Webhook, ntfy, Matrix and CardDAV URLs are refused when they point at the container itself, loopback or link-local addresses, and notifications follow no redirects. One-click unsubscribe links come from mail, so every hop, redirects included, must resolve to public addresses only; a mailto unsubscribe goes to exactly one recipient with a one-line subject. Archive extraction is limited to 50 MB with a compression ratio guard. Backups are extracted with tarfile's `data` filter.
- Restore and campaign quarantine need a typed confirmation (`RESTORE`, `QUARANTINE`).

### Removed
- The Config page template and the old stylesheet (`static/styles/main.css`); the new shell uses `tokens.css`, `shell.css`, `components.css` and `pages.css`.
- The Adobe Illustrator logo sources (`images/logo/vector.ai`, `vector_with_bg.ai`); the logo is an SVG now.

## [2.3.0] - 2026-10-08

### Added
- Preset packs with several rules each. 17 built-in packs, grouped by category, each with a risk level (low, medium, high), notes and requirements: DMARC failure, SPF and DKIM both fail, phishing links and fake account alerts, display-name spoofing of your own address, Reply-To mismatch, executable and script attachments, macro documents and encrypted archives, suspicious links and HTML-only mail, sextortion, advance-fee fraud, crypto scams, fake invoices and parcel notices, newsletters to a folder (created on the server when missing), rspamd verdict/Bayes/blocklists, malware found by an antivirus scanner, pharmacy and adult spam. The Presets page shows the rules of each pack, its risk badge, what it needs on the selected account and when a newer built-in version is waiting. **Enable recommended set** switches on every low-risk pack plus executable attachments and DMARC failure; the newsletters pack is never switched on automatically.
- Placeholders in preset rules, filled in per account: `{spam_folder}`, `{newsletters_folder}`, `{own_address}` and `{own_domain}`. Rules that need the account's own address are skipped, with a note on the Presets page, when the user name isn't an e-mail address.
- Your own presets hold rules as JSON, up to 50, with the same placeholders.
- Reporting from the mail client, off until you turn it on per account. Per account, a "report as spam" and a "report as not spam" folder, checked every 60 seconds over a separate IMAP connection (`report_poll_seconds` in the `config` table). A report teaches rspamd, puts the sender on the account's block or allow list (off until you tick it) and moves the message to the spam folder or back to the watched folder. Only mail that arrives after a folder's first check is a report, also after a UIDVALIDITY change, and never a message boxwatchr moved into the folder itself. When the spam folder is the spam report folder, only messages boxwatchr saw in the watched folder count, not what the provider filed there. A message without an emails row waits one check, in case the watcher is still writing it. The not-spam folder can't be the spam folder. A move the server refuses is logged and not retried; after a dropped connection the message is moved without being learned or noted twice.
- `POST /api/report?kind=spam|ham` with a per-account API token (`Authorization: Bearer`), the raw message as body (up to 25 MB). Tokens are created and revoked on the account's edit page and shown once.
- Thunderbird add-on in `contrib/thunderbird-report/` (Thunderbird 115 and later) with "report as spam" and "report as not spam" in the message list's context menu.
- Antivirus and content scanners on the rspamd page: ClamAV, oletools (olefy), ICAP antivirus with scheme presets for Kaspersky Scan Engine, ESET, Sophos, McAfee Web Gateway, F-Secure, Symantec Protection Engine, Trend Micro IWSVA and C-ICAP/ClamAV, Kaspersky Scan Engine in HTTP mode, VirusTotal and MetaDefender Cloud. Written to the managed `antivirus.conf` and `external_services.conf` once one of their scanners is on (or when the file is already boxwatchr's); a hand-written file without the `# Managed by boxwatchr` header is left alone, with a note on the page. The scanners only add symbols, which score 0 in rspamd 4.2; the "Malware found by an antivirus scanner" pack is what moves infected mail. oletools gets a 5 second timeout.
- `clamav` (`clamav/clamav:stable`) and `olefy` (`ghcr.io/mailcow/olefy:1.15`) services in `docker-compose.yml`, started with `docker compose --profile av up -d`.
- Link host blocklist feeds (`url_host`): host names of links in the message body, written to `config/rspamd/maps/blocklist_urlhosts.map` and scored by rspamd as `BW_BLOCKLIST_URL` (6.0).
- Built-in feeds: Blackbook malware domains (on), Block List Project scam domains (off), URLhaus malware link hosts (on, every 6 hours), Phishing Army link hosts (off, CC BY-NC 4.0, non-commercial use only) and ThreatFox malware link hosts (off).
- Rule operators **contains any of** (`contains_any`) and **contains none of** (`not_contains_any`) with a `|`-separated list of values. For `rspamd_symbol`, `attachment_extension` and `rspamd_action` each value has to match a whole name, so `reject` doesn't match `soft reject`.
- Rule field **Display name** (`sender_display_name`), the name part of the first From header. The address is split off before the name is decoded, so an encoded name like `boss@example.org` or `Müller, Hans` stays the name.
- The account badge next to the page title on Dashboard, Emails, Rules, Presets, Lists, Training and Logs is an account menu.

### Changed
- The six old preset packs are replaced: Crypto & Investment Scams, Pharmacy & Health Spam and Adult Content by their new versions, Lottery & Prize Scams and Advance-Fee & 419 Fraud by "Advance-fee, lottery and inheritance fraud", Phishing & Fake Account Alerts by "Phishing links and fake account alerts". Accounts keep the pack on, and their destination. Generated rules are named `[Preset] <pack>: <rule>` and keep their position when a pack is updated.
- Built-in packs are updated on start when the release ships a newer version, and every account that has the pack on gets its rules rebuilt. User presets are never touched.
- A pack's Actions page has a destination for its moves and a "flag only, never move or learn" switch per account, instead of free-form actions JSON. Flag only drops every move and learn from the pack's rules and flags instead. Overrides are stored as `{"destination", "mode"}`; the old action lists are converted by the v8 migration (a move keeps its destination, a flag without a move becomes flag only) and anything else is dropped with a warning.
- The spam folder is the folder the server marks `\Junk` when there is one, before the name list (`Junk`, `Spam`, `INBOX.Junk`, `INBOX.Spam`, `[Gmail]/Spam`). When the watcher finds a different spam folder than the presets were built with, the account's preset rules are rebuilt. Pages only read the remembered spam folder and never store one; a save stores a guess from the folder names only when nothing is remembered yet.
- Database schema v8: preset rules, risk, notes and requirements; report folders, the report list switch and the API token hash on accounts; a `report_state` table. Migrated automatically.
- Blocklist feeds drop entries that would block a whole shared hosting or cloud service (`github.io`, `amazonaws.com`, `blogspot.com`, `web.app`, `000webhostapp.com`, `cloudfront.net`, `googleusercontent.com`, `sharepoint.com`, `windows.net`, `azurewebsites.net`, `herokuapp.com`, `wixsite.com`, `weebly.com`, `godaddysites.com`, `pages.dev`, `netlify.app`, `vercel.app`, `firebaseapp.com`, `appspot.com`, `web.core.windows.net` and hosts under them), bare top-level domains and IP addresses. Entries already stored are cleaned the next time the feed comes back changed (not on a 304).
- The Blocklists page names feed kinds "sender domain", "sender address" and "link host".
- The entrypoint replaces host names in `servers = "host:port"` lines of `antivirus.conf` and `external_services.conf` with the address Docker resolves for them when rspamd starts, keeping the name in a comment, and warns when a name doesn't resolve. rspamd resolves through unbound, which doesn't know Docker service names.
- A message that comes back to the watched folder after a "not spam" report is not filtered again.
- Changing an account's user name rebuilds its preset rules, so `{own_address}` and `{own_domain}` follow.
- The account badge sits next to the page title instead of inside the gradient heading, so it's readable. The navbar account button is filled while an account is selected and outlined on All Accounts.

### Fixed
- A message that was moved or deleted elsewhere while its actions ran (for example reported from the mail client at the same moment) is recorded as processed with a note instead of logging an `EXPUNGEISSUED` error and being retried.

### Security
- API tokens are stored as SHA-256 hashes with only the last four characters in clear and compared with `hmac.compare_digest`. A token only allows reports for its own account. `/api/report` is limited to 60 requests a minute per token and takes no session cookie, so it is the only POST without a CSRF token.
- A Message-ID from a message is only put into an IMAP SEARCH when it is one `<...>` token of printable ASCII without spaces, quotes, parentheses, braces or wildcards, at most 998 characters; otherwise it counts as missing and the message is learned and listed but never looked up or moved. A search hit is only moved when its own Message-ID matches exactly.
- The API token of a disabled account gets 403, and reports for a disabled account are refused.
- Scanner API keys and authorization strings are checked against a strict character set before they are written into the rspamd config, never shown again on the rspamd page and never included in error messages. Scanner servers must be `host:port` with a valid host name or IP address and a port of 1 to 65535 in ASCII digits.

## [2.2.1] - 2026-10-08

### Fixed
- 2.2.0 deleted email records together with log entries, using the Log Retention value (`db_prune_days`), so an install that kept 7 days of logs lost every email record older than a week. Log Retention deletes log entries only again, as before 2.2.0. Upgrading to 2.2.1 stops the pruning; records that were already deleted can't be restored.
- `database is locked` right after startup, logged as `IMAP connection dropped`. The hourly prune deleted thousands of rows in one transaction inside the flush while the watchers' first scan waited at most 5 seconds for the database. Pruning now runs on its own connection, at most 500 emails per transaction, only while no email is being processed, and logs one total. The database waits up to 30 seconds for a lock, and the watcher's startup database calls retry up to 5 times on a locked database without dropping the IMAP connection.
- Errors that are not IMAP or network errors are logged as `watcher error` instead of `IMAP connection dropped`.
- With several accounts and none selected, Presets, Rules and Lists sent you to the Accounts page with "Select an account first.", and the Accounts page had no way to select one. These pages now show the accounts to pick from right there (Training too), and each account on the Accounts page has a **Use this account** button. The selected account is marked `selected`.

### Changed
- Email history retention (`email_prune_days`) is its own setting on the Config and Setup pages. Default `0` keeps every email record. When set, email records older than that are deleted with their log entries, and untracked mail older than the window is recorded without action.
- `DNS_FORWARDERS` environment variable: comma-separated IPv4 resolvers, optional `@port`. When set, the built-in unbound forwards every query to them instead of resolving on its own. For hosts that block or intercept outbound DNS, which shows up as `cannot resolve maps.rspamd.com: query timed out`.
- boxwatchr checks DNS through unbound at startup and logs a warning when `maps.rspamd.com` doesn't resolve. The rspamd page shows the DNS resolver state.
- "Select an account first" now says where to select one: the account menu in the top bar or the Use button on the Accounts page.
- README: the one rspamd restart after the first blocklist feed download logs `rspamd_srv_handler: cannot read from worker's srv pipe`, which is harmless.

## [2.2.0] - 2026-10-08

### Added
- Blocklists page with feeds of bad sender domains and addresses that apply to all accounts. Built in and enabled: disposable-email-domains and StopForumSpam toxic domains. Built in but off: wesbos burner email providers and disposable/disposable-email-domains. Custom feeds by URL, listing domains or sender addresses, with a refresh interval of 1 to 168 hours; plain, hosts-file, adblock and URL lines are understood. Downloads use ETag / Last-Modified, are capped at 20 MB and 300,000 entries, and refuse local addresses. A hit sets `sender_in_blocklist` or `sender_domain_in_blocklist` for the rules. The enabled feeds are also written to `config/rspamd/maps/` with a `multimap.conf`, so rspamd adds `BW_BLOCKLIST_DOMAIN`, `BW_BLOCKLIST_FROM_HDR` or `BW_BLOCKLIST_SENDER`. The page can also check whether an address or domain is listed.
- rspamd page: status (uptime, scanned and learned counts, Bayes learns, loaded maps), installed vs. latest rspamd version, action thresholds, Bayes `min_learns` and autolearn settings, DNSBL toggles, and an editor for your own `local.d` files. Every save runs rspamd's config test and puts the previous files back if it fails. "Test configuration" and "Apply (restart rspamd)" restart rspamd through supervisord. Files are written to `config/rspamd/local.d/`.
- Watchers are started, stopped and restarted as soon as an account is added, changed, enabled, disabled or deleted. A replacement only starts once the old watcher has stopped (it gets up to 60 s, scans stop between messages), so two watchers never work the same folder. The Accounts page shows each watcher's state, last error and processed count, and has a Restart button per account. A watcher that dies is restarted with backoff.
- Account filter on the Logs page.
- "Add matching rules" on the Lists page creates "Allowlisted senders" (keep in place, no further rules) and "Blocklisted senders" (learn spam, move to the spam folder) at the top of the rule list. Allowlisting does not train Bayes.
- `keep` rule action: leaves the message where it is and ends the actions, like a move does. A rule can't have both. With Continue processing, the last matching rule decides between move and keep.
- One-time setup token for the first-run wizard, printed in the container log and written to `data/setup-token`. Setup and Test Credentials refuse to run without it.
- Monitoring starts as soon as the setup wizard is saved. The container no longer needs a restart after setup.
- The first scan of a new account records the mail already in the folder as a baseline, without scoring it or running rules. Controlled by the `baseline_new_accounts` key in the `config` table (default `true`). Whether a folder had its first scan is stored per account and folder, so the baseline never runs again, also when the first scan found an empty folder or old records were pruned. A newly watched folder of an existing account gets its own baseline. Headers are fetched and written 200 messages at a time. Untracked mail older than the retention window is recorded the same way, so pruned records are not processed twice.
- UIDVALIDITY is stored per account and folder. When it changes, the old UIDs are retired and existing records are matched by Message-ID or content.
- Emails whose actions failed, or that arrived while rspamd was down, stay pending and are retried on the 5-minute rescan, up to 5 times. If rspamd is still down on the 5th try, the rules run without a score and the email notes "rspamd unavailable, rules evaluated without a score".
- `WEB_PORT`, `RSPAMD_UI_EXPOSE`, `SECURE_COOKIES`, `TRUST_PROXY` and `ALLOW_LOCAL_IMAP` environment variables.
- Healthcheck in the image, `.dockerignore`, and `docker-compose.dev.yml` for building from source.
- Test suite, run with `python tests/run_tests.py`, and a CI workflow: ruff, compile check, tests, pip-audit (versions pinned), and a Docker build with a smoke test. The release workflow runs the same checks before it builds.
- Schema v5: `folder_state`, `blocklist_sources` and `blocklist_entries` tables, `emails.uidvalidity` and `emails.retry_count`. Schema v6: download state and last error per blocklist feed, and the built-in feeds. Schema v7: `folder_state.baseline_done`; folders that already have records count as scanned.

### Changed
- The dashboard listens on `WEB_PORT` (default 8143) inside the container instead of port 80. Change a `8143:80` mapping to `8143:8143`, or set `WEB_PORT=80`.
- `docker-compose.yml` uses `ghcr.io/riddix/boxwatchr:latest` and `restart: unless-stopped`, and no longer publishes port 11334.
- The Dockerfile tracks the rspamd 4.x line instead of one pinned build, checks that the rspamd key file holds exactly one key with the expected fingerprint, and records the installed version in `/app/RSPAMD_VERSION`. Updating rspamd means pulling or rebuilding the image.
- `/etc/rspamd/local.d` is rebuilt on every rspamd start from the baked defaults, the generated files and `config/rspamd/local.d/`, in the order described in `config/rspamd/local.d/README.md`. If rspamd's config test fails with the user files, rspamd starts without them.
- Redis saves Bayes data at least every 60 seconds (`--save 60 1`) and uses `noeviction` with the 256 MB cap, so training data is never evicted.
- Log retention now also deletes email records older than the retention window.
- With Continue processing, the actions of all matching rules are merged. Later rules win, opposite actions cancel each other, the move runs last.
- Dedup checks the Message-ID first and falls back to the content hash. A Message-ID match only counts when sender, subject, date and recipients match too, so a reused Message-ID can't make a different message skip the rules. A second copy of a message whose first copy is still in the folder is processed as its own email.
- Enabling a preset points its move at the account's Junk or Spam folder. Editing a preset updates its rule in place, so the rule keeps its position, enabled state and Continue processing setting.
- A rule that moves to a missing folder is skipped until the folder exists, and a missing watched folder only stops that account's watcher. Both used to stop boxwatchr.
- rspamd answers are split into transient errors (no connection, timeout, 5xx), which keep the email pending, and rejections (4xx), after which the rules run without a score.
- Release notes in the update toast are shown as plain text.
- Startup waits up to 90 seconds per service.
- supervisord and the bundled services log to the container output.
- Reverse proxy examples point at port 8143, forward the real scheme, cap request bodies at 2 MB and pass the rspamd web UI through at `/rspamd-ui/` for private networks only.
- GitHub Actions updated to current major versions (Node.js 24) and pinned by commit.
- Werkzeug 3.1.9, requests 2.34.2, idna 3.20, urllib3 2.8.0, cryptography 50.0.2.

### Fixed
- Continue processing kept only the actions of the last matching rule.
- `not_equals` and `not_contains` on recipients and attachments matched as soon as one item passed. They now require every item to pass.
- One failing action aborted the remaining actions and no record was written for the email. Each action now runs on its own, and failures are noted on the email and retried.
- Every IMAP `LoginError` was treated as wrong credentials. Only real authentication failures stop a watcher now (retried every 15 minutes); throttling and "try again later" answers are retried with backoff.
- Watchers were only started at boot, so account changes needed a container restart.
- Run Rule ignored header fields, the stored rspamd verdict and the allow and block lists, so rules using them never matched there.
- The Training page fetched messages with `BODY[]`, which marked every message in the trained folder as read. It now opens the folder read-only and uses `BODY.PEEK[]`.
- On the IDLE path, any message with a known content hash was treated as moved back, so a second copy was never processed.
- A UIDVALIDITY change could make boxwatchr skip new mail or mix up records.
- The database flusher could be starved while watchers were busy. Queued rows are now flushed after 5 seconds at the latest.
- Added indexes on `emails (account_id, folder)`, `emails (account_id, processed)`, `logs (email_id)` and `logs (logged_at)`.
- Each schema migration step runs in its own transaction and can be re-run safely; a fresh schema and a migrated one are identical.
- `data/secret.key` is created with mode 0600, and a missing key is no longer replaced while encrypted passwords are still stored.
- tldextract downloaded the public suffix list on first use. It now only uses its bundled copy.
- The Docker build failed because the pinned rspamd build `4.0.1-1~8700333~trixie` is gone from the rspamd repository.
- A fatal error exited with code 2, which supervisord counted as a clean exit and did not restart, so the container stayed up and unhealthy. Fatal errors now exit with code 1 and supervisord restarts boxwatchr. If boxwatchr, rspamd, Redis or unbound keeps failing, the container stops with exit code 1 and Docker's restart policy takes over. On a normal stop boxwatchr gets 30 seconds (`stop_grace_period: 40s` in the compose file) to stop its watchers and write the database.
- A header with an RFC 2047 encoded word, such as an encoded subject, made boxwatchr lose the Message-ID, `header_*` rules never matched and the stored headers contained the body. The header block is now cut from the raw message first and each header is decoded on its own.
- A blocklist server sending a few bytes at a time could keep a download going past the 60 second limit.
- A new `multimap.conf` for the blocklist feeds now restarts rspamd once, from the background refresher, so the feeds are scored without a manual Apply.
- rspamd settings files that are missing on disk while settings are saved are written again at startup, followed by an rspamd restart.
- The rspamd restart no longer passes the supervisor password on the command line, and a config test or restart that times out is killed with all its child processes.
- unbound dropped answers from DNSBL servers that don't echo the query case back, looked for a trust anchor that doesn't exist in the container, and asked for a socket buffer size containers don't allow.
- The Dockerfile exposed port 8080 while the dashboard listened on 80.
- The entrypoint changed the owner of everything in `config/` and `data/` on every start, including the Redis data. It now only changes what PUID:PGID does not own yet, never follows symbolic links, refuses to start when `config/rspamd`, its `local.d` or `maps`, `data/redis` or `data/rspamd-ui-password` is a symbolic link, and leaves `data/redis/` to the redis user, who can now reach it.
- The update check asked nulcraft/boxwatchr for releases instead of this fork, asked GitHub again on every page load while GitHub was unreachable, and answered without a login. It now asks RiDDiX/boxwatchr in the background, at most once an hour (every 10 minutes after a failure), and requires a login.

### Security
- The rspamd controller listens on 127.0.0.1 inside the container unless `RSPAMD_UI_EXPOSE=true`. The scanner worker, Redis and unbound only listen on loopback.
- A generated rspamd password is created once, stored in `data/rspamd-ui-password` (0600) and no longer printed to the log.
- Account names and training job data could inject script into the Accounts and Training pages.
- Test Credentials could be aimed at the services inside the container or link-local addresses. Those are refused unless `ALLOW_LOCAL_IMAP=true`, and a stored password is only reused for the same host.
- Changing the web password now signs out every session, and requires the current password. Sessions expire after 12 hours.
- Web password hashes use PBKDF2-SHA256 with 600,000 iterations. Older hashes are upgraded on the next login.
- Behind a reverse proxy the login and Test Credentials rate limits counted every client as the proxy. With `TRUST_PROXY=true` the client IP comes from `X-Forwarded-For`.
- Content-Security-Policy, X-Content-Type-Options, X-Frame-Options and Referrer-Policy headers, Secure session cookies with `SECURE_COOKIES=true`, and request bodies capped at 2 MB.
- Bootstrap 5.3.3 and Bootstrap Icons 1.11.3 are bundled in the image. No page loads anything from a CDN.

### Removed
- python-dotenv and watchdog, which were no longer used.
- marked.js.
- The `build:` entry and the source bind mounts in `docker-compose.yml`. They live in `docker-compose.dev.yml` now.

## [2.1.0] - 2026-05-01

### Added
- Training page (`/training`) to feed a whole folder to rspamd's Bayes filter. Pick an account and a folder, then train it as spam or ham. The job opens its own IMAP connection so the watcher keeps running, posts every message to rspamd `/learnspam` or `/learnham`, and shows its progress in a table that refreshes every 3 seconds. In dry run it only logs what it would do.

## [2.0.4] - 2026-05-01

### Fixed
- `/lists` crashed with `TypeError` because `list.values` in the template resolved to the dict method instead of the entries. The key is now called `entries`.
- `/lists` redirected to the Accounts page when "All Accounts" was selected. It now falls back to the first account and shows which account it is working on.

## [2.0.3] - 2026-05-01

### Fixed
- rspamd refused to start: the `statistic.conf` added in 2.0.2 replaced the Bayes classifier without its statfiles, so the config test failed and the health check gave up. The autolearn settings moved into the generated `classifier-bayes.conf` and `statistic.conf` is gone.

## [2.0.2] - 2026-05-01

### Added
- rspamd's action and symbol names are stored with each email and shown on the detail page. Rules can match them with the new `rspamd_action` and `rspamd_symbol` fields.
- Header rule fields `header_from`, `header_reply_to`, `header_list_id`, `header_list_unsubscribe`, `header_return_path`, `header_authentication_results` and `header_received`, plus `header:<Name>` for any other header.
- Per-account allow and block lists for sender addresses and domains on a new Lists page, matched with the rule fields `sender_in_allowlist`, `sender_in_blocklist`, `sender_domain_in_allowlist` and `sender_domain_in_blocklist`. Lists are deleted with their account.
- A preset's actions can be changed per account under Actions on the Presets page.
- Explicit `actions.conf` (thresholds 4 / 6 / 15) and `replies.conf` for rspamd.
- Schema v4: `account_lists` table and the `emails.rspamd_action` and `emails.rspamd_symbols` columns, migrated in place.

### Changed
- rspamd pinned to 4.0.1 in the Dockerfile.

## [2.0.1] - 2026-05-01

### Fixed
- Two watcher threads processing mail at the same time could let the database flusher write a half-built batch and fail on log rows pointing at emails that weren't queued yet. Twenty failures in a row shut boxwatchr down. The processing flag is now a counter, and the flusher waits until every watcher is idle.
- Dedup lookups ignored the account, so a duplicate on a second account overwrote the UID on the first account's record.
- One bad row no longer fails a whole flush. Each row is written in its own savepoint.
- Deleting an account drops its queued emails before the rows are deleted.

### Added
- `tests/smoke_flusher_fix.py` covering the above.

## [2.0.0] - 2026-04-01

### Added
- Multiple IMAP accounts, each with its own credentials, watched folder and enable switch, managed on a new Accounts page. Every enabled account runs its own watcher thread that reconnects with exponential backoff.
- Account picker in the navbar. Dashboard, Emails, Rules and Logs show the selected account.
- Six built-in spam presets (crypto and investment scams, pharmacy, lottery, phishing, advance-fee fraud, adult content). Enabling one for an account turns it into a regular rule with editable patterns and actions.
- Per-rule enabled switch and a Continue processing option to let evaluation go on after a match.
- Schema v3: enable flags for accounts and rules, `rules.preset_id`, and the `presets` and `account_presets` tables.

### Changed
- IMAP settings moved from the Config page to the Accounts page.
- Images are published to `ghcr.io/riddix/boxwatchr` only. Docker Hub publishing was removed.
- Renamed action dropdown options "Flag message" and "Remove flag" to "Mark as flagged" and "Mark as unflagged" for consistency with "Mark as read" / "Mark as unread".
- Added a note to the rule form conditions section explaining which address fields normalize punctuation (Username, Subdomain + domain, Domain (no subdomain)) vs. which match the exact text (Full address, Full domain, TLD).

## [1.0.15] - 2026-03-26

### Fixed
- Removed dead `delete` and `spam` action type branches from `notes.py`. (#50)
- Non-move actions (learn_ham, flag, etc.) no longer disappear and cause "Rule is invalid" when saving. The form parser now iterates action types directly and only pulls a destination for move actions, instead of zipping two parallel lists that came back different lengths due to disabled inputs not being submitted. (#51)

## [1.0.14] - 2026-03-26

### Fixed
- Removed `delete` and `spam` from the action type dropdown in the rule form. Both were removed from `valid_actions` in 1.0.12 but left in the template, causing "Rule is invalid" if either was selected. (#48)

## [1.0.13] - 2026-03-26

### Fixed
- Logout form was sending the CSRF token under the field name `csrf_token` instead of `_csrf_token`, causing every logout attempt to return 403. (#46)
- Logout `<button>` now has `background: none; border: none` in `.site-nav-logout` to strip browser default button chrome. (#46)

## [1.0.12] - 2026-03-26

### Fixed
- Update toast now shows on every page load; dismissal sets a `bw_skip_version` cookie for 30 days keyed to the version. Removed sessionStorage suppression and "Don't show again" button. (#43, #44)
- `_login_failures` dict in `login.py` now prunes stale entries for all IPs, not just the current one, preventing unbounded memory growth. (#44)
- `compute_content_hash` consolidated into `database.py`; duplicate definition removed from `main.py`. (#44)
- Dead `delete` and `spam` branches removed from `imap.execute_action`. (#44)
- `_check_imap` in `health.py` now passes `timeout=10` to `IMAPClient`, preventing indefinite hangs during health checks. (#44)
- `logout` changed from GET to POST with CSRF validation; nav logout link replaced with a form. (#44)
- `_test_imap_rate_limited` in `setup.py` now checks the attempt count before recording, so the limit is enforced at exactly `_TEST_IMAP_MAX_ATTEMPTS`. (#44)
- `_update_log_level` in `config.py` now updates `DatabaseHandler` instances in addition to `StreamHandler`s. (#44)
- `reload_rules` alias removed from `rules.py`; all callers updated to use `load_rules` directly. (#44)
- Dashboard rule match counts now computed in SQL using `JSON_EXTRACT` and `GROUP BY` instead of fetching all rows into Python. (#44)

## [1.0.11] - 2026-03-26

### Fixed
- Emails manually moved out of Junk back to the monitored folder are no longer re-processed. Dedup now uses a SHA-256 hash of sender, subject, date, and recipients rather than the Message-ID header, which is not present on all messages. (#41, #42)

## [1.0.10] - 2026-03-26

### Changed
- Redesigned update toast: header now shows "Update X.Y.Z Available", body renders GitHub release notes as markdown via marked.js with a scrollable 25vh container, changelog link removed, close button shrunk. (#38)
- Styled page headers with a white-to-gray gradient text, fading underline, and filled Bootstrap Icons in both headers and nav links. Removed back-link breadcrumbs from rule form and email detail pages. (#39)

## [1.0.9] - 2026-03-26

### Added
- Added DISCLOSURES.md covering privacy, credential storage, third-party software licenses, and security vulnerability reporting. (#32)

### Fixed
- Fixed version check reporting a stale version by switching from reading the raw VERSION file on the main branch to the GitHub Releases API, which always reflects the latest published release. (#33)

### Changed
- Renamed rule condition field labels for clarity: "local part (before @)" to "Username", "domain name" to "Subdomain + domain", "domain root" to "Domain (no subdomain)". Removed redundant Sender/Recipient prefix from dropdown options. (#36)
- Made the version number in the navbar more prominent and adjusted the logo gap.

### Removed
- Removed PyYAML dependency, which was no longer used. (#35)

## [1.0.8] - 2026-03-25

### Changed
- Disabled unused rspamd workers (fuzzy storage, proxy) and modules (dkim_signing, arc_signing, replies, spamtrap, neural, mx_check, ratelimit) to reduce memory and CPU overhead. (#30)
- Set rspamd log level to warning to reduce log noise. (#30)
- Reduced Redis RDB snapshot frequency from every 60 seconds to every 10 minutes. (#30)
- Capped Redis memory at 256MB with LRU eviction to prevent unbounded growth. (#30)

## [1.0.7] - 2026-03-25

### Changed
- Replaced the `>` prefix in the navbar brand with the logo image. (#28)
- Pushed navbar links to the right side within a constrained container so they align with page content. (#28)
- Added favicon and apple-touch-icon across all pages. (#28)
- Updated the login page to show the logo and version number. (#28)

## [1.0.6] - 2026-03-25

### Fixed
- Fixed IMAP fetch silently marking every processed message as read. Switched from RFC822 to BODY.PEEK[] so the server does not set the \Seen flag when boxwatchr reads a message. (#24)

## [1.0.5] - 2026-03-25

### Added
- Added version number to the navbar next to the brand. Reads the VERSION file baked into the image at startup.
- Added update check: the dashboard fetches the latest version from GitHub once per browser session and shows a toast in the bottom right if a newer version is available. Includes a changelog link, a session-dismiss X button, and a per-version "Don't show again" option stored in localStorage.
- Added Check for Updates toggle to the config page. When disabled, no outbound request to GitHub is made and the toast is never shown.

## [1.0.4] - 2026-03-24

### Changed
- Replaced the repeated `get_connection() / try / finally conn.close()` pattern across `database.py` and all web modules with a `_db()` context manager, exported as `db_connection` for use outside the module.

## [1.0.3] - 2026-03-24

### Added
- Added nginx and Apache reverse proxy example configurations under `reverse-proxy/`. Covers SSL, OCSP stapling, security headers, IP-based access control, optional basic auth, and sub-path proxying for the rspamd web UI at `/rspamd/`.
- Added periodic rescan every 5 minutes in IMAP IDLE mode to catch messages missed when IDLE fires partway through a bulk move. The IDLE session terminates early, the folder is reconciled against the database, then IDLE resumes.

### Changed
- Documented that containers assigned a dedicated IP address (common in Unraid bridge/macvlan networks) must be accessed directly on the container ports (80 and 11334), not the host port mappings.

## [1.0.2] - 2026-03-24

### Fixed
- Marked `config/.env` as optional in `docker-compose.yml` so the container starts without the file present.

### Changed
- Added setup instructions for Unraid, Portainer, Synology, and other Docker GUI platforms that configure containers through environment variables rather than an env file.
- Clarified that timestamps are stored in UTC and converted to the configured timezone at display time, so `TZ` can be changed at any time without affecting stored data.
- Fixed incorrect claim that the rspamd web interface is inaccessible when no password is set. The generated password is printed to the container logs at startup.
- Removed stale reference to a `greylist.conf` file in the `config/` mount. Greylisting is disabled automatically by the container entrypoint and no file is written to the host.
- Moved Config page documentation into the dashboard pages section alongside Dashboard, Emails, Rules, and Logs.
- Expanded Config page description to cover all editable fields and behavior on save.
- Added reverse proxy recommendation to the security section, including a note that SSO/identity-aware proxy authentication passthrough has not been tested.

## [1.0.1] - 2026-03-24

### Fixed
- Baked greylist config into the container entrypoint so a fresh install works without needing any pre-created config files.

## [1.0.0] - 2026-03-24

### Added

- Initial Public Release.
- IMAP IDLE monitoring with polling fallback for detecting new messages in real time.
- rspamd integration for spam scoring with per-message symbol and score reporting.
- Bayesian learning support via rspamd for marking messages as ham or spam.
- Rule engine with ordered, first-match evaluation; conditions support sender, recipient, subject, headers, attachments, and rspamd score.
- IMAP actions: move (different folders, trash, Junk, etc.), copy, mark read/unread, flag/unflag.
- SQLite-backed email log with async write queue and automatic pruning.
- Flask web dashboard with email list, per-message detail view, rule manager, logs, and config pages.
- First-run setup wizard for IMAP account and application configuration.
- Single Docker container with supervisord managing rspamd, Redis, unbound, and Flask.
- Redis-backed rspamd Bayesian persistence via bind mount.
- Local recursive DNS via unbound for rspamd blocklist lookups.
