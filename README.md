<p align="center"><img src="https://raw.githubusercontent.com/RiDDiX/boxwatchr/refs/heads/main/images/logo/128px.png"></p>

# > boxwatchr

A self-hosted email filtering daemon that watches your IMAP mailboxes, scores every incoming message with a spam engine, runs it through your custom rules, and takes action automatically. No cloud, no subscriptions, just your server doing exactly what you tell it to.

This is a fork of [nulcraft/boxwatchr](https://github.com/nulcraft/boxwatchr), the original project by nulcraft, extended here with multiple accounts, preset rule packs, allow and block lists, blocklist feeds, spam reporting from your mail client, antivirus scanners, an rspamd settings page, extra detection checks, a quarantine, rescans, newsletters, notifications, OAuth2 and two-factor login, and backups.

---

## What does it actually do?

boxwatchr connects to one or more email accounts over IMAP, watches a folder on each of them in real time, and for every new message it:

1. Scores the email with **rspamd** (a spam analysis engine) and gets back a spam score, the action rspamd recommends, and the names of the rspamd checks (symbols) that fired.
2. Runs the email through that account's **custom rules** in order. The first rule that matches wins, unless you told it to keep going.
3. **Takes action.** Move it to a folder, mark it read, flag it, submit it to spam training, whatever you told it to do.
4. Logs everything to a **SQLite database** and shows you a dashboard of everything that happened.

Think of it like email filters on steroids, with a spam engine backing up every decision, and a dashboard so you can see exactly what happened to every message.

---

## Features

- Multiple IMAP accounts, each with its own watcher, rules, presets and lists. Adding, changing or disabling an account takes effect right away. Password or OAuth2 sign-in (Microsoft 365, Gmail).
- Real-time monitoring via IMAP IDLE (or polling if the server doesn't support IDLE), plus a rescan every 5 minutes to catch anything IDLE missed
- Spam scoring with rspamd, a production-grade spam analysis engine
- Bayesian spam learning, from your rules or in bulk from a folder you already sorted by hand
- Report spam and not-spam with your mail client's junk button, by moving mail into a folder, or from Thunderbird with the add-on in `contrib/thunderbird-report/`
- Flexible rule engine: sender, display name, recipient, subject, headers, attachments, spam score, rspamd action and symbols, allow and block lists, lists of values to match in one condition, and 30 detection fields (sender history and contacts, lookalike domains and names, SPF/DKIM/DMARC, domain age, HTML smuggling, QR codes, encrypted archives, attachment hashes, sending country, language, bounces, text in images, a local LLM's opinion)
- A rule builder with a dry run against your stored mail, and shadow mode per rule, per account or for everything
- 17 built-in preset packs (authentication failures, phishing, spoofing, dangerous attachments, malware, scams, newsletters and more) with risk levels and a recommended set, switched on per account
- Per-account allow and block lists, and shared blocklist feeds of disposable and abusive sender domains and of phishing and malware link hosts
- A quarantine with release, undo and a safe preview, an audit trail that explains every decision, and a move limit per run
- Rescans of whole folders (dry run first), explicit historical rescans after feed updates, and campaign search across all accounts
- Newsletter overview with one-click unsubscribe and cleanup, sender history, and trusted contacts from your Sent folder or a CardDAV address book
- Notifications to webhooks, ntfy, Telegram, Matrix and e-mail, with daily or weekly digests
- An rspamd page for thresholds, Bayes autolearn, DNS blocklists, antivirus scanners and your own rspamd config files, with a config test before anything is applied
- Optional virus and macro scanning: ClamAV and olefy containers behind a compose profile, ICAP antivirus servers, Kaspersky Scan Engine, VirusTotal and MetaDefender
- Dashboard with charts, trends, top rules, symbols and domains, and a global search, in a dark or light theme
- Full email log with filters and bulk actions, so you can see every message that came through and what happened to it
- Dry run mode so you can see what boxwatchr would do before you commit to letting it run for real
- Two-factor login, single sign-on through OpenID Connect, revocable sessions and scoped API tokens
- Backup and restore of the database, settings and Bayes data from the dashboard
- Rule changes made in the dashboard take effect immediately, no restart needed.
- Completely self-hosted. No telemetry, no accounts, no cloud service in the middle. Every check that asks an outside service is off until you turn it on.

---

## Screenshots

The screenshots in `images/screenshots/` show the 1.0.x interface from before multi-account support and the 2.4.0 redesign. They're kept for reference until new ones are taken.

---

## What you need

- **Docker** and **Docker Compose** installed on your server
- An email account that supports IMAP (Gmail, Fastmail, your own mail server, pretty much anything)
- A few minutes to set it up

That's it. You don't need to install Python, Redis, rspamd, or anything else. The Docker image includes everything.

---

## Getting started

boxwatchr needs two persistent directories on your host: one for config and one for data. Create them wherever you want to store them:

```
mkdir -p boxwatchr/config boxwatchr/data
```

### Option 1: Docker run

```
docker run -d \
  --name boxwatchr \
  --restart unless-stopped \
  -p 127.0.0.1:8143:8143 \
  -v /path/to/config:/app/config \
  -v /path/to/data:/app/data \
  -e PUID=1000 \
  -e PGID=1000 \
  -e TZ=America/New_York \
  ghcr.io/riddix/boxwatchr:latest
```

Replace `/path/to/config` and `/path/to/data` with the actual absolute paths on your server. Docker run does not support relative paths. The `-e` flags are optional. Skip them to use the defaults (PUID/PGID 1000, UTC timezone, generated rspamd password).

### Option 2: Docker Compose

Create `docker-compose.yml` in your `boxwatchr` folder:

```yaml
services:
  boxwatchr:
    image: ghcr.io/riddix/boxwatchr:latest
    container_name: boxwatchr
    restart: unless-stopped
    ports:
      - "${BOXWATCHR_BIND:-127.0.0.1}:8143:8143"
      # rspamd web UI, see "rspamd web interface" below
      # - "127.0.0.1:11334:11334"
    volumes:
      - ./config:/app/config
      - ./data:/app/data
    env_file:
      - path: ./config/.env
        required: false
```

The [`docker-compose.yml`](docker-compose.yml) in this repository also includes the optional ClamAV and olefy scanners, which only start with `docker compose --profile av up -d` (see [Antivirus and content scanners](#antivirus-and-content-scanners)), and an optional local language model, which only starts with `docker compose --profile llm up -d` (see [OCR and a local LLM](#ocr-and-a-local-llm)).

Optionally create `config/.env` to set environment variables. [`config/.env.example`](config/.env.example) has every option with a short explanation. The common ones:

```
PUID=1000
PGID=1000
TZ=America/New_York
RSPAMD_PASSWORD=
```

Then start it:

```
docker compose up -d
```

### After starting

The dashboard serves HTTPS on port **8143**. Give the first startup up to a minute while rspamd and the DNS resolver initialize. The example publishes to loopback. On a remote Docker host, tunnel it with `ssh -N -L 8143:127.0.0.1:8143 user@your-server` and open `https://localhost:8143`.

For local setup, boxwatchr generates `data/web-tls/cert.pem` for `localhost`, `127.0.0.1` and `::1`. It logs the certificate's SHA-256 fingerprint on startup. Retrieve the public PEM directly from your Docker host, compare its fingerprint with the startup log using `openssl x509 -in data/web-tls/cert.pem -noout -fingerprint -sha256`, then trust that certificate for this site in your browser before entering credentials. `curl --cacert data/web-tls/cert.pem https://127.0.0.1:8143/setup` uses the same certificate. Keep the corresponding `key.pem` private and preserve the `web-tls` directory across restarts. The generated certificate expires after one year. To replace it, stop the container, remove the generated pair, restart, and verify and trust the new fingerprint.

For production, mount the certificate chain and its private key read-only and set `WEB_TLS_CERT` and `WEB_TLS_KEY` to their paths inside the container. The configured `PUID` must be able to read both. Set `WEB_TLS_NAME` to the DNS name or IP in the certificate's subject alternative names that the internal health check should verify. If your certificate uses a private CA, set `WEB_TLS_CA` to that CA's PEM and trust the CA in your clients. Use `BOXWATCHR_BIND` in the Compose project's `.env` or shell to publish on a specific non-loopback interface for direct HTTPS access. Behind a reverse proxy, keep the backend on loopback or a private network and configure verified HTTPS upstreams as shown in [Reverse proxy](#reverse-proxy).

You'll be taken to the setup wizard. It asks for a **setup token**, a one-time code that keeps anyone else on your network from claiming a fresh install before you do. The token is printed in the container log on every start until setup is done:

```
docker compose logs boxwatchr | grep "setup token"
```

It's also written to `data/setup-token`, which is deleted once setup is complete.

### Upgrading from an older version

- **HTTPS.** Change dashboard and API URLs from `http://` to `https://` in bookmarks, scripts, Thunderbird and any proxy. Configure a certificate and the upstream trust settings above before signing in. The dashboard always marks session cookies `Secure`; remove `SECURE_COOKIES` from old configurations. The optional rspamd UI also switched to HTTPS.
- **Mail and integrations.** Switch accounts and SMTP from `None` to `SSL` or mandatory `STARTTLS` using your provider's settings. Change HTTP integration endpoints to HTTPS with valid certificates. Plaintext legacy settings cannot connect. For the shipped scanners and Ollama, switch to the [Unix socket paths](#clamav-and-olefy-with-docker-compose) and [HTTPS Ollama URL](#ocr-and-a-local-llm) below.

- **Port mapping.** The dashboard used to listen on port 80 inside the container. It now listens on `WEB_PORT`, which defaults to 8143. If your compose file or `docker run` command maps `8143:80`, change it to `8143:8143`, or set `WEB_PORT=80` to keep the old mapping. Match the container side of the port mapping to `WEB_PORT`.
- **rspamd web interface.** Port 11334 is no longer reachable from outside the container unless you set `RSPAMD_UI_EXPOSE=true`. See [rspamd web interface](#rspamd-web-interface).
- **rspamd password.** If you don't set `RSPAMD_PASSWORD`, the generated password is no longer printed to the log and no longer changes on every start. It's in `data/rspamd-ui-password`.
- **Email history retention.** 2.2.0 deleted email records together with log entries, using the Log Retention value. 2.2.1 stops that: Log Retention only deletes log entries again, and email records have their own setting, **Email history retention**, which keeps every record by default. Records that 2.2.0 already deleted can't be brought back.
- **Presets (2.3.0).** The six old packs are replaced by 17 new ones, each with one or more rules. An account that had an old pack on gets the pack that replaced it: Crypto & Investment Scams becomes Crypto and investment scams, Pharmacy & Health Spam becomes Pharmacy and health spam, Adult Content becomes Adult content and dating spam, Lottery & Prize Scams and Advance-Fee & 419 Fraud become Advance-fee, lottery and inheritance fraud, and Phishing & Fake Account Alerts becomes Phishing links and fake account alerts. Their rules are rebuilt on the first start and are now named `[Preset] <pack>: <rule>`. A destination you set is kept. An actions override becomes a destination (when it moved somewhere) or **flag only** (when it flagged without moving); any other override is dropped and logged as a warning. See [Presets](#presets).
- **antivirus.conf and external_services.conf (2.3.0).** boxwatchr writes these two files in `config/rspamd/local.d/` from the rspamd page once you switch a scanner on there. Your own versions (without the `# Managed by boxwatchr` header) are left alone, and the rspamd page says so when you save; delete yours if you want the page to manage the scanners.
- **Reporting (2.3.0).** Reporting is opt-in per account: nothing is reported until you pick a report folder on the account's edit page, and reported senders only go on the lists once you tick **Add reported senders to lists**.
- **Image.** This fork publishes `ghcr.io/riddix/boxwatchr`. If you're coming from `nulcraft/boxwatchr`, change the image name.
- **Database.** The schema is migrated automatically on the first start. Back up `data/` before you upgrade.

**From 2.3.x to 2.4.0:**

- **Schema v9.** The database is migrated on the first start: new columns on emails, rules and accounts, and tables for the audit log, background jobs, sender history and trusted contacts, notifications, sessions, API tokens, newsletters and junk keywords. Each step runs in a transaction and can run again safely. A migrated database can't be opened by 2.3.x any more (it refuses a newer schema), so back up `data/` first, or download a backup from **Settings > Maintenance** after the upgrade.
- **Sign in again.** Sessions are now kept on the server, so the session cookie from 2.3.x isn't valid any more and you're asked for the password once. A restore from a backup signs everyone out as well.
- **Config is now Settings.** The Config page moved to **Settings**, grouped into General, Processing, Protection, Notifications, Security, Maintenance and About (`/settings/<group>`). `/config` redirects to `/settings/general`. The web password is under **Settings > Security**.
- **Report tokens.** Each account's API token for `/api/report` became a token with the scope `report` in the token list under **Settings > Security**. It keeps working unchanged; the Thunderbird add-on doesn't need a new one.
- **Junk buttons report, opt-in for existing accounts.** **Learn from the junk buttons of mail clients** is off for every account that existed before the upgrade and on for accounts added later. Turn it on on the account's edit page if you want marking a message as junk in your mail client, or moving a message boxwatchr filed as spam back to the watched folder, to count as a report. Such reports teach rspamd and move the message; they never change the block and allow lists. Keywords already set when 2.4.0 first checks a folder don't count. See [Junk buttons in your mail client](#junk-buttons-in-your-mail-client).
- **Moves per run.** A scan, a rescan or a job stops after 200 moves per account (the account's **Moves per run**). When you turn dry run off with a lot of pending mail, the rest is handled by the next runs, 5 minutes apart. Raise the limit on the account's edit page if that's too slow.
- **Sender history starts empty.** The detection fields about senders (`sender_is_new`, `sender_first_seen_days`, `sender_message_count`) only know mail that arrives after the upgrade, so for a while most senders count as new. Don't build a rule on `sender_is_new` until the history has filled up, or scan the Sent folder first (see [Senders and trusted contacts](#senders-and-trusted-contacts)).
- **Checks that ask the internet are off.** Domain age, sending country, attachment hash lookups, OCR and the LLM stay off until you switch them on under **Settings > Processing**. See [Detection fields](#detection-fields).

---

### Environment variables

**PUID and PGID** are the user ID and group ID that the boxwatchr process runs as inside the container. Match these to your host user so files written to `config/` and `data/` are owned by you and not root. Run `id` on your server to find your values (Unraid usually uses 99 and 100):

```
$ id
uid=1000(youruser) gid=1000(youruser) groups=...
```

**TZ** is your timezone in standard format, like `America/New_York`, `Europe/London`, or `Australia/Sydney`. Timestamps are stored in UTC and converted at display time, so you can change this anytime without affecting your data.

**RSPAMD_PASSWORD** is the password for the rspamd web interface. If you leave it blank, a random password is generated on the first start and stored in `data/rspamd-ui-password`. It is never printed to the log, and it stays the same across restarts. Delete that file and restart to get a new one.

**RSPAMD_UI_EXPOSE** decides whether the rspamd web interface can be reached from outside the container. By default it only listens on 127.0.0.1 inside the container. Set it to `true` and publish port 11334 to use it.

**WEB_PORT** is the port the dashboard listens on inside the container. Default `8143`.

**WEB_TLS_CERT**, **WEB_TLS_KEY**, **WEB_TLS_NAME** and **WEB_TLS_CA** configure the dashboard certificate and health check as described under [After starting](#after-starting).

**TRUST_PROXY** uses the nearest proxy’s `X-Forwarded-For` value for rate limiting. Enable it when only the proxy can reach the backend.

**DNS_FORWARDERS** makes the built-in resolver forward every DNS query to the resolvers you list, comma-separated IPv4 addresses with an optional `@port` (`192.168.1.1` or `192.168.1.1@5353,192.168.1.2`). Leave it unset and the resolver asks the root DNS servers itself, which needs outbound port 53; when those are unreachable at startup it falls back to the resolvers in the container's `/etc/resolv.conf`. Set it to choose the resolver yourself (a local recursive resolver gives the best DNSBL results); see "cannot resolve maps.rspamd.com" under [Troubleshooting](#troubleshooting).

**ALLOW_LOCAL_IMAP** affects the **Test Credentials** button and saving an account (in setup and on the Accounts page). By default both refuse IMAP hosts that resolve to a loopback, link-local or unspecified address, so they can't be used to probe the services inside the container or a cloud metadata endpoint. Private LAN addresses (192.168.x.x and friends) are allowed. Set it to `true` if your IMAP server really lives on one of the blocked addresses.

---

## Running on Unraid, Portainer, Synology, or other Docker GUI platforms

If your platform manages containers through a GUI rather than docker-compose, skip the `.env` file entirely. Unraid users can add the template from [`contrib/unraid/boxwatchr.xml`](contrib/unraid/boxwatchr.xml) (Docker tab > Add Container > Template repositories, or paste the raw URL `https://raw.githubusercontent.com/RiDDiX/boxwatchr/main/contrib/unraid/boxwatchr.xml`); it has every field below as a form field. Otherwise configure the container like this:

**Image:** `ghcr.io/riddix/boxwatchr:latest`

**Volumes:**
| Container path | Purpose |
|---|---|
| `/app/config` | Configuration storage |
| `/app/data` | Database, Bayesian data and keys |

**Environment variables:** set the ones you need in your platform's GUI. See the [environment variables reference](#environment-variables-reference) below.

**Ports:**
| Host port | Container port | Purpose |
|---|---|---|
| `8143` | `8143` | boxwatchr web dashboard |
| `11334` | `11334` | rspamd web interface (optional, needs `RSPAMD_UI_EXPOSE=true`) |

Do not use an env file or `--env-file` flag. Pass variables directly through your platform's environment variable interface. Pointing `--env-file` at a file that does not exist will prevent the container from starting.

**If you assign the container its own IP address** (common in Unraid using a bridge or macvlan network), port mappings are bypassed. For direct access, use `https://container-name:8143` and supply a certificate valid for that name or the container IP you use. For the rspamd UI, configure the [reverse proxy](#reverse-proxy) to verify the generated certificate and its `localhost` name.

---

## First-time setup

The setup wizard walks you through everything the first time. You only do this once.

### Setup token

Paste the token from the container log (see [After starting](#after-starting)). The wizard and its **Test Credentials** button both refuse to work without it.

### IMAP credentials

For browser sign-in during first-run setup, enter the setup token and choose a dashboard password to open the account form. There, select Gmail, Microsoft 365 / Outlook, or another configured OAuth provider and use its browser flow. The provider fills in its IMAP server and uses verified implicit TLS on port 993. For **Manual IMAP**, enter the connection details from your mail provider in the setup wizard.

- **Account Name:** Just a label for yourself, like "Gmail" or "Work Email" (I like to use my email address here)
- **IMAP Host:** Your mail server's IMAP address (e.g. `imap.gmail.com`, `imap.fastmail.com`)
- **Port:** Almost always `993` for implicit TLS (SSL), `143` for STARTTLS
- **TLS Mode:** Choose `SSL` (implicit TLS) or `STARTTLS`. Both require successful certificate verification before authentication.
- **Username:** Your email address or IMAP username
- **Password:** Your email password, or an app password if your provider requires it

For Manual IMAP, click **Test Credentials** to verify the connection and load the folders. For browser sign-in, follow the provider flow below.

### Watch Folder

This is the folder boxwatchr monitors for new messages. Usually this is `INBOX`. If your server uses a different folder naming convention (some IMAP servers use `INBOX` under a namespace), the test connection will show you exactly what's available.

### Application settings

**Log Level** controls how much detail shows up in the system logs. `INFO` is the right choice for most people. `DEBUG` is very noisy. Only use it if something is broken and you're trying to figure out why.

**Log Retention** is how many days of log entries to keep. Set `0` to keep them forever, or enter a number like `7` to clean up entries older than 1 week. Pruning runs once an hour. Word of warning: the logs table can grow to be HUGE. You've been warned. Prune often if necessary.

**Email history retention** is how many days of email records to keep (the rows on the Emails page, with their log entries). `0`, the default, keeps every email record. Most people want that: the records are how boxwatchr knows which mail it has already handled.

**Dry Run:** Leave this alone for now. This is one of the most important features to understand, and it's covered in detail below. The short version is that when dry run is on, boxwatchr runs your rules and tells you what it would do, but doesn't actually move or modify any emails. Use this to make sure your rules are right before letting it loose.

### Web Password

Optional, but recommended if your dashboard is accessible over a network. Leave it blank if you're behind a reverse proxy that handles authentication, or if you're the only one who can reach it. Two-factor login and single sign-on can be added later under **Settings > Security**.

Click **Save** to complete setup. Manual IMAP accounts start monitoring as soon as setup is saved. Browser sign-in accounts start after you complete the provider flow and save the account.

### The first scan is a baseline

The first time an account is scanned, the mail already sitting in the watched folder is recorded with the note "Recorded as baseline, no action taken." Only the headers are fetched. Nothing is scored, no rules run, nothing is moved. From then on, every new message goes through the full pipeline. This keeps a new account from suddenly moving or training on years of old mail.

If you'd rather have existing mail scored and run through your rules on the first scan, set the `baseline_new_accounts` key in the `config` table to `false` before the account's first scan. There is no switch for this in the dashboard. With the container stopped:

```
sqlite3 data/boxwatchr.db "INSERT OR REPLACE INTO config (key, value) VALUES ('baseline_new_accounts', 'false')"
```

When Email history retention is set, mail in the folder that is older than the retention window is also recorded without any action, so pruned records don't get processed a second time. With it at `0` nothing is pruned and this never comes up.

---

## Accounts

The **Accounts** page lists your IMAP accounts. Each one runs its own watcher, and its current state is shown next to it: `starting`, `scanning`, `idle`, `processing`, `reconnecting`, `auth_failed` or `stopped`, along with the last error if there was one.

You can add, edit, enable, disable and delete accounts there, and restart a single watcher. Every change starts, stops or restarts the affected watcher right away. You don't need to restart the container. Changing the host, port, username, password, folder, TLS mode or poll interval restarts that account's watcher; renaming it doesn't. Changing the host, port or TLS mode needs the password typed in again, so the stored one is never sent to a different server.

If the server rejects the login, the watcher stops and tries again every 15 minutes, or immediately when you save the account. A dropped connection is retried with a growing delay, from 5 seconds up to 2 minutes.

Deleting an account deletes its rules, presets, lists, email history, sender history, trusted contacts, newsletters, API tokens and jobs. Log entries are kept, they just lose the link to the deleted emails.

### Account settings

Besides the connection, an account's edit page has these settings under **Folders and processing**:

| Setting | Default | What it does |
|---|---|---|
| **Sent folder** | detected | The folder with the mail you sent. Its recipients become trusted contacts when you scan it, and bounces and replies are checked against it. "Detect from the server" uses the folder the server marks `\Sent`, otherwise `Sent`, `INBOX.Sent`, `Sent Items` or `Sent Messages`; the form shows which one it found. |
| **Trash folder** | detected | Where Delete in the quarantine and the newsletter cleanup move mail. Mail moved here is never a report. "Detect from the server" uses the folder the server marks `\Trash` (shown in the list once the watcher has seen it); there is no guess by name, so pick it here if your server marks none. |
| **Own domains** | empty | Domains you send from. Lookalikes of them and unauthenticated mail claiming to be from them are flagged by the detection fields. The domain of the user name counts anyway. |
| **Trusted Authentication-Results** | empty | The authserv-id your provider writes into its `Authentication-Results` header, for example `mx.example.com`. SPF, DKIM and DMARC are then read from that header only (anyone can add such a header further down). Without it they come from rspamd's own checks. |
| **Moves per run** | 200 | A scan, rescan, retro-scan, campaign or bulk job stops after this many moves on this account. See [Shadow mode and move limits](#shadow-mode-and-move-limits). |
| **Learn from the junk buttons of mail clients** | on (off for accounts from before 2.4.0) | See [Junk buttons in your mail client](#junk-buttons-in-your-mail-client). |
| **Send rule moves to the Trash folder instead of the spam folder** | off | While on, a rule's move to the spam folder goes to the Trash folder instead (when one is known), and the mail is still listed in the quarantine. |
| **Shadow mode** | off | Every rule of this account is evaluated and recorded, nothing is moved, flagged or learned. |

The edit page also has the report folders and the report token (see [Reporting spam and not-spam](#reporting-spam-and-not-spam)) and, for OAuth2 accounts, the **OAuth2 sign-in** box.

### OAuth2 sign-in

Microsoft 365, Outlook.com and Gmail can sign in with OAuth2 instead of a password or app password. boxwatchr uses the authorization-code flow with PKCE and keeps the refresh token encrypted, like the IMAP passwords, in the database. You need your own app registration with the provider, and the dashboard has to be reachable in your browser under the address you register: register the HTTPS dashboard address as your redirect URI.

The redirect URI is `https://<your dashboard>/oauth2/callback`. The account form shows the exact value for the address you opened it with. Behind a reverse proxy, preserve the original `Host` header and use HTTPS to the backend.

**Microsoft 365 and Outlook.com:**

1. Open [Microsoft Entra app registrations](https://aka.ms/AppRegistrations) and select **New registration**. Supported account types: "Accounts in any organizational directory" for Microsoft 365, with "and personal Microsoft accounts" to include Outlook.com addresses. boxwatchr signs in through the `common` endpoint by default; for an app limited to a single tenant (`AADSTS50194` otherwise), set **Microsoft tenant** under **Settings > Security** to your tenant id or domain (or `organizations`, `consumers`).
2. Redirect URI: platform **Web**, the URI above.
3. **API permissions > Add a permission**: the delegated permissions `IMAP.AccessAsUser.All` and `offline_access`. Grant admin consent if your tenant asks for it.
4. Open **Certificates & secrets > Client secrets > New client secret**. Copy the secret's **Value** and the app's **Application (client) ID**.
5. IMAP has to be enabled for the mailbox (Exchange admin center, mailbox, **Manage email apps**).

boxwatchr asks for the scope `https://outlook.office.com/IMAP.AccessAsUser.All offline_access`.

**Google / Gmail:**

1. In the Google Cloud console, create a project and configure the consent screen under **Google Auth Platform > Branding**. Set **Audience** to **Internal** for a Google Workspace domain, otherwise **External**. Add the scope `https://mail.google.com/` under **Data Access**.
2. With **External** and publishing status **Testing**, add your Gmail address under **Audience > Test users**. Google lets refresh tokens of apps in Testing expire after 7 days, so after that you have to connect again; publishing the app (unverified is fine for your own account) avoids it.
3. Open [Google Auth Platform > Clients](https://console.cloud.google.com/auth/clients), choose **Create client**, select **Web application**, and add the redirect URI above under **Authorized redirect URIs**. Copy the client ID and secret.

boxwatchr asks for `https://mail.google.com/` with offline access, so Google returns a refresh token on every consent.

**In boxwatchr:**

1. Select the provider and enter your mailbox address. Enter the OAuth client ID and secret if the account uses its own registration, or use the shared registration under **Settings > Security > OAuth2 apps for IMAP accounts**.
2. Use **Connect** for the selected provider. Sign in at the provider, grant IMAP and offline access, and return to boxwatchr to finish selecting your account settings.
3. On an existing account, use **Connect again** from the edit page if the provider revokes the grant.

**Other providers.** Administrators can add trusted providers at deployment time through the `IMAP_OAUTH_PROVIDERS` environment variable in `config/.env` and recreate the container. Supply a JSON object with one entry per provider. The key must start with a lowercase ASCII letter and contain only lowercase letters, digits and underscores, up to 32 characters. For example:

```dotenv
IMAP_OAUTH_PROVIDERS='{"work":{"label":"Work mail","authorize_url":"https://login.example.com/oauth/authorize","token_url":"https://login.example.com/oauth/token","scope":"imap offline_access","imap_host":"imap.example.com","mechanism":"OAUTHBEARER"}}'
```

The provider must support PKCE with `S256` and return a refresh token for offline access. Use its documented IMAP and offline scopes and choose `XOAUTH2` or `OAUTHBEARER` according to its IMAP service. The browser and the container must trust the certificates used by their respective provider endpoints. The IMAP service must support implicit TLS on port 993. Register the same dashboard HTTPS callback URI with this provider, then supply the client ID and secret on the account or Security page. Keep provider IDs stable for existing accounts.

The sign-in link is good for 10 minutes and only for one try. The access token is refreshed automatically when less than 5 minutes are left. If the provider revokes the refresh token (password change, an admin, 7 days in Google's Testing mode), the watcher reports `auth_failed`: click **Connect again with ...** on the account's edit page. A saved client secret is never shown again; leave the field blank to keep it. Changing the client id or the provider drops the stored tokens.

### All Accounts vs. one account

The account switcher at the left of the top bar picks one account or **All Accounts**, and each account on the Accounts page has a **Use this account** button. Both do the same thing; the selected account gets a `selected` badge.

- **All Accounts** shows everything on the Dashboard, Activity, Emails and Quarantine pages and in the search.
- **Rules, Presets, Lists, Senders, Newsletters and Rescan** always work on one account. With several accounts and none selected, these pages show the accounts to pick from right there. With only one account it's picked for you. If you switch accounts in another tab, a form still open for the old account is refused instead of changing the newly selected one.
- **Training** offers every account when All Accounts is selected, or just the selected one.
- **Campaigns** searches every account.
- **Logs** has its own account filter. It shows the log lines tied to that account's emails.

---

## Rules

Rules are the heart of boxwatchr. Each rule belongs to one account and has a **name**, a **match mode** (match all conditions, or match any condition), one or more **conditions**, one or more **actions**, an **enabled** switch, and a **Continue processing** option.

Rules are evaluated in order, top to bottom. By default the first rule that matches wins and processing stops there.

If a matching rule has **Continue processing** checked, evaluation goes on to the next rules, and the actions of every matching rule are merged:

- Later rules win. A later move replaces an earlier move, and a later action cancels its opposite from an earlier rule (mark read vs. mark unread, flag vs. unflag, spam vs. ham).
- The same action from two rules only runs once.
- Every other action runs before the move.
- Evaluation stops at the first matching rule that doesn't have Continue processing checked.

For example, rule 1 marks newsletters as read and continues, rule 2 moves anything with a spam score above 6 to Junk. A newsletter with a score of 8 ends up marked read and in Junk. A newsletter with a score of 2 is only marked read.

You can create, edit, reorder, disable and delete rules from the **Rules** page in the dashboard. Drag a rule by its handle to move it, or use the arrow buttons. Each rule shows how often it matched in the last 7 days (and how often in shadow mode), and rules that belong to a preset carry a `preset` badge. **Shadow** on a rule turns shadow mode on for that rule alone (see [Shadow mode and move limits](#shadow-mode-and-move-limits)). Rules are stored in the database alongside everything else. Changes take effect immediately without a restart. **Import** and **Export** move rules between accounts as JSON (rules generated by presets are not exported).

The rule form is a builder: pick a field, an operator and a value per condition row. Detection fields get a short hint and a yes/no or number input. A new rule can **Start from a template**: high spam score to the spam folder, lookalike senders, failed DMARC, brand-new sender domain, dangerous attachments, keep mail from contacts, newsletters to a folder.

A rule that moves mail to a folder that doesn't exist on the server gets the folder created when the watcher connects or the rule is saved (**Settings > Processing > Create missing folders**, on by default). The folder is subscribed, so mail clients list it, and gets its special-use role (`\Junk` for Junk or Spam, `\Trash`, `\Archive`) where the server lets a client set one (`CREATE-SPECIAL-USE`); Dovecot, Gmail and Microsoft do not, and clients recognise Junk, Spam and Trash by name there. With that switch off, such rules are skipped until the folder exists, and boxwatchr logs a warning about it when the watcher connects.

---

### Conditions

Each condition has three parts: a `field`, an `operator`, and a `value`. The dashboard gives you friendly dropdowns for all of these. The internal field and operator values are shown below for reference. They're what you see in exported rules.

#### Sender fields

For the following examples, assume the sender address is `newsletter@mail.newsletter.example.com`.

| Dashboard label | Field value | What it matches | Example |
|---|---|---|---|
| Full address | `sender` | The entire address | `newsletter@mail.newsletter.example.com` |
| Username | `sender_local` | Everything before the @ | `newsletter` |
| Full domain | `sender_domain` | Everything after the @ | `mail.newsletter.example.com` |
| Subdomain + domain | `sender_domain_name` | Subdomain and domain, no TLD | `mail.newsletter.example` |
| Domain (no subdomain) | `sender_domain_root` | Domain only, no subdomain or TLD | `example` |
| TLD | `sender_domain_tld` | Top-level domain only | `com` |

**Display name** (`sender_display_name`) is the name part of the first `From` header, in lower case: `paypal service` for `"PayPal Service" <billing@example.net>`. The address is split off before an encoded name is decoded, so a name like `boss@example.org` or `Müller, Hans` stays the name. It's empty when the header has only an address. Spammers put a trusted name or your own address there; the Display-name spoofing preset uses it.

#### Recipient fields

The same six options exist for the recipient addresses (To and Cc), under Recipient in the dropdown:

`recipient`, `recipient_local`, `recipient_domain`, `recipient_domain_name`, `recipient_domain_root`, `recipient_domain_tld`

#### Message fields

| Dashboard label | Field value | What it matches |
|---|---|---|
| Subject | `subject` | The email subject line |
| Raw headers | `raw_headers` | All raw email headers as one block of text |

#### Header fields

| Dashboard label | Field value | What it matches |
|---|---|---|
| From | `header_from` | The `From` header |
| Reply-To | `header_reply_to` | The `Reply-To` header |
| List-Id | `header_list_id` | The `List-Id` header |
| List-Unsubscribe | `header_list_unsubscribe` | The `List-Unsubscribe` header |
| Return-Path | `header_return_path` | The `Return-Path` header |
| Authentication-Results | `header_authentication_results` | The `Authentication-Results` header(s) |
| Received | `header_received` | The `Received` header(s) |
| *(not in the dropdown)* | `header:<Name>` | Any header, e.g. `header:X-Mailer` |

Header values are decoded and compared without regard to case. A header that appears more than once, like `Received`, is matched against all of its copies at once. The `header:<Name>` form isn't in the dropdown. Use it in imported rules or preset rules; the name may contain letters, digits, `-` and `_`.

#### Attachment fields

| Dashboard label | Field value | What it matches |
|---|---|---|
| Attachment file name | `attachment_name` | The full filename (e.g. `invoice.pdf`) |
| Attachment extension | `attachment_extension` | Just the extension (e.g. `pdf`, `exe`) |
| Attachment content type | `attachment_content_type` | The MIME type (e.g. `application/pdf`) |

#### rspamd verdict

| Dashboard label | Field value | What it matches |
|---|---|---|
| rspamd score | `rspamd_score` | The numeric spam score from rspamd |
| rspamd action | `rspamd_action` | The action rspamd recommends, e.g. `no action`, `greylist`, `add header`, `reject` |
| rspamd symbol | `rspamd_symbol` | The name of an rspamd symbol that fired, e.g. `DMARC_POLICY_REJECT` |

For `rspamd_symbol`, **equals** and **contains** both mean "this symbol fired" (the name has to match exactly, case doesn't matter). **does not equal** and **does not contain** mean it didn't fire. **contains any of** means at least one of the listed symbols fired, **contains none of** means none of them did. **is empty** means no symbols fired at all. The email detail page lists every symbol rspamd reported for a message, which is the easiest place to find names worth matching.

#### Allow / block lists

| Dashboard label | Field value | What it matches |
|---|---|---|
| Sender on allowlist | `sender_in_allowlist` | The sender address is on the account's allowed senders |
| Sender on blocklist | `sender_in_blocklist` | The sender address is on the account's blocked senders, or in an enabled sender blocklist feed |
| Sender domain on allowlist | `sender_domain_in_allowlist` | The sender's domain, or a parent domain, is on the account's allowed domains |
| Sender domain on blocklist | `sender_domain_in_blocklist` | The sender's domain, or a parent domain, is on the account's blocked domains or in an enabled domain blocklist feed |

These take the **equals** operator with a value of yes or no. See [Lists and blocklists](#lists-and-blocklists).

#### Detection fields

boxwatchr works these out for every message before the rules run, stores them with the email (the **Detection** section of the email page) and offers them in the rule form. Yes/no fields take **equals** with yes or no, number fields the four number operators, text fields the text operators. A check that is off, failed or has nothing to say gives the neutral value in the last column; a number field with an unknown value (`-1`) never matches.

| Field | Kind | What it is | Needs | Neutral value |
|---|---|---|---|---|
| `sender_first_seen_days` | number | Days since the account first got mail from this address | sender history (starts with 2.4.0) | `0` for a new sender |
| `sender_message_count` | number | Messages seen from this address before this one | sender history | `0` |
| `sender_is_new` | yes/no | First message from this address | sender history | |
| `sender_in_contacts` | yes/no | The address is a trusted contact | [trusted contacts](#senders-and-trusted-contacts) | no |
| `sender_lookalike_of_contact` | text | The contact address this sender imitates (`paypa1.com` for `paypal.com`, Cyrillic letters, `rn` for `m`) | trusted contacts | empty |
| `display_name_impersonates_contact` | text | The contact whose name or address is in the display name of mail from another address | trusted contacts | empty |
| `display_name_impersonates_own` | yes/no | One of your own domains (or its name, from four letters on) in the display name of mail from another domain | **Own domains** or an e-mail user name | no |
| `domain_lookalike_of_own` | yes/no | The sender domain imitates one of your own domains | **Own domains** or an e-mail user name | no |
| `domain_age_days` | number | Age of the sender domain from its RDAP registration date | `nrd_enabled` | `-1` |
| `domain_is_new` | yes/no | Sender domain registered less than 30 days ago | `nrd_enabled` | no |
| `auth_spf`, `auth_dkim`, `auth_dmarc` | text | `pass`, `fail`, `none` or `unknown` | **Trusted Authentication-Results**, otherwise rspamd's symbols | `unknown` |
| `own_domain_unauthenticated` | yes/no | Mail claiming one of your own domains that fails DMARC, or fails SPF and DKIM without a DMARC pass | **Own domains** or an e-mail user name | no |
| `sending_country` | text | Two-letter country of the first public IP in the `Received` headers | `geo_enabled` | empty |
| `sending_asn` | text | Its network, like `AS64496` | `geo_enabled` | empty |
| `language` | text | Language of the text: `en`, `de`, `fr`, `es`, `it`, `pt`, `nl`, `ru`, `pl`, `tr`, `zh` or `ja` | nothing | empty |
| `html_smuggling` | yes/no | Script that builds a file in the browser (`atob(`, `Blob(`, `createObjectURL` and friends) in an HTML or SVG attachment or the HTML body | nothing | no |
| `qr_code_url`, `qr_code_host` | text | The link in a QR code in an image (up to 10 images of up to 5 MB), and its host | nothing (`libzbar` is in the image) | empty |
| `encrypted_archive` | yes/no | An encrypted zip, 7z or rar attachment | nothing | no |
| `archive_password_in_body` | yes/no | The subject or text has something like `password: 1234` (also Passwort, Kennwort, mot de passe, contraseña, senha, wachtwoord, hasło, parola) next to the encrypted archive | nothing | no |
| `archive_scan_result` | text | `clean`, `infected` or `unknown`: a zip or 7z archive opened with that password in memory (at most 50 MB, zip bomb guard) and its files sent to ClamAV | ClamAV switched on on the rspamd page | `unknown` |
| `attachment_hash_verdict` | text | `clean`, `malicious` or `unknown` for the SHA-256 of the attachments | `hash_lookup_enabled`, optional keys | `unknown` |
| `is_bounce` | yes/no | A delivery status notification or a mailer-daemon bounce | nothing | no |
| `backscatter` | yes/no | A bounce for a Message-ID you never sent | a scanned Sent folder | no |
| `thread_hijack` | yes/no | A "Re:", "AW:", "Fwd:" ... subject without `In-Reply-To`/`References`, or referring only to mail this account never sent or got | a scanned Sent folder (only the first case works without it) | no |
| `ocr_text_hit` | text | Text read from the images of an image-only mail, when it contains a keyword of the sextortion or advance-fee presets | `ocr_enabled` and an image built with OCR | empty |
| `llm_verdict` | text | `spam`, `ham` or `unsure` from a language model | `llm_enabled`, `llm_provider`, `llm_url`, `llm_model` | empty |
| `llm_reason` | text | The model's one-sentence reason | the same | empty |

Lookalikes compare a skeleton of both names (Cyrillic and Greek letters that look Latin, digits that pass for letters, `rn` for `m`) and allow a similarity of 85% or two edits on the registrable domain. An exact match is never a lookalike, nor is the same name under another TLD (`posteo.de` and `posteo.net`) or a sender at a big mailbox provider (gmail.com, googlemail.com, outlook.com, hotmail.com, live.com, yahoo.com, icloud.com, me.com, mail.com, gmx.de, gmx.net, web.de, t-online.de, posteo.de, posteo.net, proton.me, protonmail.com, aol.com, fastmail.com, zoho.com, yandex.com).

Checks that ask a service on the internet skip it for 30 minutes after 3 failures in a row, remember a failed hash or Team Cymru lookup for an hour, and stop starting lookups 10 seconds into a message; the fields they didn't get to stay unknown. The local LLM is only skipped once those 10 seconds are up, never cut short.

**Turning the opt-in checks on.** The switches are under **Settings > Processing > Detection**:

| Switch | Config key | What leaves your server |
|---|---|---|
| Domain age lookups (RDAP) | `nrd_enabled` | The sender domain, to `https://rdap.org/domain/<domain>`, which redirects to the registry. Answers are kept 30 days, failures one day. |
| Sending country and network | `geo_enabled` | A DNS TXT query for the sending IP (`<reversed IP>.origin.asn.cymru.com`) to Team Cymru, through the container's resolver. Cached a day. |
| Attachment hash lookups | `hash_lookup_enabled` | The SHA-256 of up to 10 attachments per message, never the files: CIRCL hashlookup (known good files), MalwareBazaar, and VirusTotal when you set its key. Verdicts are kept 7 days, unknown ones a day. |
| Text in images (OCR) | `ocr_enabled` | Nothing; tesseract runs in the container. Needs an image built with `WITH_OCR=true`, see [OCR and a local LLM](#ocr-and-a-local-llm). |
| Second opinion from an LLM | `llm_enabled` | From, Reply-To, To, Subject, Date and the first 2000 characters of the text, to the **LLM URL** you enter (an Ollama server), or to OpenAI or Anthropic with the Codex or Claude Code provider. |

Under **Lookups and models** are the **LLM provider** (Ollama, Codex or Claude Code, see [OCR and a local LLM](#ocr-and-a-local-llm)), the **LLM URL** (an Ollama server, `https://ollama-tls:11443` for the compose service) and **LLM model**, and the optional **VirusTotal API key** (`hash_vt_key`, a file needs 3 engines to count as malicious; zero detections is never "clean") and **abuse.ch Auth-Key (MalwareBazaar, URLhaus, ThreatFox)** (`hash_mb_key`; MalwareBazaar may refuse lookups without one, and the abuse.ch blocklist feeds use it when they have no key of their own). Both keys are stored encrypted and never shown again. Every outside lookup has a timeout and gives the neutral value when it fails; a failing source is logged at most once an hour.

---

### Operators

**For text fields:**

| Dashboard label | Operator value | What it does |
|---|---|---|
| equals | `equals` | Exact match |
| does not equal | `not_equals` | Does not exactly match |
| contains | `contains` | Value appears anywhere in the field |
| does not contain | `not_contains` | Value does not appear in the field |
| contains any of | `contains_any` | At least one value of a `\|`-separated list appears in the field |
| contains none of | `not_contains_any` | None of the values of the list appears in the field |
| is empty | `is_empty` | Field is blank or missing (choose is empty / is not empty) |

**For rspamd score and the number detection fields:**

| Dashboard label | Operator value | What it does |
|---|---|---|
| greater than | `greater_than` | Score is above the value |
| less than | `less_than` | Score is below the value |
| greater than or equal | `greater_than_or_equal` | Score is at or above the value |
| less than or equal | `less_than_or_equal` | Score is at or below the value |

A score condition never matches an email that has no score (for example because rspamd couldn't score it). The same goes for a number detection field whose value is unknown.

**For yes/no fields** (the list fields and the yes/no detection fields) only **equals** with yes or no is accepted.

**Text matching ignores case.** `Invoice` and `invoice` are the same thing to every text condition.

**Lists of values.** **contains any of** and **contains none of** take several values separated by `|`, for example `invoice|payment overdue|parcel`. Spaces around the values are ignored, and a list without a single value is refused. Each value is compared the way a single value of that field would be. Three fields compare whole names instead of parts: `rspamd_symbol` (see above), `attachment_extension`, where `js` matches `js` but not `json`, and `rspamd_action`, where `reject|add header` doesn't match `soft reject`.

**A note on text matching:** When using `sender_local`, `sender_domain_name`, `sender_domain_root`, and their `recipient_*` equivalents, boxwatchr strips non-alphanumeric characters before comparing. This means `no.reply` and `noreply` both match if you search for `noreply`. This is intentional. It helps you match senders even when their address uses dots or dashes in different ways.

**Recipients and attachments.** An email can have several of each. **equals**, **contains** and **contains any of** match when any one of them matches. **does not equal**, **does not contain** and **contains none of** only match when all of them pass, so `attachment_extension does not contain exe` means "none of the attachments is an .exe", not "at least one attachment isn't". If there are no recipients or attachments, the condition is checked against an empty value.

---

### Actions

Each action has a `type`. The `move` action also requires a `destination`.

| Dashboard label | Action type | What it does |
|---|---|---|
| Move to folder | `move` | Moves the email to the specified folder |
| Mark as read | `mark_read` | Marks the email as read |
| Mark as unread | `mark_unread` | Marks the email as unread |
| Mark as flagged | `flag` | Flags/stars the email |
| Mark as unflagged | `unflag` | Removes the flag/star |
| Submit to rspamd as spam | `learn_spam` | Submits the email to rspamd for spam training |
| Submit to rspamd as ham | `learn_ham` | Submits the email to rspamd as a good message |
| Keep in place (stop processing) | `keep` | Leaves the email where it is and stops processing, so no later rule runs |

**Move to folder** and **Keep in place** are the "terminal" actions. Once one of them runs, processing stops, even with Continue processing checked. You can still combine them with other actions like `mark_read` or `learn_spam` in the same rule and those will run first. A rule can have each action type once, at most one move, no move together with keep, and no contradicting pair (read and unread, flagged and unflagged, spam and ham).

If an action fails, for example because the server refuses a move, the other actions still run. The email stays pending and is retried on the next rescans (every 5 minutes), up to 5 times. After that it's marked as given up. The email's notes say which action failed.

---

### Running a rule manually

On the Rules page, each rule has a **Run Rule** button. This applies that one rule to every email in the database that is still in the account's watched folder. It checks the same things the live pipeline does: headers, the stored rspamd verdict, the stored detection fields, and the allow and block lists. It's a great way to catch up on emails that arrived before boxwatchr was running. Baseline records have no spam score, so score conditions never match them. A rule in shadow mode (or an account in shadow mode) only notes what it would do, with a `[SHADOW]` prefix, like dry run does with `[DRY RUN]`.

### Testing a rule before you save it

The rule form has a **Try it** box: pick how many of the account's latest recorded messages to check (50, 200, 500 or 1000) and click **Test**. The rule as it is in the form, saved or not, runs through the same evaluator the pipeline uses, against the stored headers, verdicts and detection fields, and the matching messages are listed. Nothing is changed and no action runs. To see what a rule would do to mail that is still on the server, including folders other than the watched one, use a dry-run [rescan](#rescan-retro-scan-and-campaigns).

---

## Presets

A preset is a ready-made pack of rules for one kind of unwanted mail. The **Presets** page shows the packs grouped by category, each with a risk badge, what it needs, its rules and whether it's on for the selected account. Switching a pack on adds its rules to the account's rule list as `[Preset] <pack>: <rule>`; switching it off removes them. Rules that only flag have Continue processing set, so a later rule can still move the message.

17 packs are built in. Moves go to the account's spam folder unless the table says otherwise.

| Pack | Risk | What it does |
|---|---|---|
| DMARC failure (sender policy says reject/quarantine) | medium | Moves mail that fails DMARC for a domain that asks receivers to reject or quarantine it. Mailing lists (List-Id) and forwarded mail with a valid ARC chain are left alone. |
| SPF and DKIM both fail | medium | Moves mail that fails SPF and DKIM when rspamd scores it 4 or more, otherwise flags it. |
| Phishing links and fake account alerts | low | Links on phishing lists (OpenPhish, PhishTank, URIBL, SURBL, the link host feeds): learn as spam and move. Account-alert subjects ("verify your account", "unusual sign-in", ...) only when the sender also fails SPF, DKIM or DMARC: move. |
| Display-name spoofing of your own address | medium | rspamd's display-name spoofing symbols, or your own address as the sender name on mail from another domain: flag and move. Your domain in the name on mail from another domain: flag. |
| Reply-To mismatch (business e-mail compromise pattern) | high | Flags mail whose replies would go to a free-mail or spoofed address. |
| Executable and script attachments | medium | Flags and moves programs, scripts, disk images, shortcuts and OneNote files, also inside archives. |
| Macro documents and encrypted archives | medium | Flags Office files with macros, remote templates or OLE objects, suspicious PDFs and macro file types. Encrypted archives move at score 4 or more, otherwise they're flagged. |
| Suspicious links and HTML-only mail | medium | Moves mail with disguised links: look-alike characters, zero-width or right-to-left tricks, numeric IP addresses, a URL in the subject. Flags HTML-only mail at score 3 or more without a List-Unsubscribe header. |
| Sextortion and extortion | low | Leaked-password scams, and a Bitcoin address with threat words in the subject: learn as spam and move. A Bitcoin address at score 3 or more: move. |
| Advance-fee, lottery and inheritance fraud | low | Subject keywords: learn as spam and move. |
| Crypto and investment scams | medium | Subject keywords: learn as spam and move. |
| Fake invoices, payments and parcel notices | medium | Invoice, payment and parcel subjects (English and German) from a sender that fails SPF, DKIM or DMARC: move. The same subjects with an HTML, disk image, zip, script, shortcut or OneNote attachment: flag and move. |
| Newsletters and bulk mail to a folder | medium | Moves mail with a List-Unsubscribe header and a score below 5 to `Newsletters`. Codes, receipts, invoices and security alerts stay. |
| rspamd verdict, Bayes and blocklists | low | Bayes says spam at score 6 or more, or the sender is on a block list or feed: learn as spam and move. rspamd's action is reject, add header or rewrite subject: move. |
| Malware found by an antivirus scanner | low | Flags and moves mail a scanner found something in. Needs a scanner, see [Antivirus and content scanners](#antivirus-and-content-scanners). |
| Pharmacy and health spam | medium | Subject keywords: learn as spam and move. |
| Adult content and dating spam | medium | Subject keywords: learn as spam and move. |

### Risk levels and the recommended set

The risk badge says how likely a pack is to catch mail you wanted:

- **low**: rarely. These packs rely on phishing lists, scanners or rspamd's own verdict.
- **medium**: now and then. Watch the spam folder for a while after switching one on.
- **high**: often, so the pack only flags.

**Enable recommended set** lists the available packs for the selected account. It enables low-risk packs plus Executable and script attachments and DMARC failure when their requirements are met. The page lists any skipped prerequisites, including an unconfigured antivirus scanner. The Newsletters pack is never switched on for you.

### Placeholders

Condition values and move destinations in a pack can contain placeholders. They're filled in per account whenever the pack's rules are built:

| Placeholder | Becomes |
|---|---|
| `{spam_folder}` | The account's spam folder: the folder the server marks as `\Junk`, otherwise the first of `Junk`, `Spam`, `INBOX.Junk`, `INBOX.Spam` or `[Gmail]/Spam` that exists, otherwise `Junk` |
| `{newsletters_folder}` | `Newsletters`. The watcher creates it on the server when the pack is on and the folder is missing (checked on connect and on every 5-minute rescan) |
| `{own_address}` | The account's user name, when it is an e-mail address |
| `{own_domain}` | The domain part of `{own_address}` |

On an account whose user name isn't an e-mail address, the rules that use `{own_address}` or `{own_domain}` are left out, and the Presets page says so. The spam folder is checked each time the watcher connects; when the server's spam folder changed, the account's preset rules are rebuilt.

### Changing a pack for one account

- The **destination** field next to a pack changes where its moves go for the selected account.
- **Actions** opens the pack's rules with the same destination choice and **Flag only, never move or learn**. With flag only, every rule of the pack drops its moves and learns and flags the message instead, for the selected account only. **Reset to default** removes both.

### Updates and your own presets

Built-in packs have a version. When a boxwatchr release ships a newer version of a pack, the stored pack is replaced on the next start and its rules are rebuilt on every account that has it on, in the same position and with the account's destination and flag-only choice. A pack whose new version hasn't been installed yet shows **update available**. Your changes to a built-in pack are replaced by its next version; built-in packs can't be deleted.

**New preset** creates your own pack: a name, category, risk, notes and its rules as JSON (up to 50, placeholders allowed). Saving a preset rebuilds its rules on every account where it's on. Your own presets are never touched by updates. Presets from before 2.3.0 keep working; their patterns and default actions became one rule.

---

## Lists and blocklists

### Lists

The **Lists** page holds four lists per account: allowed sender addresses, blocked sender addresses, allowed sender domains and blocked sender domains. Domain entries also cover subdomains, so `example.com` matches mail from `news.example.com`. Wildcards are not supported; add the plain domain instead.

The lists don't do anything on their own. They feed the four list fields in the rule engine. Click **Add matching rules** to create two rules at the top of the account's rule list:

- **Allowlisted senders:** sender or sender domain on an allow list. Keeps the email in place and stops there.
- **Blocklisted senders:** sender or sender domain on a block list, including the blocklist feeds below. Submits the email to rspamd as spam and moves it to the spam folder, if one was found.

An allowlisted sender stops at the first rule and never reaches the block rule or your spam rules further down. That is all the allow lists do: they don't train rspamd as ham and don't lower the spam score. The match is on the From address, which isn't authenticated and can be forged, so don't add a `learn_ham` action to that rule. Edit both rules like any other rule.

### Blocklists

The **Feeds** page (`/blocklists`, called Blocklists before 2.4.0) manages feeds of known bad senders and link hosts. Feeds apply to every account. A feed is one of three kinds:

- **sender domain**: domains mail comes from (disposable mail providers, spam domains).
- **sender address**: whole sender addresses.
- **link host**: host names that show up in links in the message body (phishing and malware sites). These only go to rspamd, see below; the rule list fields don't use them.

New installations start with all optional feed subscriptions off. The catalog offers these choices:

| Feed | Match | When to use it |
|---|---|---|
| URLhaus | Link host | Recommended for links to malware, after a successful download with your abuse.ch key. |
| ThreatFox | Link host | Optional malware indicators. Requires an abuse.ch key. |
| Phishing Army | Link host | Optional phishing domains. Check the [provider and upstream usage terms](https://phishing.army/license/). |
| Disposable email domains, Burner email providers, extended disposable domains | Sender domain | Optional signals for mailboxes whose policy covers temporary email providers. |
| StopForumSpam toxic domains | Sender domain | Optional forum-abuse signal. Review matches before enabling account rules. |

Upgrades preserve your feed selections. Existing Blackbook and Block List Project Scam subscriptions appear as archived because the source repositories are read-only. You can disable them in the catalog.

Choose the feeds to use for future scans, then apply the selection. The catalog applies globally. Moving or learning from a match depends on each account's rules. To review past messages, choose an account and run a preview on the Rescan page. A feed update does not enqueue a historical rescan.

Each feed, built-in ones included, takes an optional auth key under **Auth key** below its URL, and a feed you add can get one right away. The URL can be changed there too, for another export file of the same feed. The key is also sent as a header, `Auth-Key` unless you change the name. Keys are stored encrypted, never shown again, masked as `***` in feed errors, and only sent as a header to the feed's own host, not to one a redirect points at. An abuse.ch feed without its own key uses the abuse.ch Auth-Key under **Settings > Processing**.

Built-in feeds can be switched off but not deleted. To add a custom feed, enter its URL and preview the parsed entry count. It is saved disabled until you apply the selection. Tell boxwatchr which kind it is and how often to download it (1 to 168 hours, 24 by default). Feeds are read line by line, and each line can be in any of these forms:

| Form | Example |
|---|---|
| Plain | `example.com` or `spammer@example.com` |
| hosts file | `0.0.0.0 example.com` |
| adblock | `\|\|example.com^` |
| URL | `https://example.com/whatever`, the host name is used |
| CSV | `"1","2026-10-26 10:00:00","http://example.com/x.exe",...`, the host of the first URL is used |

Comments and anything that isn't a valid domain or address are skipped. So are entries that would block a whole shared hosting or cloud service: bare top-level domains, IP addresses, and anything equal to or under `github.io`, `amazonaws.com`, `blogspot.com`, `web.app`, `000webhostapp.com`, `cloudfront.net`, `googleusercontent.com`, `sharepoint.com`, `windows.net`, `azurewebsites.net`, `herokuapp.com`, `wixsite.com`, `weebly.com`, `godaddysites.com`, `pages.dev`, `netlify.app`, `vercel.app`, `firebaseapp.com`, `appspot.com` or `web.core.windows.net`. A download is limited to 20 MB and 300,000 entries, and feed URLs that point at the container itself or a link-local address are refused. If a download fails, or comes back without a single valid entry, the previous entries are kept and the error is shown next to the feed. A failed feed is tried again after an hour.

**Refresh** downloads one feed right away, **Refresh all** downloads every enabled feed. **Is this sender blocked?** checks an address or domain against the enabled feeds and, with an account selected, against that account's own lists.

Feeds reach your mail in two ways:

- **In your rules.** A sender found in an enabled sender domain or sender address feed sets `sender_in_blocklist` or `sender_domain_in_blocklist`, the same as an entry on the account's block list. Domain entries cover subdomains here too. Nothing happens until a rule uses those fields; **Create default block rule** adds the "Blocklisted senders" rule (and "Allowlisted senders") for the selected account, the same as the Lists page does.
- **In rspamd.** boxwatchr writes the enabled feeds to `config/rspamd/maps/blocklist_domains.map`, `blocklist_senders.map` and `blocklist_urlhosts.map`, and a `multimap.conf` in `config/rspamd/local.d/`. rspamd then adds these symbols to matching mail, which raises its spam score and can be matched with the rspamd symbol rule field:

  | Symbol | Matches | Score |
  |---|---|---|
  | `BW_BLOCKLIST_DOMAIN` | Envelope or message sender domain, counted once | 8.0 |
  | `BW_BLOCKLIST_FROM_HDR` | Domain in the `From` header, available to existing rules | 0.0 |
  | `BW_BLOCKLIST_SENDER` | Envelope sender address | 8.0 |
  | `BW_BLOCKLIST_URL` | Host of a link in the message (link host feeds) | 6.0 |

  The Phishing links preset matches `BW_BLOCKLIST_URL` along with rspamd's own phishing symbols.

  rspamd reloads the map files on its own within a minute. `multimap.conf` itself is only read when rspamd starts, so boxwatchr restarts rspamd once on its own after the first feed download. During that restart rspamd logs a few `rspamd_srv_handler: cannot read from worker's srv pipe` lines; they're harmless. If `multimap.conf` changes later, restart rspamd with **Apply** on the rspamd page. If you already have your own `multimap.conf` in `config/rspamd/local.d/`, boxwatchr leaves it alone and rspamd won't score the feeds.

---

## Dry Run mode

Dry Run is your safety net. When it's enabled:

- boxwatchr still monitors your inbox in real time
- It still evaluates every email against your rules
- It still scores emails with rspamd
- It does **not** move, mark, flag, or otherwise touch any emails
- It does **not** submit anything to rspamd for learning
- It logs exactly what it would have done, so you can review it in the dashboard

This is how you should start out. Run it in dry run mode for a day or two, watch the Emails page, and verify that your rules are matching what you expect. Once you're satisfied, turn dry run off under **Settings > General**. To try a single new rule later without stopping the others, use [shadow mode](#shadow-mode-and-move-limits) instead.

### First-run workflow in Dry Run mode

Here is the recommended order of operations when you are starting fresh with Dry Run enabled (after you have completed the initial setup):

1. **Start the container.** boxwatchr connects to your inbox and records the mail that's already there as a baseline (see [The first scan is a baseline](#the-first-scan-is-a-baseline)). New mail from then on is scored and logged. At this point no rules exist yet, so every new email is logged with "No rule matched."

2. **Create your rules.** Go to the Rules page and build your rules.

3. **Test your rules against your existing mail.** You have two options:

   - **Run Rule (easiest):** On the Rules page, click **Run Rule** on each rule in order from top to bottom. Each run evaluates that rule against every email currently in your watched folder and writes a `[DRY RUN]` note showing what would have happened. Do them in order because that is how they will run in production.

   - **Restart the watcher:** In dry run, evaluated emails stay pending. When a watcher starts, it re-evaluates every pending email still in the folder against your current rules, in order, exactly like the live pipeline. Click **Restart** next to the account on the Accounts page (or restart the container). This gives you the most realistic picture of how your rules interact with each other.

4. **Review the results.** Go to the Emails page and read the notes column. Each email shows which rule matched and what action would have been taken. If something looks wrong, check the Logs page for the detailed condition trace for that email.

5. **Adjust your rules and repeat** until you are happy with the results.

6. **Disable Dry Run** under **Settings > General**. From this point forward, boxwatchr will act on your emails for real.

One important thing to know: emails evaluated in dry run that are still pending and still in the watched folder are picked up by the next rescan after you turn dry run off. They're evaluated against your current rules and the actions run for real, including spam and ham training.

---

## Shadow mode and move limits

Dry run holds back everything, everywhere. Shadow mode is the finer tool for trying something new while the rest keeps working:

- **One rule:** the **Shadow** button on the Rules page, or **Shadow mode** in the rule form. The rule is evaluated and recorded, and the other rules act as if it weren't there.
- **One account:** **Shadow mode** on the account's edit page. No rule of that account acts.
- **Everything:** **Shadow mode for every account** under **Settings > Processing** (config key `shadow_mode_global`).

A message a shadow rule matched gets a note like `Shadow: would have moved to Junk.`, an entry in the audit trail and the **Shadow** filter on the Emails page. The dashboard counts shadow decisions separately ("Shadow (not executed)"), and the Rules page shows each rule's shadow matches of the last 7 days. While shadow mode is on anywhere, the top bar shows a **Shadow** pill. Unlike dry run, shadow mode doesn't stop reports, training jobs or anything you do by hand.

**Moves per run.** Each account has a limit of moves per run (**Moves per run**, default 200). It counts the moves of one scan of the watched folder (including the retries of pending mail), one rescan, retro-scan or campaign job, and one bulk action. When the limit is reached, the run stops with a warning in the log, an entry in the audit trail and the `move_limit` notification; the rest waits for the next run. It protects you from a rule that suddenly matches everything.

**Trash first.** With **Rules that move to the Trash folder move there directly** on the account's edit page, a rule's move to the spam folder goes to the Trash folder instead, when boxwatchr knows the Trash folder. Nothing else changes: the move still counts as quarantined and can be undone or released.

---

## Spam scoring

Every email that comes through gets scored by rspamd. The score shows up in the Emails list and on the detail page for each email, along with the action rspamd recommends and the symbols that fired.

The score is a number where higher means more likely to be spam. rspamd looks at things like:

- DNS blocklists (Spamhaus, URIBL, DBL, and others)
- Bayesian filter trained on your own mail
- Header analysis
- URL analysis
- ...and a lot more

You don't need to configure rspamd directly. It's running inside the container and boxwatchr handles talking to it. The only thing you control is what to do with the result, usually through a rule like "if score is above 6, treat it as spam." If you want to tune rspamd itself, use the [rspamd page](#rspamd-settings).

If rspamd can't be reached, times out or answers with a server error, the email is kept pending and scored on a later rescan, up to 5 times. If rspamd rejects a message outright, the rules run without a score.

DNS blocklists need a recursive resolver: most of them refuse queries that come through big public resolvers. The container runs its own (unbound), so outbound DNS on port 53 has to be allowed from your server. If it isn't, set `DNS_FORWARDERS` (see [Troubleshooting](#troubleshooting)). boxwatchr checks the resolver at startup and logs a warning when it fails; the rspamd page shows the current state.

### Bayesian training

The spam engine gets smarter when you train it. You can train it by adding a `learn_spam` or `learn_ham` action to a rule, and every email that matches that rule automatically gets submitted for training. To train on a lot of mail at once, use the [Training page](#training).

New installations start with supervised training. Subsequent upgrades preserve the selected learning mode. Preview and retrospective scans can use the existing classifier without autolearning from its verdict. Explicitly applying a rule with a training action still trains on the matching message. The default Bayesian classifier needs 200 labeled spam and 200 labeled ham messages. Start with representative mail you have reviewed. The Rspamd page shows class counts so you can see which class still needs examples.

Bayesian data is stored on your server at `data/redis/` and persists across container restarts. Redis writes it to disk within 60 seconds of any change. Redis is capped at 256 MB and set to refuse new writes when it's full instead of quietly evicting old training data.

---

## Training

The **Training** page feeds a whole IMAP folder to rspamd's Bayes filter. Pick an account and a folder, then click **Train as spam** or **Train as ham**. It's useful when you already sort spam by hand into a folder and want rspamd to learn from those decisions.

- A job opens its own IMAP connection, so the account's watcher keeps running.
- The folder is opened read-only and messages are fetched without marking them read. Training never changes your mail.
- Only one job per account and folder runs at a time, and at most two jobs overall. **Cancel** stops a job after the current batch of 50 messages.
- Messages rspamd learned before are counted as "already known".
- Progress updates every 3 seconds. The list of recent jobs lives in memory and is gone after a restart.
- In dry run, a job only logs what it would do.

---

## Reporting spam and not-spam

You can tell boxwatchr about mail it got wrong in three ways: use your mail client's junk and not-junk buttons, move the message into a report folder, or use the Thunderbird add-on (or anything else that can call the report API). Every way a report does this:

- **Spam:** rspamd learns the message as spam, the sender goes on the account's block list and off its allow list (when **Add reported senders to lists** is on; never for junk-button reports), and the message is moved to the account's spam folder unless it's already there.
- **Not spam:** rspamd learns it as ham, the sender goes on the account's allow list and off its block list (same setting, same exception), and the message is moved back to the watched folder. There it isn't run through the rules again.

The email record gets the note `Reported as spam by user (folder).` (or `ham`, or `(api)`, or `(keyword)`), and the email's history and audit trail show the report. Each report is logged at INFO. In dry run a report is only logged: nothing is learned, listed or moved, and a message reported from a folder in dry run isn't picked up again later.

### Junk buttons in your mail client

With **Learn from the junk buttons of mail clients** on (the default for new accounts, off for accounts from before 2.4.0), boxwatchr watches the IMAP keywords mail clients set and moves out of the spam folder. Clients set these keywords on their own too (Thunderbird's junk filter marks good mail `NonJunk`), so only a change away from what boxwatchr already decided counts:

- `$Junk`, `Junk` or `$Phishing` newly set on a message in the watched folder that boxwatchr already processed without it: reported as spam. In the spam folder, only on mail boxwatchr saw in the watched folder and didn't move there itself.
- `$NotJunk` or `NonJunk` newly set, only on the way back from spam: the message carried a junk keyword before, boxwatchr moved it as spam, or it is in the spam folder. On mail nobody called spam it means nothing.
- A message boxwatchr moved to the spam folder that you move back to the watched folder: reported as not spam.
- Moves to the Trash folder never count, and neither does a message that comes back from Trash.
- Mail that arrives already carrying a junk keyword was marked by a server filter, not by you: the watcher notes the keywords a message has when it processes it, and those never count.
- These reports teach rspamd and move the message, but never put the sender on the block or allow list: only report folders and the report API do that.

The watcher sees keyword changes in the watched folder right away while it idles; the report connection searches the watched folder and the spam folder every 60 seconds (`report_poll_seconds`). The first check of a folder only records which messages already carry a keyword, so nothing that was marked before is reported.

What that means for your client:

- **Thunderbird** sets junk keywords on the server with its junk button (`$Junk`/`$NotJunk` or `Junk`/`NonJunk`), so marking is enough, with or without its own move to the junk folder.
- **Clients that only move junk to a folder** (most webmail and mobile clients) set no keyword. Moving a message boxwatchr filed as spam back to the inbox still counts as not spam. For moving missed spam into the spam folder to count, pick the spam folder as the account's **Report as spam** folder (see below).
- **Gmail** has no such keywords, so for accounts on `imap.gmail.com` boxwatchr only looks at folders: moving a message from the inbox to `[Gmail]/Spam` (the Report spam button in Gmail) is a spam report when boxwatchr saw that message in the watched folder, and moving a message boxwatchr filed in Spam back to the inbox is a not-spam report.

The Thunderbird add-on isn't needed for any of this; it's still handy to report without marking or moving.

### Report folders

Edit the account on the **Accounts** page. Under **Report folders**:

Reporting is opt-in: every account starts with both folders **Off**.

- **Report as spam**: the folder you move missed spam into. The account's spam folder is marked `(auto: Junk)` in the list, so it's easy to pick.
- **Report as not spam**: a folder you move wanted mail into, for example a folder called `Not spam`. It can't be the spam folder.
- **Add reported senders to lists**: off until you tick it.

The watched folder can't be a report folder, and the two have to differ. Each enabled account with a report folder gets its own IMAP connection that checks the folders every 60 seconds (the `report_poll_seconds` key in the `config` table, at least 10). Only messages that arrive after a folder's first check count:

- Mail already in a report folder when you turn reporting on is never reported. The same goes for what's in it when the server resets the folder's UIDVALIDITY.
- Messages boxwatchr moved into a report folder itself are skipped, so its own decisions aren't reported back to it.
- When the spam report folder is the spam folder, only messages boxwatchr saw in the watched folder count. Spam your provider filed there directly is not a report and its senders aren't listed.
- In any other report folder every new message is a report. One that boxwatchr has no record of yet waits for the next check, in case the watcher is still writing it, so such a report can take up to two minutes.
- If the server refuses to move a reported message (for example because the spam folder is missing), it's logged and the message stays where it is; it isn't learned again on the next check.

### API token

The add-on, or anything else that can send an HTTP request, reports through `/api/report` with a token of the scope `report`, which belongs to one account. Create it on the account's edit page under **Report from your mail client**, or under **Settings > Security > API tokens** with the scope `report` and the account. The token is shown once; boxwatchr only keeps a hash and the last four characters. On the account page **Create a new token** replaces every report token of that account (also ones made under Settings), **Revoke** revokes them all. A token of the scope `admin` can report too; it names the account with `&account=<account id>`.

```
curl -X POST "https://boxwatchr.example.lan/api/report?kind=spam" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: message/rfc822" \
  --data-binary @message.eml
```

- `kind` is `spam` or `ham`, the body is the raw message, at most 25 MB.
- A `report` token only allows reports, for its own account. A wrong, revoked or missing token gets 401, the token of a disabled account 403, more than 60 reports a minute per token get 429.
- The message is learned and the sender listed in any case. It's moved when boxwatchr finds it by its Message-ID: reported spam in the watched folder goes to the spam folder, reported not-spam in the spam folder goes back to the watched folder. Only a plain `<...>` Message-ID is looked up (no spaces, quotes, parentheses, braces, `%` or `*`), and only a message whose Message-ID matches exactly is moved.
- The answer is JSON with `"ok": true` and what happened (`learned`, `list`, `found`, `moved_to`), or `"ok": false` and an `"error"`. A message that was learned but couldn't be moved still gets `"ok": true` with an `"error"`.

If your reverse proxy asks for a login, let `/api/report` through without it, otherwise the add-on can't reach it.

### Thunderbird add-on

`contrib/thunderbird-report/` is a small Thunderbird add-on (Thunderbird 115 or later) that adds **boxwatchr: report as spam** and **boxwatchr: report as not spam** to the message list's context menu. It sends each selected message to `/api/report` and shows a notification with the result. To install it:

1. Create a token for the account as described above and copy it.
2. Zip the four files in `contrib/thunderbird-report/` (the files themselves at the top of the zip, not the folder) and name the zip `boxwatchr-report.xpi`:

   ```
   cd contrib/thunderbird-report
   zip ../boxwatchr-report.xpi manifest.json background.js options.html options.js
   ```

3. In Thunderbird, **Tools > Add-ons and Themes**, gear icon, **Install Add-on From File...**, pick the `.xpi` and confirm. The add-on isn't signed, which Thunderbird allows.
4. Open the add-on's **Options**, enter the address you open the dashboard with (for example `https://boxwatchr.example.lan`) and the token, and save.

The add-on holds one address and one token, so its reports go to that token's account. See [`contrib/thunderbird-report/README.md`](contrib/thunderbird-report/README.md) for details.

---

## rspamd settings

The **rspamd** page lets you tune rspamd without editing files by hand.

**Status** shows whether rspamd is reachable, whether the DNS resolver answers (checked again when the page loads, at most once a minute), its uptime, how many messages it scanned and learned, the Bayes learn counts, and whether it has loaded the blocklist maps. It also shows the installed rspamd version next to the latest release on GitHub (looked up at most every 6 hours, and only while Check for updates is on under Settings > General). rspamd is part of the image, so updating rspamd means pulling or rebuilding a newer boxwatchr image. The Dockerfile tracks the rspamd 4.x line. There is deliberately no button that updates the rspamd binary inside a running container.

**Settings:**

- Action thresholds: reject, add header and greylist scores. Add header has to be lower than reject, greylist can't be higher than add header.
- Bayes: `min_learns` (how many messages of each class rspamd needs before Bayes counts), autolearn on or off, the autolearn spam and ham thresholds, and whether to keep spam and ham learns balanced.
- DNS blocklists: choose the lists to use. The optional Spamhaus public DBL requires an eligible deployment and a working resolver. Boxwatchr checks both a listed test domain and a negative control before enabling the public zone. Review the [provider access terms](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) when choosing this option.
- Antivirus and content scanners: ClamAV, oletools, ICAP, Kaspersky Scan Engine, VirusTotal and MetaDefender. See [Antivirus and content scanners](#antivirus-and-content-scanners).

**Files in local.d** lists the `.conf` and `.inc` files in `config/rspamd/local.d/` and lets you create, edit and delete your own, up to 64 KB each. The files boxwatchr writes itself (`actions.conf`, `classifier-bayes.conf`, `rbl.conf`, `antivirus.conf`, `external_services.conf` and `multimap.conf`) can only be changed through the settings above. Custom files run with rspamd's privileges, so content with `.include`, `lua_script` or `rspamd_config` is refused; put Lua into the image instead if you really need it.

Every save writes the files to `config/rspamd/local.d/` and runs rspamd's config check against them without touching the running rspamd. If rspamd rejects the change, the previous files are put back. Saved changes take effect when rspamd restarts:

- **Test configuration** runs the config check again and shows its output.
- **Apply (restart rspamd)** runs the check and restarts rspamd if it passes.

The order in which built-in, generated and your own files are applied is described in [`config/rspamd/local.d/README.md`](config/rspamd/local.d/README.md).

If rspamd's config check fails when rspamd starts anyway (for example after you edited a file on disk), rspamd starts without any of the files in `config/rspamd/local.d/` and logs the error, so a typo can't take the whole container down.

---

## Antivirus and content scanners

rspamd can hand attachments to virus scanners. boxwatchr doesn't ship one in its image, but the rspamd page has a section **Antivirus and content scanners** for the scanners rspamd supports, and `docker-compose.yml` has ClamAV and olefy ready to start.

A scanner that finds something adds its symbol to the message, for example `CLAM_VIRUS` with the virus name. rspamd 4.2 gives these symbols a score of 0 and boxwatchr sets no rspamd action for them, so nothing happens to the message until a rule matches the symbol. Switch on the **Malware found by an antivirus scanner** preset for that: it flags the message and moves it to the spam folder.

The settings are written to `config/rspamd/local.d/antivirus.conf` and `external_services.conf`, both managed by boxwatchr like `actions.conf`, once a scanner of that file is switched on. A version of either file you wrote yourself (without the `# Managed by boxwatchr` header) is left alone, and saving the page tells you so. Saving runs the config check, and **Apply (restart rspamd)** puts the change into effect.

### ClamAV and olefy with Docker Compose

The shipped `docker-compose.yml` has two services behind the `av` profile, so a plain `docker compose up -d` doesn't start them:

| Service | Image | Unix socket |
|---|---|---|
| `clamav` | `clamav/clamav:stable` | `/run/clamav/clamd.sock` |
| `olefy` | `ghcr.io/mailcow/olefy:1.15` | `/run/olefy/olefy.sock` |

1. Start them with `docker compose --profile av up -d`. ClamAV's first start takes a few minutes while it loads its signatures. `docker compose ps` shows it as `healthy` once it's ready.
2. On the rspamd page, tick **ClamAV** and **oletools** and use the socket paths above. Click **Save**, then **Apply (restart rspamd)**.
3. Enable the **Malware found by an antivirus scanner** preset for the accounts that should move infected mail.

The scanners share their sockets with boxwatchr through dedicated Docker volumes. ClamAV updates its signatures in the `clamav-db` volume and needs about 2 GB of RAM, briefly more during reloads. On arm64, use `clamav/clamav-debian:stable` if the `stable` image is unavailable for your platform. If you run a scanner on the same host outside Compose, mount its socket's directory into boxwatchr and give the boxwatchr and rspamd users permission to connect.

### Other scanners

| Scanner | Fields | Notes |
|---|---|---|
| ICAP antivirus over TLS | Product, scheme, servers (`host:port`) | Requires an ICAP listener with a verified TLS certificate. **Product** fills in the scheme: Kaspersky Scan Engine `av/respmod`, ESET `scan`, Sophos `respmod`, McAfee Web Gateway `respmod`, F-Secure `respmod`, Symantec Protection Engine `avscan`, Trend Micro IWSVA `avscan`, C-ICAP / ClamAV `squidclamav`, or **Custom** with your own scheme. Symbol `ICAP_VIRUS`. |
| Kaspersky Scan Engine (HTTPS) | Servers, authorization string | Requires a verified HTTPS endpoint. The authorization string is only needed when the engine requires one. Symbol `KASPERSKY_VIRUS`. |
| VirusTotal | API key, minimum engines (default 3) | Looks up the hashes of attachments; the files themselves aren't uploaded. The free API allows 4 lookups a minute. Symbols `VIRUSTOTAL_HIGH`, `VIRUSTOTAL_MEDIUM` and others. |
| MetaDefender Cloud | API key | Hash lookups at OPSWAT. Symbols `METADEFENDER_HIGH`, `METADEFENDER_MEDIUM` and others. |

Network servers are `host:port`, several separated by commas. Use addresses covered by the scanner certificate SAN and a CA trusted in the container. rspamd may connect to the resolved IP, so supply IP SANs when the scanner certificate needs to cover that address. Saved API keys and authorization strings are never shown again; leave the field empty to keep the stored one. VirusTotal and MetaDefender receive hashes of your attachments.

### Checking that it works

Send rspamd a message with the EICAR test file attached. The file is harmless and every scanner detects it:

```
docker compose exec -T boxwatchr curl --cacert /app/data/rspamd-tls/cert.pem \
  -fsS -H 'Content-Type: text/plain' --data-binary @- https://127.0.0.1:11333/checkv2 << 'MAIL'
From: test@example.com
To: you@example.com
Subject: EICAR test
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/plain

test
--b
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="eicar.com"
Content-Transfer-Encoding: base64

WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=
--b--
MAIL
```

The response should include `CLAM_VIRUS` with `Eicar-Test-Signature` under `symbols`. A score of 0.00 is expected. If the symbol is missing, check that the socket exists and look for rspamd errors mentioning `clamav` in `docker compose logs boxwatchr`. Real mail with that symbol is flagged and moved by the Malware preset.

---

## Quarantine and undo

Every move a rule, a report or a campaign makes is recorded with the folder the message came from. The **Quarantine** page lists that mail: filter by account, folder, sender or subject, minimum score and status (**Held** or **Released**), and open a message for a safe preview. The preview is the message's text and a cleaned copy of its HTML in a sandboxed frame: no scripts, no remote images, no fonts, nothing loads from anywhere.

The same preview is on every message's detail page and in the drawer of the email list. boxwatchr does not store message bodies: the preview is fetched live from the mailbox, from the quarantine folder, the folder of the last move or the folder the message arrived in. A message stored before boxwatchr recorded the folder's UIDVALIDITY and without a Message-ID is found only when sender, subject and date match exactly one message. Once the message is gone from the server, or its account is disabled or cannot sign in, the preview says so. Messages larger than 10 MiB are not previewed.

Per message, or for a selection with **With selected...**:

- **Release** moves the message back to the folder it came from. It gets a `release` history entry, so the watcher doesn't run the rules on it again.
- **Release + allow sender** does the same and puts the sender on the account's allow list (and off its block list).
- **Learn as spam** and **Learn as ham** teach rspamd the message where it is now.
- **Delete (to Trash)** moves it to the account's Trash folder. Without a known Trash folder the message is marked deleted on the server (and expunged where the server supports UIDPLUS), so set the Trash folder on the account's edit page if your server doesn't mark one.
- **Undo the last move** (on the message's page) moves a message back that a rule, a report or a campaign moved less than 10 minutes ago.

Rescans leave a released or put-back message where you put it. Quarantine entries are deleted with the email record, so **Email history retention** applies to them. In dry run all of these only say what they would do.

### The audit trail

Every move, flag, learn, report, release, quarantine, shadow decision and job is written to an audit log with who did it (`rule`, `user`, `api`, `job` or `system`) and why. The top of each email's page turns it into one sentence, for example "Moved to Junk by rule 'Blocklisted senders' (matched sender_in_blocklist, sender_domain_in_blocklist) after rspamd scored 9.4 (add header; symbols ...); shadow: no.", followed by what users did with it later. The **Activity** page and the dashboard show the latest entries next to warnings from the log. Audit entries follow **Log retention**.

---

## Rescan, retro-scan and campaigns

These run as background jobs: two at a time, never two for the same account, each with its own IMAP connection, so the watchers keep running. Progress and results show up on the **Rescan** page (job history included) and survive a restart; a cut-off rescan carries on where it stopped. **Cancel** stops a job after the current message. A finished job can send the `job_done` notification.

**Rescan** runs whole folders through the full pipeline again: rspamd, detection checks, rules. Pick the account's folders (none picked means every folder except Trash, Sent, Drafts, All Mail, Important and Flagged/Starred), optionally **Only mail since** a date, and the mode:

- **Dry run: list what would happen** opens the folders read-only and lists every message a rule would act on, with the rules and actions. Nothing is changed.
- **Apply: move, flag and learn** runs the actions, within the account's moves per run, and records new and changed emails. Messages you released or put back yourself are skipped. On mail boxwatchr processed before, only new decisions run: an action already recorded on the message (a move, mark read, flag, learn) is not repeated, the processing time stays and the email gets a rescan time.

A dry-run rescan first, then the same rescan with Apply, is the safe way to clean up an old mailbox with new rules. In dry run (the global switch) Apply isn't offered.

**Retro-scan** re-checks mail already processed in the selected account's watched folder over the configured **Retro-scan window** (7 days by default). Start historical scans on the **Rescan** page. Feed changes alone never schedule them. On upgrade, unfinished legacy retro-scans are cancelled because older jobs did not record whether an operator or a feed started them. Review the job history before starting a replacement.

**Campaigns** searches the recorded mail of every account for one sender address, sender domain (subdomains included), link host, attachment SHA-256 or subject text, and lists up to 500 matches with their account and folder. **Quarantine all** (type `QUARANTINE` to confirm) moves every listed match that isn't quarantined yet to its account's spam folder, as a job, within each account's moves per run. Mail you released, reported as not spam or moved back yourself stays where it is. Link hosts and attachment hashes are recorded from 2.4.0 on, so older mail is only found by sender and subject.

**Bulk actions** from the Emails page run as jobs too and show up on the Rescan page.

---

## Newsletters

The **Newsletters** page groups the selected account's bulk mail by list and sender: mail with a `List-Id` or `List-Unsubscribe` header, `Precedence: bulk` (or `list`, `junk`), or the campaign headers of the big mailing services. Each line shows the number of messages, how many are unread, when the last one came, and whether it supports one-click unsubscribe. The unread counts are taken from the server again when you open the page (at most every 5 minutes, in the background, so the next visit shows them) and after a cleanup.

- **Unsubscribe** uses RFC 8058 one-click unsubscribe when the newsletter offers it (a `POST` to its `List-Unsubscribe` link, at most 3 redirects, 15 seconds). The link comes from the mail, so it and every redirect must resolve to public addresses only: nothing in your LAN or the container. Otherwise it sends the unsubscribe mail to the `mailto:` address (exactly one recipient, the subject on one line) through the SMTP settings under **Settings > Notifications**. A newsletter that only offers a web page has to be unsubscribed in the browser.
- **Unsubscribe + block** (or **Block**) also puts the sender on the account's block list. Like every list entry it only acts through a rule, see [Lists](#lists).
- **Clean up old issues** moves issues older than a number of days to the Trash folder, keeping the newest few of each newsletter. **Preview** shows how many messages and megabytes it would move, **Run cleanup** does it as a job. In shadow mode (global or the account's) the job only counts. The moved emails are listed in the Trash folder afterwards, with a history and audit entry each. Nothing is ever expunged.

The emails of a newsletter carry the **Newsletters** filter on the Emails page and a `newsletter` badge.

---

## Senders and trusted contacts

The **Senders** page has three parts for the selected account:

- **Sender history:** every address the account got mail from, with its display names, first and last seen, the number of messages and how many were spam. It's filled from 2.4.0 on and feeds the `sender_*` detection fields.
- **Trusted contacts:** addresses that feed `sender_in_contacts` and the lookalike fields, and the **Keep mail from contacts** rule template. They come from three sources:
  - **Scan Sent folder** reads the headers of your Sent folder (the account's Sent folder, or the one the server marks `\Sent`) as a job. Everyone you wrote to becomes a trusted contact, and the Message-IDs of your mail are indexed, which `backscatter` and `thread_hijack` need. Run it once after the upgrade and again now and then; it isn't repeated on its own.
  - **Import from CardDAV** reads an address book: the address book URL (or the account's CardDAV home, whose address books are all read), user and password. The password is only kept for the job. Hosts that resolve to the container itself or link-local addresses are refused; your LAN is fine.
  - **Add** one address by hand, with an optional name.
- **Lookalike warnings** (only when there are any): senders whose address imitates a contact, with the contact they imitate.

---

## Notifications and digests

**Settings > Notifications** sends events to channels:

| Channel | Settings |
|---|---|
| Webhook (JSON POST) | URL. The JSON body has the title, the message, `event` and `account_id`. |
| ntfy | Server (blank for ntfy.sh), topic, optional access token |
| Telegram | Bot token and chat ID |
| Matrix | Homeserver, room ID or alias, and an access token or user and password |
| E-mail | Address to send to (blank for the digest address), through the SMTP settings on the same page |

Webhook, ntfy, Telegram and Matrix go through apprise. URLs that point at the container itself or a link-local address are refused, and apprise follows no redirects (`redirect=no`), so a server can't send a notification somewhere else. Tokens and passwords are stored encrypted and never shown again; leave the field blank to keep them. **Test** sends a test message right away.

Each channel picks its events:

| Event | When | At most |
|---|---|---|
| `watcher_down` | A mailbox watcher stopped on an error it can't retry on its own (for example the watched folder is missing) | once an hour per account |
| `watcher_auth_failed` | The IMAP login failed | once an hour per account |
| `feed_failed` | A blocklist feed could not be downloaded or held no valid entries | once an hour |
| `bayes_low` | Bayes has learned fewer spam or ham messages than it needs (checked hourly) | once a day |
| `high_score_kept` | rspamd says reject, add header or rewrite subject, but no rule moved the message | every 5 minutes per account |
| `move_limit` | A run stopped at the move limit | once an hour per account |
| `quarantined` | A rule moved a message to the spam or Trash folder | every 5 minutes per account |
| `job_done` | A background job finished | |
| `digest` | The daily or weekly digest | |

Events that come faster than that are held back and sent together, with a count. A failed delivery is retried twice (after 5 and 30 seconds); the last error is shown next to the channel. New channels start with `watcher_down`, `watcher_auth_failed`, `feed_failed` and `move_limit` ticked.

**Digest:** pick **daily** or **weekly** and optionally an address to mail it to. The digest counts what was processed, moved, released and reported in that period (and decided in shadow mode), lists the senders moved most often and the actions from the audit trail, and goes to every channel with the `digest` event plus the address. The first one goes out one period after you turn it on; **Save and send one now** sends one right away.

**SMTP for e-mail notifications:** server, port, verified encryption (STARTTLS or SSL), sender address, user and password. It is used for e-mail channels, the digest mail and `mailto:` unsubscribes. **Send a test mail to** checks it when you save.

---

## Sign-in and API access

Everything here is on **Settings > Security**.

**Web password.** Set, change or remove the dashboard password. Changing it needs the current one and signs out every session, including yours. Removing it also turns off two-factor login.

**Two-factor login (TOTP).** Needs a web password. The secret is stored encrypted; if it can't be decrypted any more (the encryption key in `data/secret.key` was replaced), codes from the app are refused, only the recovery codes let you in, and this page says so: sign in with a recovery code, turn two-factor login off and set it up again. **Set up two-factor login** shows a QR code (and the secret) for any authenticator app; enter the current code and **Turn on**. You get 10 recovery codes, shown once: each works once in place of a code, for when the phone is gone. **New recovery codes** replaces them, **Turn off** turns it off; both ask for a current code. At the login, the password comes first, then the code (it has to come within 5 minutes). Codes are checked with one step of clock drift either way, and each code works only once.

**Single sign-on (OpenID Connect).** Sign in to the dashboard with your identity provider (Authentik, Authelia, Keycloak, Microsoft Entra ID, Google and so on) instead of the password. Register a client at the provider with the redirect URI shown on the page (`https://<your dashboard>/login/oidc/callback`), then enter the **Issuer URL** (`https://...`, boxwatchr reads `/.well-known/openid-configuration` from it), **Client ID**, **Client secret** and **Allowed addresses**: e-mail addresses, or whole domains written as `@example.com`. A domain entry only lets in addresses the provider reports with `email_verified` true. boxwatchr asks for `openid email profile` with PKCE and lets in whoever's e-mail is on the list, as the one admin. Discovery may redirect only to public addresses, and starting a sign-in counts against the login rate limit. The login page then has **Sign in with single sign-on**. It's only offered while a web password is set, which stays the way in when the provider is down. Single sign-on skips the TOTP step: the provider's own second factor counts.

**OAuth2 apps for IMAP accounts.** The client id and secret of your Microsoft and Google app registrations, used by every OAuth2 account that leaves them blank on its own form, and the **Microsoft tenant** (`common` by default; your tenant id or domain for a single-tenant app). A saved secret is never shown; leave the field blank to keep it.

**Sessions.** Each login creates a session on the server; the database keeps only a hash of its id. The list shows when and from where (IP, browser) each one signed in and was last used; **Sign out** ends one, including the one you use. A session lasts 12 hours. Sign out in the user menu ends the current one.

**API tokens.** Tokens for scripts and dashboards outside boxwatchr, sent as `Authorization: Bearer <token>`:

| Scope | Allows |
|---|---|
| `report` | `POST /api/report` for its account (one account per token) |
| `read` | `GET /api/stats` and `GET /api/search`, for one account or all |
| `admin` | All of the above, `/api/report` for any account with `&account=<id>` |

Give a token a name, a scope and optionally an account; it's shown once and stored as a SHA-256 hash with its last four characters. The list shows when each token was last used. **Revoke** ends it. A token bound to an account only ever sees that account.

```
curl -H "Authorization: Bearer <token>" "https://boxwatchr.example.lan/api/stats?range=7d&account=all"
curl -H "Authorization: Bearer <token>" "https://boxwatchr.example.lan/api/search?q=invoice"
```

`/api/stats` takes `range` (`24h`, `7d`, `30d` or `90d`) and `account` (an account id or `all`) and returns the dashboard's numbers as JSON: KPIs with the previous period, the volume per hour or day, actions, score buckets, top rules, symbols and domains, the latest activity and the service status. It is cached for 30 seconds. `/api/search?q=` returns the same groups as the search box.

---

## Backup and restore

**Settings > Maintenance > Backup** downloads one `.tar.gz` with:

- `boxwatchr.db`, a consistent copy of the database (taken with SQLite's backup API while everything keeps running),
- `redis/dump.rdb`, the Bayes data (unless you untick **Include the Bayes data**),
- `rspamd/local.d/` and `rspamd/maps/` from `config/rspamd/`,
- `secret.key` only when you tick **Include the encryption key**. With the key, the file opens every stored IMAP password and OAuth2 token, so keep it somewhere safe. Without it, a restore on another machine needs the passwords entered again.

The database copy leaves out the dashboard sessions, the session secret and the setup token, so the file alone signs nobody in.
- `manifest.json` with the boxwatchr version, the schema version and what's inside.

**Restore** takes such a file (up to 1 GB, unpacking to at most 2 GB) and the word `RESTORE` typed to confirm. The archive is checked first (only the files a backup has, a boxwatchr manifest, a database that passes SQLite's check, a schema no newer than this version); a restore starts a new session secret, so everyone signs in again after the restart; a backup from an older version is migrated on the next start. Everything it replaces is kept next to the original with a `.pre-restore` suffix (`data/boxwatchr.db.pre-restore`, `config/rspamd/local.d.pre-restore/`, ...).

**Restart the container after a restore.** The running process still works with the old data, and the Bayes data can't be written while Redis runs (`data/redis` belongs to the redis user), so it's put in `data/restore/dump.rdb` and swapped in by the entrypoint at the next container start (the old dump is kept as `data/redis/dump.rdb.pre-restore`):

```
docker compose restart boxwatchr
```

The **Restart boxwatchr now (database and settings only)** button restarts just the boxwatchr process, which is enough when the backup had no Bayes data. After restoring rspamd files, use **Apply** on the rspamd page as well, or restart the container.

The same page has **Compact (VACUUM)** for the database, a **Log level per module** override of the global log level, the update check (**Check now**), and **Restart boxwatchr**.

---

## OCR and a local LLM

Both are optional and off by default.

**OCR.** Image-only spam (a picture of a text, so the rules see nothing) can be read with tesseract. It adds about 40 MB, so the published image leaves it out; build your own:

```
docker build --build-arg WITH_OCR=true -t boxwatchr:ocr .
```

and use `image: boxwatchr:ocr` in your compose file, or with the repository checked out:

```
WITH_OCR=true docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

The image gets English and German language data. Then switch on **Text in images (OCR)** under **Settings > Processing**. Up to 3 images of up to 5 MB of a mail with almost no text are read; when the text contains a keyword of the sextortion or advance-fee presets (or "bitcoin"), `ocr_text_hit` holds it.

**Local LLM.** A small local model can give a second opinion on each mail as `llm_verdict` (`spam`, `ham` or `unsure`) and `llm_reason`. The shipped `docker-compose.yml` has an Ollama service behind the `llm` profile:

```
docker compose --profile llm up -d
docker compose exec ollama ollama pull llama3.2:3b
```

Then under **Settings > Processing** select **Ollama** as **LLM provider**, enter the **LLM URL** `https://ollama-tls:11443` and the **LLM model** (`llama3.2:3b`), and switch on **Second opinion from an LLM**. The model gets From, Reply-To, To, Subject, Date and the first 2000 characters of the text and has 20 seconds to answer with JSON; anything else counts as no answer. The Compose proxy presents a certificate trusted only for `ollama-tls`; Ollama itself listens on loopback inside the proxy’s network namespace. The endpoint is available on the Compose network with TLS. Set `LLM_CA_BUNDLE` to an in-container CA PEM for a different Ollama server using a private CA. Small models need 4 to 8 GB of RAM and are slow without a GPU, and every message waits for the answer, so try it in [shadow mode](#shadow-mode-and-move-limits) before a rule acts on it. Any other Ollama server works too; the URL is yours, so private addresses are allowed here.

**Codex or Claude Code.** Instead of Ollama, the LLM step can use your own ChatGPT subscription through the official Codex command-line tool, or your own Claude subscription through the official Claude Code command-line tool. No API key is involved: boxwatchr runs the unmodified tool in the container, and the tool does the sign-in itself and keeps its credentials in `/app/data/codex` or `/app/data/claude`. boxwatchr never reads, copies or sends them. The tools add a few hundred MB each, so the published image leaves them out; build your own:

```
docker build --build-arg LLM_CLIS="codex claude" -t boxwatchr:llm .
```

`LLM_CLIS=codex` or `LLM_CLIS=claude` installs only one of them; `CODEX_VERSION` and `CLAUDE_VERSION` pin their versions, and the build checks each download against the sha256 in `CODEX_SHA256_AMD64`/`_ARM64` and `CLAUDE_SHA256_AMD64`/`_ARM64`, so a different version needs its hashes passed too. The `docker-compose.yml` has the matching `build:` lines commented out. Then under **Settings > Processing** select **Codex** or **Claude Code** as **LLM provider**, leave **LLM model** empty for the tool's default model, save, and sign in under **LLM sign-in**:

- Codex: **Sign in with ChatGPT** shows a link and a one-time code. Open the link in any browser, sign in and enter the code; the page notices when the sign-in is done. **Sign out** removes it again.
- Claude Code: run the command the page shows in a terminal on the Docker host, for example `docker exec -it -u 1000:1000 -e HOME=/app/data/claude -e CLAUDE_CONFIG_DIR=/app/data/claude boxwatchr claude auth login`, and follow its link. Or run `claude setup-token` on any computer and set the token as `CLAUDE_CODE_OAUTH_TOKEN` in `config/.env` or in the `environment:` of the compose file.

**Test the saved provider** sends a short made-up order mail and shows the verdict or the error. Each mail starts the tool once, with a limit of 60 seconds, in an empty temporary directory, and the answer has to match a JSON schema. Claude Code runs without built-in tools, MCP servers, skills, plugins and hooks; the only tool its model gets is the one that returns the answer. Codex has no switch for all of its tools, so boxwatchr turns off by name every feature that gives the model one (shell, file viewing, web search, apps, plugins, browser, sub-agents and others) and runs it in its read-only sandbox; what its model keeps is a JavaScript runner without file or network access, a patch tool that the read-only sandbox blocks, and MCP lookups with no MCP server configured. So neither model gets a way to run commands or read files. The tools handle one message at a time, a few seconds each, so a retro-scan over many messages takes a while and uses your subscription quota for every message; a message that waits more than 60 seconds for its turn gets no verdict. The usage limits of your subscription apply, and the 5-hour and weekly windows are shared with your own use of ChatGPT or Claude. When the tool reports a limit, is not signed in or fails otherwise, the log says so, and after 3 failures in a row the step is paused for 30 minutes. An answer that is not the expected JSON is logged too, but does not pause the step. With these providers, From, Reply-To, To, Subject, Date and the first 2000 characters of each mail's text go to OpenAI or Anthropic under your account. This is meant for your own personal subscription on your own instance.

`llm_verdict` is model output that the sender of a mail can try to influence, so don't make it the only condition of a rule that allows or releases mail.

---

## The dashboard

### Layout

The sidebar groups the pages: **Overview** (Dashboard, Activity), **Mail** (Emails, Quarantine, Newsletters, Senders, Training, Rescan), **Protection** (Rules, Presets, Lists, Feeds, rspamd, Campaigns), **Accounts** with a status dot per account, and **System** (Settings, Logs, About). On a phone it slides in from the menu button.

The top bar has the account switcher, the search box, a **Dry run** or **Shadow** pill while one of them is on, the light/dark theme switch, and the user menu (security and sessions, settings, keyboard shortcuts, sign out). The dashboard starts in the dark theme; your choice is remembered in the browser.

Keyboard shortcuts (press `?` for the list): `/` search, `j`/`k` next and previous row, `Enter` open it, `x` select it, `g` then `d`, `e` or `r` go to Dashboard, Emails or Rules, `t` switch the theme, `Esc` close the search, drawer or dialog.

### Dashboard

For the selected account (or all of them) and a range of 24 hours, 7, 30 or 90 days:

- Tiles with **Processed**, **Spam caught**, **Ham kept**, **Pending**, **Reported**, **Released / not spam** and **Bayes learns**, each with a small trend line and the change against the previous period of the same length. Spam caught counts mail boxwatchr moved to the spam folder or the Trash, learned as spam, or that rspamd itself rated reject, add header or rewrite subject; moves that only sort (Newsletters, Archive) don't count.
- **Mail volume** per hour or day (spam, ham, shadow, other), **Actions taken**, and the **Spam score distribution**.
- **Top in this range**: rules, the rspamd symbols of spam and the sender domains of spam.
- **Status**: rspamd, Redis, the DNS resolver, Bayes, the watchers and the feeds.
- **Recent activity** from the audit trail and the log. The **Activity** page has the longer list.

Everything is counted in the database and cached for 30 seconds; the same numbers come from [`/api/stats`](#sign-in-and-api-access).

### Search

The search box in the top bar (`/`) finds mail by sender, subject or Message-ID, rules by name, senders from the sender history, and pages, for the selected account or all of them. Enter searches the Emails page.

### Emails

Every email that came through, newest first, 50 per page. Filters: **All**, **Spam**, **Kept**, **Pending**, **In quarantine**, **Shadow**, **Reported**, **Released**, **Matched a rule** and **Newsletters**, each with its count, plus a search over sender, subject and Message-ID. Click a row to open it in a side drawer; open the full page from there.

Tick messages (or `x`) and pick a **Bulk action**: **Move to spam**, **Release**, **Learn as spam**, **Learn as ham**, **Block sender**, **Allow sender** or **Run rules again**, for up to 500 messages. It runs as a job per account, each message's history records it, and the results are on the Rescan page.

### Email detail

The summary sentence from the audit trail at the top, then the account, folder and badges (quarantined, released, reported, shadow, newsletter), the rspamd score, action and every symbol with its score, the rule trace (which rules matched, what they did or would have done), the **Detection** fields, attachments with their SHA-256, the history, the raw headers and the log entries of this email. **Actions** offers the bulk actions for this one message, and the arrows go to the newer and older message.

### Rules, Presets, Lists, Feeds, Training, rspamd, Quarantine, Rescan, Campaigns, Newsletters, Senders

Covered in their own sections above. **Feeds** is the blocklist feeds page, see [Blocklists](#blocklists).

### Logs

System logs, newest first. Filterable by log level, date range and account. Useful for debugging if something isn't behaving the way you expect.

### Accounts

Add, edit, enable, disable, delete and restart account watchers. An account's edit page also has its folders and processing options, report folders, report token and OAuth2 sign-in. See [Accounts](#accounts) and [Reporting spam and not-spam](#reporting-spam-and-not-spam).

### Settings

`/settings/<group>`, linked from the sidebar and the user menu. All changes take effect immediately without restarting the container. IMAP settings live on the Accounts page.

| Group | What's there |
|---|---|
| **General** | Log level, log retention, email history retention, dry run, check for updates, and whether a new account's first scan is a baseline |
| **Processing** | Shadow mode for every account, the detection switches, the retro-scan window, the LLM provider, URL and model, the Codex and Claude Code sign-in, the VirusTotal and abuse.ch keys |
| **Protection** | Links to Presets, Lists, Feeds and rspamd |
| **Notifications** | Channels, digest, SMTP |
| **Security** | Web password, two-factor login, single sign-on, sessions, API tokens |
| **Maintenance** | Backup, restore, VACUUM, log level per module, update check, restart |
| **About** | Versions of boxwatchr, rspamd, Python, SQLite and the schema, and the licenses of the bundled packages |

There is no "re-run setup" button. Everything the setup wizard asks for can be changed on the Accounts and Settings pages.

---

## Ports reference

| Port | What it is |
|---|---|
| `8143` | boxwatchr web dashboard (set with `WEB_PORT`) |
| `11334` | rspamd web interface. Listens on 127.0.0.1 inside the container unless `RSPAMD_UI_EXPOSE=true`. |

rspamd's scanner (11333), Redis (6379) and unbound (5335) only listen on 127.0.0.1 inside the container and are never exposed.

The optional scanners use local Unix sockets. The optional Ollama proxy serves HTTPS on port `11443` on the Compose network.

---

## rspamd web interface

The rspamd controller has its own web interface on port 11334. This is an optional extra. You don't need it to use boxwatchr, but it lets you dig into rspamd directly if you're curious or debugging.

It's off by default. The interface can retrain Bayes and change rspamd's settings, so it only listens inside the container unless you ask for it. To use it:

1. Set `RSPAMD_UI_EXPOSE=true` in `config/.env`.
2. Publish the port. In `docker-compose.yml`, uncomment `- "127.0.0.1:11334:11334"`. That makes it reachable from the Docker host only; use an SSH tunnel or the reverse proxy to get to it from elsewhere.
3. Restart the container. For direct local access, verify and trust `data/rspamd-tls/cert.pem` and use `https://localhost:11334`. For proxied access, use that PEM as the upstream trust certificate.

Log in with `RSPAMD_PASSWORD` if you set one. If you didn't, the generated password is in `data/rspamd-ui-password`:

```
cat data/rspamd-ui-password
```

---

## Environment variables reference

These go in `config/.env` and control container-level behavior. Put `BOXWATCHR_BIND` in the Compose project’s `.env` or shell to change the host bind address. Set application preferences in the web dashboard.

| Variable | Default | Description |
|---|---|---|
| `PUID` | `1000` | User ID to run as inside the container |
| `PGID` | `1000` | Group ID to run as inside the container |
| `TZ` | `UTC` | Timezone used for display. Logs are stored in UTC and converted at render time. |
| `RSPAMD_PASSWORD` | *(generated)* | Password for the rspamd web interface. If not set, generated once and stored in `data/rspamd-ui-password`. |
| `RSPAMD_UI_EXPOSE` | `false` | `true` makes the rspamd web interface listen on all interfaces instead of 127.0.0.1 |
| `WEB_PORT` | `8143` | Port the dashboard listens on inside the container |
| `WEB_TLS_CERT` | `data/web-tls/cert.pem` | PEM certificate chain for the HTTPS dashboard |
| `WEB_TLS_KEY` | `data/web-tls/key.pem` | Private key for the dashboard certificate |
| `WEB_TLS_NAME` | `127.0.0.1` | Name or IP the HTTPS health check verifies |
| `WEB_TLS_CA` | Generated certificate for local setup, system roots for supplied certificates | CA PEM for the HTTPS health check |
| `TRUST_PROXY` | `false` | `true` trusts the nearest proxy's client IP in `X-Forwarded-For` |
| `IMAP_OAUTH_PROVIDERS` | *(unset)* | Additional trusted IMAP OAuth providers as JSON |
| `LLM_CA_BUNDLE` | *(unset)* | Optional CA PEM for the Ollama HTTPS client |
| `CLAUDE_CODE_OAUTH_TOKEN` | *(unset)* | Optional Claude Code sign-in from `claude setup-token`; handed only to the `claude` tool |
| `ALLOW_LOCAL_IMAP` | `false` | `true` allows loopback and link-local IMAP hosts in Test Credentials and the account forms |
| `DNS_FORWARDERS` | *(unset)* | Comma-separated IPv4 resolvers (optional `@port`) the built-in resolver forwards every query to, instead of resolving on its own |

Two build arguments, not read from `.env`: `WITH_OCR=true` adds tesseract and `LLM_CLIS="codex claude"` the Codex and Claude Code command-line tools to an image you build yourself (see [OCR and a local LLM](#ocr-and-a-local-llm)). The two compose profiles are `av` (ClamAV, olefy) and `llm` (Ollama).

---

## Data persistence

boxwatchr stores everything in two folders on your host:

- `config/`
  - `.env`, your environment variables.
  - `rspamd/local.d/`, rspamd config files: yours, and the ones the rspamd and Feeds pages write (`actions.conf`, `classifier-bayes.conf`, `rbl.conf`, `antivirus.conf`, `external_services.conf`, `multimap.conf`). See [`config/rspamd/local.d/README.md`](config/rspamd/local.d/README.md) for the order they're applied in. Incorrect rspamd configuration can affect scoring and Bayesian learning, so proceed with caution.
  - `rspamd/maps/`, the blocklist map files rspamd reads (`blocklist_domains.map`, `blocklist_senders.map`, `blocklist_urlhosts.map`). They're rewritten from the database whenever the feeds change, and rspamd reloads them within a minute.
- `data/`
  - `boxwatchr.db`, the SQLite database: accounts, rules, presets, lists, settings, email history, audit trail, sender history, trusted contacts, jobs, notification channels, sessions, API tokens and logs. The `-wal` and `-shm` files next to it belong to it.
  - `redis/`, the Bayesian training data.
  - `secret.key`, the key that encrypts your stored IMAP passwords, OAuth2 tokens and the other secrets in the settings (SMTP password, API keys, the TOTP secret, notification tokens). Only readable by its owner (0600).
  - `web-tls/` and `rspamd-tls/`, the generated TLS certificates and private keys.
  - `rspamd-ui-password`, the generated rspamd web interface password (only when `RSPAMD_PASSWORD` isn't set).
  - `setup-token`, the first-run setup token. Removed once setup is done.
  - `restore/dump.rdb`, only between a restore and the next container start: the Bayes data waiting to be swapped in (see [Backup and restore](#backup-and-restore)).
  - `*.pre-restore` (here and in `config/rspamd/`), what a restore replaced. Delete them once the restored state is fine.

The optional ClamAV container keeps its signatures in the Docker volume `clamav-db`, the optional Ollama container its models in `ollama`. Neither needs a backup; freshclam and `ollama pull` download them again.

**Back these up.** The database has your entire email processing history. The Redis data has your Bayesian training. Losing it means rspamd starts fresh. **Settings > Maintenance > Backup** puts both (and the rspamd files) into one download, see [Backup and restore](#backup-and-restore).

**Keep `secret.key` with the database.** Without it, the stored IMAP passwords and the other secrets can't be decrypted, and nobody can recover them. boxwatchr refuses to generate a new key while encrypted passwords are still stored, so a lost key never silently replaces the old one. See [I lost data/secret.key](#troubleshooting) below.

---

## Troubleshooting

**The dashboard won't load**

If your browser shows `ERR_CONNECTION_RESET`, check the address bar first. Since 3.0.0, port 8143 requires HTTPS. Change `http://` to `https://` in your dashboard URL, keep the same hostname and port, and update your bookmark. On the Docker host, open `https://localhost:8143`. For certificate setup or access from another computer, see [After starting](#after-starting).

Give it a minute after first startup. rspamd and the DNS resolver take a moment to initialize. Check `docker compose logs boxwatchr -f` to follow what's happening. If you upgraded from an older version, check your port mapping (see [Upgrading from an older version](#upgrading-from-an-older-version)).

**The setup wizard says the setup token is wrong**

Copy it again from the log: `docker compose logs boxwatchr | grep "setup token"`, or from `data/setup-token`. The token stays the same until setup is complete.

**My IMAP test connection fails**

Double-check the host, port, and TLS mode. For Gmail, use `imap.gmail.com`, port `993`, SSL, and make sure you're using an **App Password** if you have 2-factor authentication enabled. Google requires this because your regular account password won't work for IMAP. For most providers, SSL on port 993 is correct.

If the error says the host points at this machine or a link-local address, see `ALLOW_LOCAL_IMAP` under [Environment variables](#environment-variables).

**Emails aren't being processed**

Check the Accounts page first. The watcher status shows whether the account is connected, and the last error if it isn't. Then check the Logs page. Something is almost certainly logged there. Common issues:

- Dry Run is on (this is expected behavior, not a bug)
- Shadow mode is on for the rule, the account or everything (the top bar shows a **Shadow** pill)
- The move limit stopped the scan (see below)
- The account is new. Mail that was already in the folder is recorded as a baseline and left alone. Only new mail is processed.
- No rules are matching. Check the Emails page. If the email shows up there, boxwatchr saw it. If no rule matched, the matched rule column will be empty.
- The login was rejected (`auth_failed`). Fix the password on the Accounts page; saving restarts the watcher.

**I moved emails from another folder and some were not processed**

When using IMAP IDLE, boxwatchr detects new messages when the server sends a notification. If you move a batch of emails at once, the notification can fire before all of them have landed in the folder. Messages that arrive after the check completes will be caught by the periodic rescan, which runs every 5 minutes and reconciles the folder against the database.

**A rule isn't matching what I expect**

Use **Try it** in the rule form to see which of the latest messages it matches, or the **Run Rule** button on the rule to test it against your existing mail. The email's page shows the detection fields and the rule trace it was judged with. If you need to see condition-level evaluation detail, set the log level to DEBUG under **Settings > General** (or only for `boxwatchr.rules` under **Settings > Maintenance > Log level per module**) and check the Logs page for the email in question.

**The spam score is always 0.0**

This usually means rspamd isn't running or the DNS resolver isn't working. Check `docker compose logs boxwatchr` for health check failures. rspamd needs working DNS to query blocklists, which is why boxwatchr includes its own internal resolver.

**cannot resolve maps.rspamd.com, or spam scores stay low**

Lines like `rspamd_map_dns_callback: cannot resolve maps.rspamd.com: query timed out` (or the same for `sa-update.surbl.org`), or boxwatchr's `DNS through unbound failed` warning at startup, mean the built-in resolver can't reach the root DNS servers. Usually the host or the network blocks or intercepts outbound port 53. rspamd then scores without its DNS blocklists and maps, so scores stay low. The rspamd page shows `DNS resolver: failing`.

Since 2.4.1 the container notices this at startup: when the root DNS servers cannot be reached and `DNS_FORWARDERS` is not set, unbound forwards to the resolvers of the container's `/etc/resolv.conf` (the Docker DNS, so the host's resolvers) and logs `INFO: root DNS servers are not reachable, unbound forwards to ...`. That makes rspamd's maps work out of the box, but Spamhaus and SURBL refuse queries that arrive through public resolvers, so pick the resolver yourself when you can.

Set the `DNS_FORWARDERS` environment variable of the container to a resolver it can reach, such as your router or AdGuard / Pi-hole, and restart the container. On Unraid, Portainer or Synology that is a variable in the container's settings; with `docker run` it is `-e DNS_FORWARDERS=192.168.1.1`; with compose it goes into `config/.env`:

```
DNS_FORWARDERS=192.168.1.1
```

Public resolvers like `1.1.1.1` work for rspamd's maps, but Spamhaus and SURBL refuse queries that come through them, so those DNSBL results will be missing. The best setup is a local recursive resolver (unbound on your router, or Pi-hole / AdGuard with unbound behind it) as the forwarder, or allowing outbound DNS so the built-in one can recurse on its own.

**The container is unhealthy or keeps restarting**

The health check tests Redis, the DNS resolver, and verified TLS on both rspamd listeners and the dashboard. For a supplied dashboard certificate, confirm `WEB_TLS_NAME` matches a SAN and the issuing CA is trusted through the system store or `WEB_TLS_CA`.

boxwatchr exits with code 1 when something it depends on is broken: unbound, Redis or rspamd not up within 90 seconds of starting, those services failing 10 health checks in a row (one a minute), the database failing to initialize, or 20 database writes failing in a row (full disk, wrong permissions on `data/`). supervisord inside the container then starts it again. If boxwatchr (or rspamd, Redis or unbound) keeps dying right after starting, supervisord gives up and stops the whole container, and Docker's restart policy (`unless-stopped`) starts it fresh. Look for lines with `Fatal:` and `could not be kept running` in `docker compose logs boxwatchr`.

If the log says `/app/data is not writable`, fix the ownership of your `data/` folder or set `PUID` and `PGID` to match it.

**Scanner needs verified TLS or a supported Unix socket**

Move legacy ClamAV and olefy settings to the Unix socket paths above. For ICAP and Kaspersky, check that the endpoint and certificate support TLS and save the updated configuration. The startup check disables unsafe scanner configurations while leaving the files on disk for you to update. See [Antivirus and content scanners](#antivirus-and-content-scanners).

**The Thunderbird add-on says the report failed**

The notification shows the server's answer. `Missing or invalid API token.` means the token was revoked or replaced; create a new one on the account's edit page. `HTTP 401` or `HTTP 403` without that text usually comes from a reverse proxy that asks for a login; let `/api/report` through. `NetworkError` means Thunderbird can't reach the address in the add-on's options.

**rspamd config test fails**

If the config check fails when rspamd starts, rspamd runs without any of the files in `config/rspamd/local.d/` until the problem is fixed. That includes the files boxwatchr writes there, such as the blocklist `multimap.conf`. The log shows rspamd's error, which names the file and line:

```
docker compose logs boxwatchr | grep -B 20 "rspamd config check failed"
```

Fix or remove that file, then use **Test configuration** on the rspamd page and **Apply (restart rspamd)** once it passes. Restarting the container works too.

**I lost my web password**

Stop the container, open the database file at `data/boxwatchr.db` with any SQLite tool, and delete the `web_password` row from the `config` table:

```
sqlite3 data/boxwatchr.db "DELETE FROM config WHERE key = 'web_password'"
```

With no password set, the dashboard is accessible without logging in. Set a new one under **Settings > Security**.

**I lost data/secret.key**

Restore it from your backup if you can. Without it, the stored IMAP passwords can't be decrypted and the watchers stop with `encryption key missing`. boxwatchr won't create a new key while encrypted passwords are stored, and it can't save new ones without a key, so the old ones have to go first. Either delete the accounts on the Accounts page and add them again (that also deletes their rules, lists and email history), or keep everything and clear just the stored passwords. With the container stopped:

```
sqlite3 data/boxwatchr.db "UPDATE accounts SET password = ''"
```

Then start the container and enter each account's password again on the Accounts page. A new key is created when the first one is saved.

The other secrets encrypted with the old key can't be read with the new one either. Enter them again: **Connect again** on each OAuth2 account (and its client secret), the SMTP password and the channel tokens under **Settings > Notifications**, the VirusTotal and abuse.ch keys under **Settings > Processing**, the feed auth keys on the Blocklists page, and the OIDC client secret under **Settings > Security**. Two-factor login stops accepting codes; sign in with a recovery code, then turn it off and set it up again.

**I lost my authenticator app**

Sign in with one of the recovery codes in place of the code, then under **Settings > Security** turn two-factor login off (with another recovery code) and set it up again. Without a recovery code, stop the container and turn it off in the database:

```
sqlite3 data/boxwatchr.db "UPDATE config SET value = 'false' WHERE key = 'totp_enabled'"
```

**The OAuth2 sign-in fails**

- `redirect_uri_mismatch` (Google) or `AADSTS50011` (Microsoft): the redirect URI registered with the provider must be exactly the one the account form shows, scheme, host, port and path included. Open the dashboard under the address you registered. Behind a reverse proxy, preserve `Host` so the URL includes the public host and port.
- "This sign-in link expired or was already used": the sign-in has to be finished within 10 minutes, and a container restart in between invalidates it. Start it again from the account page.
- "the provider sent no refresh token": the consent didn't include offline access. For Microsoft, add `offline_access` to the app's permissions; for Google, remove boxwatchr's access in your Google account's security settings and connect again.
- The watcher shows `auth_failed` with "OAuth2 sign-in needed": the refresh token was revoked or expired. Click **Connect again with ...** on the account's edit page.
- `AUTHENTICATE failed` from Microsoft right after a successful connect: IMAP isn't enabled for the mailbox, or the permission is missing.

**A rescan or job stopped at the move limit**

The log says `Stopped the ... after N move(s), the account's limit per run`. Check the job's list on the Rescan page first: if the moves are right, raise **Moves per run** on the account's edit page and start it again. A rescan carries on where it stopped.

**After a restore the Bayes counts are still the old ones**

The Bayes data is only swapped in when the container starts. Restart the container (`docker compose restart boxwatchr`), not just boxwatchr. The entrypoint logs `restored the redis data from a backup`.

---

## A note on email security

boxwatchr stores your IMAP passwords, OAuth2 tokens and the other secrets you enter (SMTP password, API keys, notification tokens, the OIDC client secret, the TOTP secret) encrypted in the database (Fernet, from the `cryptography` library). The key is a random key in `data/secret.key`, readable only by the user boxwatchr runs as, so anyone with full access to your server could still recover them. Use this on a server you control and trust.

The web password is stored as a PBKDF2-SHA256 hash with 600,000 iterations. Hashes from older versions are upgraded the next time you log in. Sessions last 12 hours, are kept on the server and can be signed out one by one under **Settings > Security**; changing the password signs out every open session. Five failed logins from one IP lock it out for a minute; wrong two-factor codes and wrong current passwords on the security page count against the same limit. Two-factor login (TOTP, with single-use recovery codes stored as hashes) and single sign-on through OpenID Connect are optional, see [Sign-in and API access](#sign-in-and-api-access).

Other things worth knowing:

- A fresh install can only be set up with the one-time setup token from the container log, so nobody else on your network can claim it first.
- The rspamd controller (which can retrain Bayes and change settings) only listens inside the container unless you set `RSPAMD_UI_EXPOSE=true`.
- API tokens are stored as SHA-256 hashes with only their last four characters in clear, and have a scope (`report`, `read` or `admin`). A `report` token can only report messages for its own account, at most 60 a minute. Requests with a token take no session cookie, so they need no CSRF token.
- The OAuth2 and OIDC callbacks trust nothing but a single-use state value that expires after 10 minutes, and use PKCE.
- The message preview (quarantine, detail page and drawer) shows mail in a sandboxed frame with its own Content-Security-Policy: no scripts, no remote images, no fonts, no forms. Inline styles keep only an allowlist of font, text, color, spacing, border, size and display properties and no positioning, so a message cannot draw over the page.
- URLs you or a message hand to boxwatchr (feeds, webhooks, ntfy, Matrix, CardDAV, unsubscribe links) are refused when they point at the container itself, a loopback or a link-local address. Feeds and unsubscribe links are checked again on every redirect. The LLM URL is the exception: it usually is a container next door.
- The dashboard sends a strict Content-Security-Policy and the usual security headers. Bootstrap, the icons and Chart.js are bundled in the image; no page loads anything from a CDN.
- The update check asks the GitHub Releases API of this fork (`RiDDiX/boxwatchr`) for the latest version, at most once an hour, in the background. It never holds up a page, and you can turn it off under Settings > General.
- Outbound connections: your IMAP servers, DNS lookups by the internal resolver (rspamd's DNS blocklists), the blocklist feeds you have enabled, the scanners you set up on the rspamd page (VirusTotal and MetaDefender receive hashes of attachments), and, while Check for updates is on, the boxwatchr and rspamd release lookups on GitHub. Only when you turn them on: rdap.org (sender domains), Team Cymru's DNS (sending IPs), CIRCL hashlookup, MalwareBazaar and VirusTotal (attachment hashes), your Ollama server, or OpenAI or Anthropic through the Codex or Claude Code tool (headers and text), your notification channels and SMTP server, the OAuth2 providers of your accounts, your OIDC provider, your CardDAV server, and the unsubscribe links and addresses of newsletters you unsubscribe from. [DISCLOSURES.md](DISCLOSURES.md) lists them with what they receive.

boxwatchr uses verified HTTPS for rspamd scanning, training and controller requests. Local ClamAV and olefy traffic uses Unix sockets. Sessions use Secure, HttpOnly and SameSite=Lax cookies so provider callbacks can return to the dashboard with their session.

### Reverse proxy

Running boxwatchr behind a reverse proxy is strongly recommended if your dashboard is reachable from outside your home network. A reverse proxy lets you:

- Serve the dashboard over HTTPS with a real certificate (e.g. `https://boxwatchr.example.com`)
- Use your own domain instead of a raw IP address and port
- Add HTTP basic authentication at the proxy level as an extra layer on top of (or instead of) the built-in web password

Use HTTPS for both the public URL and the backend connection. Enable upstream CA and hostname verification, and preserve the original `Host` header. The nginx example can verify the generated certificate for the loopback backend. With Apache, supply a dashboard certificate for the public hostname because Apache validates it when preserving `Host`. Update the proxy’s upstream trust PEM to match the certificate or issuing CA. Set `TRUST_PROXY=true` when the proxy controls access to the backend and overwrites `X-Forwarded-For`. Keep OAuth authorization codes and state out of logs by omitting query strings and Referer on `/oauth2/callback` and `/login/oidc/callback`, including in external proxies and tracing tools. If the proxy adds basic authentication, leave `/api/report` out of it (and `/api/stats` and `/api/search` if scripts use them with a token): those authenticate with their API token and can't answer a login prompt.

Popular options include Nginx Proxy Manager, Caddy, Traefik, and nginx. For nginx and Apache, example configurations are included in the `reverse-proxy/` directory of this repository. They cover SSL, OCSP stapling, security headers, IP-based access control, optional basic auth, and sub-path proxying for the rspamd web interface at `/rspamd-ui/` (which needs `RSPAMD_UI_EXPOSE=true` and is limited to private networks in the examples). Don't proxy `/rspamd` or `/rspamd/` to rspamd: those paths belong to boxwatchr's own rspamd settings page.

One note on authentication: if you use a reverse proxy project that supports single sign-on (SSO) or identity-aware proxy features, passing those authentication headers through to boxwatchr is not supported. Use boxwatchr's own [single sign-on](#sign-in-and-api-access) through OpenID Connect with the same identity provider instead, or the web password.
