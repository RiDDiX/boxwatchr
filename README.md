<p align="center"><img src="https://raw.githubusercontent.com/RiDDiX/boxwatchr/refs/heads/main/images/logo/128px.png"></p>

# > boxwatchr

A self-hosted email filtering daemon that watches your IMAP mailboxes, scores every incoming message with a spam engine, runs it through your custom rules, and takes action automatically. No cloud, no subscriptions, just your server doing exactly what you tell it to.

This is a fork of [nulcraft/boxwatchr](https://github.com/nulcraft/boxwatchr), the original project by nulcraft, extended here with multiple accounts, spam presets, allow and block lists, blocklist feeds and an rspamd settings page.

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

- Multiple IMAP accounts, each with its own watcher, rules, presets and lists. Adding, changing or disabling an account takes effect right away.
- Real-time monitoring via IMAP IDLE (or polling if the server doesn't support IDLE), plus a rescan every 5 minutes to catch anything IDLE missed
- Spam scoring with rspamd, a production-grade spam analysis engine
- Bayesian spam learning, from your rules or in bulk from a folder you already sorted by hand
- Flexible rule engine: sender, recipient, subject, headers, attachments, spam score, rspamd action and symbols, allow and block lists
- Built-in spam presets (crypto scams, pharmacy, lottery, phishing, advance-fee, adult) you switch on per account
- Per-account allow and block lists, and shared blocklist feeds of disposable and abusive domains
- An rspamd page for thresholds, Bayes autolearn, DNS blocklists and your own rspamd config files, with a config test before anything is applied
- Dashboard with stats, spam score histograms, and rule match counts
- Full email log so you can see every message that came through and what happened to it
- Dry run mode so you can see what boxwatchr would do before you commit to letting it run for real
- Rule changes made in the dashboard take effect immediately, no restart needed.
- Completely self-hosted. No telemetry, no accounts, no cloud service in the middle.

---

## Screenshots

The screenshots in `images/screenshots/` show the 1.0.x interface from before multi-account support. They're kept for reference until new ones are taken.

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
  -p 8143:8143 \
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
      - "8143:8143"
      # rspamd web UI, see "rspamd web interface" below
      # - "127.0.0.1:11334:11334"
    volumes:
      - ./config:/app/config
      - ./data:/app/data
    env_file:
      - path: ./config/.env
        required: false
```

The [`docker-compose.yml`](docker-compose.yml) in this repository is the same file plus a healthcheck.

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

By default the web dashboard runs on port **8143**. The first startup takes up to a minute while rspamd and the DNS resolver initialize. Then open:

```
http://your-server-ip:8143
```

You'll be taken to the setup wizard. It asks for a **setup token**, a one-time code that keeps anyone else on your network from claiming a fresh install before you do. The token is printed in the container log on every start until setup is done:

```
docker compose logs boxwatchr | grep "setup token"
```

It's also written to `data/setup-token`, which is deleted once setup is complete.

### Upgrading from an older version

- **Port mapping.** The dashboard used to listen on port 80 inside the container. It now listens on `WEB_PORT`, which defaults to 8143. If your compose file or `docker run` command maps `8143:80`, change it to `8143:8143`, or set `WEB_PORT=80` to keep the old mapping. If you change `WEB_PORT`, change the port in the healthcheck line of `docker-compose.yml` as well.
- **rspamd web interface.** Port 11334 is no longer reachable from outside the container unless you set `RSPAMD_UI_EXPOSE=true`. See [rspamd web interface](#rspamd-web-interface).
- **rspamd password.** If you don't set `RSPAMD_PASSWORD`, the generated password is no longer printed to the log and no longer changes on every start. It's in `data/rspamd-ui-password`.
- **Email history retention.** 2.2.0 deleted email records together with log entries, using the Log Retention value. 2.2.1 stops that: Log Retention only deletes log entries again, and email records have their own setting, **Email history retention**, which keeps every record by default. Records that 2.2.0 already deleted can't be brought back.
- **Image.** This fork publishes `ghcr.io/riddix/boxwatchr`. If you're coming from `nulcraft/boxwatchr`, change the image name.
- **Database.** The schema is migrated automatically on the first start. Back up `data/` before you upgrade.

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

**SECURE_COOKIES** marks the session cookie as Secure. Set it to `true` when the dashboard is only ever reached over HTTPS, usually behind a reverse proxy.

**TRUST_PROXY** makes boxwatchr take the client IP, scheme and host from the `X-Forwarded-*` headers. Set it to `true` when boxwatchr runs behind a reverse proxy. Without it, every request looks like it comes from the proxy, so the login rate limit (5 failed attempts per minute per IP) counts all your users as one. Leave it off when the port is reachable directly, otherwise clients can fake those headers and dodge the rate limit.

**DNS_FORWARDERS** makes the built-in resolver forward every DNS query to the resolvers you list, comma-separated IPv4 addresses with an optional `@port` (`192.168.1.1` or `192.168.1.1@5353,192.168.1.2`). Leave it unset and the resolver asks the root DNS servers itself, which needs outbound port 53. Set it when your network blocks or intercepts that; see "cannot resolve maps.rspamd.com" under [Troubleshooting](#troubleshooting).

**ALLOW_LOCAL_IMAP** affects the **Test Credentials** button and saving an account (in setup and on the Accounts page). By default both refuse IMAP hosts that resolve to a loopback, link-local or unspecified address, so they can't be used to probe the services inside the container or a cloud metadata endpoint. Private LAN addresses (192.168.x.x and friends) are allowed. Set it to `true` if your IMAP server really lives on one of the blocked addresses.

---

## Running on Unraid, Portainer, Synology, or other Docker GUI platforms

If your platform manages containers through a GUI rather than docker-compose, skip the `.env` file entirely. Configure the container like this:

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

**If you assign the container its own IP address** (common in Unraid using a bridge or macvlan network), port mappings are bypassed entirely. Access the container directly on its IP using the container ports:

- Dashboard: `http://container-ip:8143`
- rspamd: `http://container-ip:11334` (only with `RSPAMD_UI_EXPOSE=true`)

---

## First-time setup

The setup wizard walks you through everything the first time. You only do this once.

### Setup token

Paste the token from the container log (see [After starting](#after-starting)). The wizard and its **Test Credentials** button both refuse to work without it.

### IMAP credentials

- **Account Name:** Just a label for yourself, like "Gmail" or "Work Email" (I like to use my email address here)
- **IMAP Host:** Your mail server's IMAP address (e.g. `imap.gmail.com`, `imap.fastmail.com`)
- **Port:** Almost always `993` for SSL, `143` for STARTTLS or plain
- **TLS Mode:** Choose `SSL` (the default, most secure), `STARTTLS`, or `None` (not recommended unless you know what you're doing)
- **Username:** Your email address or IMAP username
- **Password:** Your email password, or an app password if your provider requires it

Once you fill in the credentials, click **Test Credentials**. This connects to your mail server and verifies everything works. If it connects successfully, a dropdown will appear letting you choose which folder to watch.

### Watch Folder

This is the folder boxwatchr monitors for new messages. Usually this is `INBOX`. If your server uses a different folder naming convention (some IMAP servers use `INBOX` under a namespace), the test connection will show you exactly what's available.

### Application settings

**Log Level** controls how much detail shows up in the system logs. `INFO` is the right choice for most people. `DEBUG` is very noisy. Only use it if something is broken and you're trying to figure out why.

**Log Retention** is how many days of log entries to keep. Set `0` to keep them forever, or enter a number like `7` to clean up entries older than 1 week. Pruning runs once an hour. Word of warning: the logs table can grow to be HUGE. You've been warned. Prune often if necessary.

**Email history retention** is how many days of email records to keep (the rows on the Emails page, with their log entries). `0`, the default, keeps every email record. Most people want that: the records are how boxwatchr knows which mail it has already handled.

**Dry Run:** Leave this alone for now. This is one of the most important features to understand, and it's covered in detail below. The short version is that when dry run is on, boxwatchr runs your rules and tells you what it would do, but doesn't actually move or modify any emails. Use this to make sure your rules are right before letting it loose.

### Web Password

Optional, but recommended if your dashboard is accessible over a network. Leave it blank if you're behind a reverse proxy that handles authentication, or if you're the only one who can reach it.

Click **Save** to complete setup. boxwatchr starts monitoring your mailbox right away; no restart needed. Accounts you add later on the Accounts page start right away too.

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

Deleting an account deletes its rules, presets, lists and email history. Log entries are kept, they just lose the link to the deleted emails.

### All Accounts vs. one account

With more than one account, the navbar has an account menu, and each account on the Accounts page has a **Use this account** button. Both do the same thing; the selected account gets a `selected` badge.

- **All Accounts** shows everything on the Dashboard and Emails pages.
- **Rules, Presets and Lists** always work on one account. With several accounts and none selected, these pages show the accounts to pick from right there. With only one account it's picked for you. If you switch accounts in another tab, a form still open for the old account is refused instead of changing the newly selected one.
- **Training** offers every account when All Accounts is selected, or just the selected one.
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

You can create, edit, reorder, disable and delete rules from the **Rules** page in the dashboard. Rules are stored in the database alongside everything else. Changes take effect immediately without a restart. **Import** and **Export** move rules between accounts as JSON (rules generated by presets are not exported).

A rule that moves mail to a folder that doesn't exist on the server is skipped until the folder exists. boxwatchr logs a warning about it when the watcher connects.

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

Header values are decoded and compared without regard to case. A header that appears more than once, like `Received`, is matched against all of its copies at once. The `header:<Name>` form isn't in the dropdown. Use it in imported rules or preset patterns; the name may contain letters, digits, `-` and `_`.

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

For `rspamd_symbol`, **equals** and **contains** both mean "this symbol fired" (the name has to match exactly, case doesn't matter). **does not equal** and **does not contain** mean it didn't fire. **is empty** means no symbols fired at all. The email detail page lists every symbol rspamd reported for a message, which is the easiest place to find names worth matching.

#### Allow / block lists

| Dashboard label | Field value | What it matches |
|---|---|---|
| Sender on allowlist | `sender_in_allowlist` | The sender address is on the account's allowed senders |
| Sender on blocklist | `sender_in_blocklist` | The sender address is on the account's blocked senders, or in an enabled sender blocklist feed |
| Sender domain on allowlist | `sender_domain_in_allowlist` | The sender's domain, or a parent domain, is on the account's allowed domains |
| Sender domain on blocklist | `sender_domain_in_blocklist` | The sender's domain, or a parent domain, is on the account's blocked domains or in an enabled domain blocklist feed |

These take the **equals** operator with a value of yes or no. See [Lists and blocklists](#lists-and-blocklists).

---

### Operators

**For text fields:**

| Dashboard label | Operator value | What it does |
|---|---|---|
| equals | `equals` | Exact match |
| does not equal | `not_equals` | Does not exactly match |
| contains | `contains` | Value appears anywhere in the field |
| does not contain | `not_contains` | Value does not appear in the field |
| is empty | `is_empty` | Field is blank or missing (choose is empty / is not empty) |

**For rspamd score:**

| Dashboard label | Operator value | What it does |
|---|---|---|
| greater than | `greater_than` | Score is above the value |
| less than | `less_than` | Score is below the value |
| greater than or equal | `greater_than_or_equal` | Score is at or above the value |
| less than or equal | `less_than_or_equal` | Score is at or below the value |

A score condition never matches an email that has no score (for example because rspamd couldn't score it).

**Text matching ignores case.** `Invoice` and `invoice` are the same thing to every text condition.

**A note on text matching:** When using `sender_local`, `sender_domain_name`, `sender_domain_root`, and their `recipient_*` equivalents, boxwatchr strips non-alphanumeric characters before comparing. This means `no.reply` and `noreply` both match if you search for `noreply`. This is intentional. It helps you match senders even when their address uses dots or dashes in different ways.

**Recipients and attachments.** An email can have several of each. **equals** and **contains** match when any one of them matches. **does not equal** and **does not contain** only match when all of them pass, so `attachment_extension does not contain exe` means "none of the attachments is an .exe", not "at least one attachment isn't". If there are no recipients or attachments, the condition is checked against an empty value.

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

On the Rules page, each rule has a **Run Rule** button. This applies that one rule to every email in the database that is still in the account's watched folder. It checks the same things the live pipeline does: headers, the stored rspamd verdict, and the allow and block lists. It's a great way to catch up on emails that arrived before boxwatchr was running, or to test a new rule against your existing mail. Baseline records have no spam score, so score conditions never match them.

---

## Presets

The **Presets** page has six built-in spam packs: Crypto & Investment Scams, Pharmacy & Health Spam, Lottery & Prize Scams, Phishing & Fake Account Alerts, Advance-Fee & 419 Fraud, and Adult Content. Each one is a list of patterns that turns into a regular rule called `[Preset] <name>` when you enable it.

- Presets are enabled per account.
- By default a preset submits matches to rspamd as spam and moves them. When you enable it, the move destination is set to the account's spam folder, the first of `Junk`, `Spam`, `INBOX.Junk`, `INBOX.Spam` or `[Gmail]/Spam` that exists on the server. If none of them exists, or the folder list can't be read, the destination stays `Junk`. Change it under **Actions**.
- **Actions** changes what a preset does for the selected account only.
- **Edit** changes a preset's patterns and default actions. The generated rule is updated in place for every account that has the preset enabled, so it keeps its position, its enabled state and its Continue processing setting.

---

## Lists and blocklists

### Lists

The **Lists** page holds four lists per account: allowed sender addresses, blocked sender addresses, allowed sender domains and blocked sender domains. Domain entries also cover subdomains, so `example.com` matches mail from `news.example.com`. Wildcards are not supported; add the plain domain instead.

The lists don't do anything on their own. They feed the four list fields in the rule engine. Click **Add matching rules** to create two rules at the top of the account's rule list:

- **Allowlisted senders:** sender or sender domain on an allow list. Keeps the email in place and stops there.
- **Blocklisted senders:** sender or sender domain on a block list, including the blocklist feeds below. Submits the email to rspamd as spam and moves it to the spam folder, if one was found.

An allowlisted sender stops at the first rule and never reaches the block rule or your spam rules further down. That is all the allow lists do: they don't train rspamd as ham and don't lower the spam score. The match is on the From address, which isn't authenticated and can be forged, so don't add a `learn_ham` action to that rule. Edit both rules like any other rule.

### Blocklists

The **Blocklists** page manages feeds of known bad senders. Feeds apply to every account. Four feeds are built in:

| Feed | Default |
|---|---|
| Disposable email domains (disposable-email-domains) | on |
| StopForumSpam toxic domains | on |
| Burner email providers (wesbos) | off |
| Disposable email domains, extended (disposable/disposable-email-domains) | off |

Built-in feeds can be switched off but not deleted. You can add your own feed by URL. Tell boxwatchr whether it lists domains or sender addresses, and how often to download it (1 to 168 hours, 24 by default). Feeds are read line by line, and each line can be in any of these forms:

| Form | Example |
|---|---|
| Plain | `example.com` or `spammer@example.com` |
| hosts file | `0.0.0.0 example.com` |
| adblock | `\|\|example.com^` |
| URL | `https://example.com/whatever`, the host name is used |

Comments and anything that isn't a valid domain or address are skipped. A download is limited to 20 MB and 300,000 entries, and feed URLs that point at the container itself or a link-local address are refused. If a download fails, or comes back without a single valid entry, the previous entries are kept and the error is shown next to the feed. A failed feed is tried again after an hour.

**Refresh** downloads one feed right away, **Refresh all** downloads every enabled feed. **Is this sender blocked?** checks an address or domain against the enabled feeds and, with an account selected, against that account's own lists.

Feeds reach your mail in two ways:

- **In your rules.** A sender found in an enabled feed sets `sender_in_blocklist` or `sender_domain_in_blocklist`, the same as an entry on the account's block list. Domain entries cover subdomains here too. Nothing happens until a rule uses those fields; **Create default block rule** adds the "Blocklisted senders" rule (and "Allowlisted senders") for the selected account, the same as the Lists page does.
- **In rspamd.** boxwatchr writes the enabled feeds to `config/rspamd/maps/blocklist_domains.map` and `blocklist_senders.map`, and a `multimap.conf` in `config/rspamd/local.d/`. rspamd then adds these symbols to matching mail, which raises its spam score and can be matched with the rspamd symbol rule field:

  | Symbol | Matches | Score |
  |---|---|---|
  | `BW_BLOCKLIST_DOMAIN` | Envelope sender domain | 8.0 |
  | `BW_BLOCKLIST_FROM_HDR` | Domain in the `From` header | 6.0 |
  | `BW_BLOCKLIST_SENDER` | Envelope sender address | 8.0 |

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

This is how you should start out. Run it in dry run mode for a day or two, watch the Emails page, and verify that your rules are matching what you expect. Once you're satisfied, turn dry run off in Config.

### First-run workflow in Dry Run mode

Here is the recommended order of operations when you are starting fresh with Dry Run enabled (after you have completed the initial setup):

1. **Start the container.** boxwatchr connects to your inbox and records the mail that's already there as a baseline (see [The first scan is a baseline](#the-first-scan-is-a-baseline)). New mail from then on is scored and logged. At this point no rules exist yet, so every new email is logged with "No rule matched."

2. **Create your rules.** Go to the Rules page and build your rules.

3. **Test your rules against your existing mail.** You have two options:

   - **Run Rule (easiest):** On the Rules page, click **Run Rule** on each rule in order from top to bottom. Each run evaluates that rule against every email currently in your watched folder and writes a `[DRY RUN]` note showing what would have happened. Do them in order because that is how they will run in production.

   - **Restart the watcher:** In dry run, evaluated emails stay pending. When a watcher starts, it re-evaluates every pending email still in the folder against your current rules, in order, exactly like the live pipeline. Click **Restart** next to the account on the Accounts page (or restart the container). This gives you the most realistic picture of how your rules interact with each other.

4. **Review the results.** Go to the Emails page and read the notes column. Each email shows which rule matched and what action would have been taken. If something looks wrong, check the Logs page for the detailed condition trace for that email.

5. **Adjust your rules and repeat** until you are happy with the results.

6. **Disable Dry Run** in Config. From this point forward, boxwatchr will act on your emails for real.

One important thing to know: emails evaluated in dry run that are still pending and still in the watched folder are picked up by the next rescan after you turn dry run off. They're evaluated against your current rules and the actions run for real, including spam and ham training.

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

rspamd only starts using the Bayes filter after it has learned at least 200 spam and 200 ham messages.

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

## rspamd settings

The **rspamd** page lets you tune rspamd without editing files by hand.

**Status** shows whether rspamd is reachable, whether the DNS resolver answers (checked again when the page loads, at most once a minute), its uptime, how many messages it scanned and learned, the Bayes learn counts, and whether it has loaded the blocklist maps. It also shows the installed rspamd version next to the latest release on GitHub (looked up at most every 6 hours, and only while Check for Updates is on in Config). rspamd is part of the image, so updating rspamd means pulling or rebuilding a newer boxwatchr image. The Dockerfile tracks the rspamd 4.x line. There is deliberately no button that updates the rspamd binary inside a running container.

**Settings:**

- Action thresholds: reject, add header and greylist scores. Add header has to be lower than reject, greylist can't be higher than add header.
- Bayes: `min_learns` (how many messages of each class rspamd needs before Bayes counts), autolearn on or off, the autolearn spam and ham thresholds, and whether to keep spam and ham learns balanced.
- DNS blocklists: untick a list to switch it off.

**Files in local.d** lists the `.conf` and `.inc` files in `config/rspamd/local.d/` and lets you create, edit and delete your own, up to 64 KB each. The files boxwatchr writes itself (`actions.conf`, `classifier-bayes.conf`, `rbl.conf` and `multimap.conf`) can only be changed through the settings above. Custom files run with rspamd's privileges, so content with `.include`, `lua_script` or `rspamd_config` is refused; put Lua into the image instead if you really need it.

Every save writes the files to `config/rspamd/local.d/` and runs rspamd's config check against them without touching the running rspamd. If rspamd rejects the change, the previous files are put back. Saved changes take effect when rspamd restarts:

- **Test configuration** runs the config check again and shows its output.
- **Apply (restart rspamd)** runs the check and restarts rspamd if it passes.

The order in which built-in, generated and your own files are applied is described in [`config/rspamd/local.d/README.md`](config/rspamd/local.d/README.md).

If rspamd's config check fails when rspamd starts anyway (for example after you edited a file on disk), rspamd starts without any of the files in `config/rspamd/local.d/` and logs the error, so a typo can't take the whole container down.

---

## The dashboard pages

### Dashboard

The landing page shows you aggregate stats for the selected account (or all of them):
- Total emails processed
- How many have been trained as spam
- How many have been trained as ham
- Pending emails (scored but not yet fully processed)
- A histogram of spam scores across all your mail
- A table showing how many times each rule has matched

### Emails

A full list of every email that came through, newest first. You can see the sender, subject, date, spam score, which rule matched, and what happened. Click any email to see full details.

### Email detail

Shows everything about a specific email:
- The account it belongs to
- All the headers
- Attachments
- Spam score, rspamd action and the symbols that fired
- Which rule matched (if any)
- Every action that was taken (or would have been taken in dry run)
- The full action history if you've manually marked it as spam/ham
- The log entries tied to that specific email

### Rules, Presets, Lists, Blocklists, Training, rspamd

Covered in their own sections above.

### Logs

System logs, newest first. Filterable by log level, date range and account. Useful for debugging if something isn't behaving the way you expect.

### Accounts

Add, edit, enable, disable, delete and restart account watchers. See [Accounts](#accounts).

### Config

Log level, log retention, email history retention, dry run, the update check and the web password. All changes take effect immediately without restarting the container. IMAP settings live on the Accounts page.

Changing or removing the web password requires the current password. Changing it signs out every open session, including yours.

There is no "re-run setup" button. Everything the setup wizard asks for can be changed on the Accounts and Config pages.

---

## Ports reference

| Port | What it is |
|---|---|
| `8143` | boxwatchr web dashboard (set with `WEB_PORT`) |
| `11334` | rspamd web interface. Listens on 127.0.0.1 inside the container unless `RSPAMD_UI_EXPOSE=true`. |

rspamd's scanner (11333), Redis (6379) and unbound (5335) only listen on 127.0.0.1 inside the container and are never exposed.

---

## rspamd web interface

The rspamd controller has its own web interface on port 11334. This is an optional extra. You don't need it to use boxwatchr, but it lets you dig into rspamd directly if you're curious or debugging.

It's off by default. The interface can retrain Bayes and change rspamd's settings, so it only listens inside the container unless you ask for it. To use it:

1. Set `RSPAMD_UI_EXPOSE=true` in `config/.env`.
2. Publish the port. In `docker-compose.yml`, uncomment `- "127.0.0.1:11334:11334"`. That makes it reachable from the Docker host only; use an SSH tunnel or the reverse proxy to get to it from elsewhere.
3. Restart the container.

Log in with `RSPAMD_PASSWORD` if you set one. If you didn't, the generated password is in `data/rspamd-ui-password`:

```
cat data/rspamd-ui-password
```

---

## Environment variables reference

These go in `config/.env` and control container-level behavior. Everything else is configured through the web dashboard.

| Variable | Default | Description |
|---|---|---|
| `PUID` | `1000` | User ID to run as inside the container |
| `PGID` | `1000` | Group ID to run as inside the container |
| `TZ` | `UTC` | Timezone used for display. Logs are stored in UTC and converted at render time. |
| `RSPAMD_PASSWORD` | *(generated)* | Password for the rspamd web interface. If not set, generated once and stored in `data/rspamd-ui-password`. |
| `RSPAMD_UI_EXPOSE` | `false` | `true` makes the rspamd web interface listen on all interfaces instead of 127.0.0.1 |
| `WEB_PORT` | `8143` | Port the dashboard listens on inside the container |
| `SECURE_COOKIES` | `false` | `true` marks the session cookie Secure (HTTPS only) |
| `TRUST_PROXY` | `false` | `true` trusts `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` from a reverse proxy |
| `ALLOW_LOCAL_IMAP` | `false` | `true` allows loopback and link-local IMAP hosts in Test Credentials and the account forms |
| `DNS_FORWARDERS` | *(unset)* | Comma-separated IPv4 resolvers (optional `@port`) the built-in resolver forwards every query to, instead of resolving on its own |

---

## Data persistence

boxwatchr stores everything in two folders on your host:

- `config/`
  - `.env`, your environment variables.
  - `rspamd/local.d/`, rspamd config files: yours, and the ones the rspamd and Blocklists pages write (`actions.conf`, `classifier-bayes.conf`, `rbl.conf`, `multimap.conf`). See [`config/rspamd/local.d/README.md`](config/rspamd/local.d/README.md) for the order they're applied in. Incorrect rspamd configuration can affect scoring and Bayesian learning, so proceed with caution.
  - `rspamd/maps/`, the blocklist map files rspamd reads (`blocklist_domains.map`, `blocklist_senders.map`). They're rewritten from the database whenever the feeds change, and rspamd reloads them within a minute.
- `data/`
  - `boxwatchr.db`, the SQLite database: accounts, rules, presets, lists, settings, email history and logs. The `-wal` and `-shm` files next to it belong to it.
  - `redis/`, the Bayesian training data.
  - `secret.key`, the key that encrypts your stored IMAP passwords. Only readable by its owner (0600).
  - `rspamd-ui-password`, the generated rspamd web interface password (only when `RSPAMD_PASSWORD` isn't set).
  - `setup-token`, the first-run setup token. Removed once setup is done.

**Back these up.** The database has your entire email processing history. The Redis data has your Bayesian training. Losing it means rspamd starts fresh.

**Keep `secret.key` with the database.** Without it, the stored IMAP passwords can't be decrypted, and nobody can recover them. boxwatchr refuses to generate a new key while encrypted passwords are still stored, so a lost key never silently replaces the old one. See [I lost data/secret.key](#troubleshooting) below.

---

## Troubleshooting

**The dashboard won't load**

Give it a minute after first startup. rspamd and the DNS resolver take a moment to initialize. Check `docker compose logs boxwatchr -f` to follow what's happening. If you upgraded from an older version, check your port mapping (see [Upgrading from an older version](#upgrading-from-an-older-version)).

**The setup wizard says the setup token is wrong**

Copy it again from the log: `docker compose logs boxwatchr | grep "setup token"`, or from `data/setup-token`. The token stays the same until setup is complete.

**My IMAP test connection fails**

Double-check the host, port, and TLS mode. For Gmail, use `imap.gmail.com`, port `993`, SSL, and make sure you're using an **App Password** if you have 2-factor authentication enabled. Google requires this because your regular account password won't work for IMAP. For most providers, SSL on port 993 is correct.

If the error says the host points at this machine or a link-local address, see `ALLOW_LOCAL_IMAP` under [Environment variables](#environment-variables).

**Emails aren't being processed**

Check the Accounts page first. The watcher status shows whether the account is connected, and the last error if it isn't. Then check the Logs page. Something is almost certainly logged there. Common issues:

- Dry Run is on (this is expected behavior, not a bug)
- The account is new. Mail that was already in the folder is recorded as a baseline and left alone. Only new mail is processed.
- No rules are matching. Check the Emails page. If the email shows up there, boxwatchr saw it. If no rule matched, the matched rule column will be empty.
- The login was rejected (`auth_failed`). Fix the password on the Accounts page; saving restarts the watcher.

**I moved emails from another folder and some were not processed**

When using IMAP IDLE, boxwatchr detects new messages when the server sends a notification. If you move a batch of emails at once, the notification can fire before all of them have landed in the folder. Messages that arrive after the check completes will be caught by the periodic rescan, which runs every 5 minutes and reconciles the folder against the database.

**A rule isn't matching what I expect**

Use the **Run Rule** button on the rule to test it against your existing mail. If you need to see condition-level evaluation detail, set the log level to DEBUG in Config and check the Logs page for the email in question.

**The spam score is always 0.0**

This usually means rspamd isn't running or the DNS resolver isn't working. Check `docker compose logs boxwatchr` for health check failures. rspamd needs working DNS to query blocklists, which is why boxwatchr includes its own internal resolver.

**cannot resolve maps.rspamd.com, or spam scores stay low**

Lines like `rspamd_map_dns_callback: cannot resolve maps.rspamd.com: query timed out` (or the same for `sa-update.surbl.org`), or boxwatchr's `DNS through unbound failed` warning at startup, mean the built-in resolver can't reach the root DNS servers. Usually the host or the network blocks or intercepts outbound port 53. rspamd then scores without its DNS blocklists and maps, so scores stay low. The rspamd page shows `DNS resolver: failing`.

Set `DNS_FORWARDERS` in `config/.env` to a resolver this container can reach, such as your router or AdGuard / Pi-hole, and restart the container:

```
DNS_FORWARDERS=192.168.1.1
```

Public resolvers like `1.1.1.1` work for rspamd's maps, but Spamhaus and SURBL refuse queries that come through them, so those DNSBL results will be missing. The best setup is a local recursive resolver (unbound on your router, or Pi-hole / AdGuard with unbound behind it) as the forwarder, or allowing outbound DNS so the built-in one can recurse on its own.

**The container is unhealthy or keeps restarting**

The healthcheck tests Redis, the rspamd controller, the dashboard on port 8143 and the DNS resolver. If you changed `WEB_PORT`, change the port in the healthcheck line of `docker-compose.yml` too, or the container stays unhealthy although everything works.

boxwatchr exits with code 1 when something it depends on is broken: unbound, Redis or rspamd not up within 90 seconds of starting, those services failing 10 health checks in a row (one a minute), the database failing to initialize, or 20 database writes failing in a row (full disk, wrong permissions on `data/`). supervisord inside the container then starts it again. If boxwatchr (or rspamd, Redis or unbound) keeps dying right after starting, supervisord gives up and stops the whole container, and Docker's restart policy (`unless-stopped`) starts it fresh. Look for lines with `Fatal:` and `could not be kept running` in `docker compose logs boxwatchr`.

If the log says `/app/data is not writable`, fix the ownership of your `data/` folder or set `PUID` and `PGID` to match it.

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

With no password set, the dashboard is accessible without logging in. Set a new one on the Config page.

**I lost data/secret.key**

Restore it from your backup if you can. Without it, the stored IMAP passwords can't be decrypted and the watchers stop with `encryption key missing`. boxwatchr won't create a new key while encrypted passwords are stored, and it can't save new ones without a key, so the old ones have to go first. Either delete the accounts on the Accounts page and add them again (that also deletes their rules, lists and email history), or keep everything and clear just the stored passwords. With the container stopped:

```
sqlite3 data/boxwatchr.db "UPDATE accounts SET password = ''"
```

Then start the container and enter each account's password again on the Accounts page. A new key is created when the first one is saved.

---

## A note on email security

boxwatchr stores your IMAP passwords encrypted in the database (Fernet, from the `cryptography` library). The key is a random key in `data/secret.key`, readable only by the user boxwatchr runs as, so anyone with full access to your server could still recover the passwords. Use this on a server you control and trust.

The web password is stored as a PBKDF2-SHA256 hash with 600,000 iterations. Hashes from older versions are upgraded the next time you log in. Sessions last 12 hours, and changing the password signs out every open session. Five failed logins from one IP lock it out for a minute.

Other things worth knowing:

- A fresh install can only be set up with the one-time setup token from the container log, so nobody else on your network can claim it first.
- The rspamd controller (which can retrain Bayes and change settings) only listens inside the container unless you set `RSPAMD_UI_EXPOSE=true`.
- The dashboard sends a strict Content-Security-Policy and the usual security headers. Bootstrap and the icons are bundled in the image; no page loads anything from a CDN.
- The update check asks the GitHub Releases API of this fork (`RiDDiX/boxwatchr`) for the latest version, at most once an hour, in the background. It never holds up a page, and you can turn it off in Config.
- Outbound connections: your IMAP servers, DNS lookups by the internal resolver (rspamd's DNS blocklists), the blocklist feeds you have enabled, and, while Check for Updates is on, the boxwatchr and rspamd release lookups on GitHub.

The rspamd HTTP connection is intentionally plain HTTP on localhost. There's no need for TLS when both services are on the same machine.

### Reverse proxy

Running boxwatchr behind a reverse proxy is strongly recommended if your dashboard is reachable from outside your home network. A reverse proxy lets you:

- Serve the dashboard over HTTPS with a real certificate (e.g. `https://boxwatchr.example.com`)
- Use your own domain instead of a raw IP address and port
- Add HTTP basic authentication at the proxy level as an extra layer on top of (or instead of) the built-in web password

Set `TRUST_PROXY=true` so boxwatchr sees the real client IP, and `SECURE_COOKIES=true` once the dashboard is only served over HTTPS.

Popular options include Nginx Proxy Manager, Caddy, Traefik, and nginx. For nginx and Apache, example configurations are included in the `reverse-proxy/` directory of this repository. They cover SSL, OCSP stapling, security headers, IP-based access control, optional basic auth, and sub-path proxying for the rspamd web interface at `/rspamd-ui/` (which needs `RSPAMD_UI_EXPOSE=true` and is limited to private networks in the examples). Don't proxy `/rspamd` or `/rspamd/` to rspamd: those paths belong to boxwatchr's own rspamd settings page.

One note on authentication: if you use a reverse proxy project that supports single sign-on (SSO) or identity-aware proxy features, passing those authentication headers through to boxwatchr has not been tested. The built-in web password is the supported authentication method.
