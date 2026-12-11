# rspamd local.d overrides

Place `.conf` and `.inc` files here to customize rspamd. Every time rspamd starts, `/etc/rspamd/local.d` inside the container is rebuilt in this order, and later files replace earlier ones with the same name:

1. Built-in defaults from the image (`actions.conf`, `logging.inc`, `replies.conf`, the disabled modules and workers).
2. Generated files you may override: `greylist.conf` (greylisting off) and `classifier-bayes.conf` (Bayes in Redis, with supervised training by default on new installations).
3. Your `*.conf` and `*.inc` files from this folder. Other file types are ignored.
4. Worker listener overrides, `redis.conf` and `options.inc` always win. Copies of these placed here are ignored.

boxwatchr writes `actions.conf`, `classifier-bayes.conf` and `rbl.conf` from the rspamd settings, `antivirus.conf` and `external_services.conf` when a scanner is in use, and `multimap.conf` for the blocklist feeds. A copy of `rbl.conf`, `antivirus.conf`, `external_services.conf` or `multimap.conf` without the `# Managed by boxwatchr` header is yours and is left alone. Saving settings backs up the other managed files as `<name>.bak` before replacing them. Map files referenced from `multimap.conf` live in `../maps/`. If one of the settings files is missing when boxwatchr starts and settings were saved before, it is written again and rspamd is restarted.

The rspamd page can enable the public Spamhaus DBL for eligible installations. It reuses the built-in `DBL` rule and verifies access through the scanner's DNS resolver on start. To use a DQS subscription, configure the existing `DBL` rule in a hand-written `rbl.conf` with the subscription DNS zone. This keeps one rule for the dataset.

ClamAV and olefy use Unix sockets. Network scanners require verified TLS. If a scanner file configures plaintext traffic, that module is disabled in the active configuration until its transport is fixed.

Changes to files in this folder take effect when rspamd restarts (boxwatchr restarts it after changing its own files, or restart the container). If rspamd's config check fails with your files in place, rspamd starts without any of the files from this folder and logs the error, so a typo cannot take the whole container down.

The rspamd web interface password is set with `RSPAMD_PASSWORD`, and the HTTPS interface only listens on 127.0.0.1 inside the container unless `RSPAMD_UI_EXPOSE=true` is set.
