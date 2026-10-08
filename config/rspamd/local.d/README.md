# rspamd local.d overrides

Place `.conf` and `.inc` files here to customize rspamd. Every time rspamd starts, `/etc/rspamd/local.d` inside the container is rebuilt in this order, and later files replace earlier ones with the same name:

1. Built-in defaults from the image (`actions.conf`, `logging.inc`, `replies.conf`, the disabled modules and workers).
2. Generated files you may override: `greylist.conf` (greylisting off) and `classifier-bayes.conf` (Bayes in Redis with autolearn).
3. Your `*.conf` and `*.inc` files from this folder. Other file types are ignored.
4. Generated files that always win: `worker-controller.inc`, `redis.conf` and `options.inc`. Copies of these placed here are ignored.

boxwatchr itself also writes files here: `actions.conf`, `classifier-bayes.conf` and `rbl.conf` from the settings on the rspamd page, `antivirus.conf` and `external_services.conf` from the scanners on that page (only once a scanner is enabled, or when the file already carries the `# Managed by boxwatchr` header), and `multimap.conf` for the blocklist feeds. A copy of `antivirus.conf`, `external_services.conf` or `multimap.conf` without that header is yours and is left alone; the other managed files are replaced on save and your version is kept as `<name>.bak`. Map files referenced from `multimap.conf` live in `../maps/` and are reloaded by rspamd within a minute of being changed. When `multimap.conf` is created for the first time, boxwatchr restarts rspamd once so it is loaded; later changes to it wait for Apply on the rspamd page. If one of the settings files is missing when boxwatchr starts and settings were saved before, it is written again and rspamd is restarted.

rspamd resolves names through unbound, which does not know Docker service names. So when rspamd starts, host names in the `servers = "host:port"` lines of `antivirus.conf` and `external_services.conf` are replaced with the IPv4 address Docker's resolver returns for them at that moment (the original value is kept as a comment at the end of the line). This happens in the copy rspamd loads, not in the files here. A scanner container that comes back with a new address needs an rspamd restart.

Changes to files in this folder take effect when rspamd restarts (boxwatchr restarts it after changing its own files, or restart the container). If rspamd's config check fails with your files in place, rspamd starts without any of the files from this folder and logs the error, so a typo cannot take the whole container down.

The rspamd web interface password is set with `RSPAMD_PASSWORD`, and the interface only listens on 127.0.0.1 inside the container unless `RSPAMD_UI_EXPOSE=true` is set.
