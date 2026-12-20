#!/bin/sh
set -e

USER_LOCAL_D=/app/config/rspamd/local.d

check_scanner_transports() {
    for module in antivirus external_services; do
        # Check the effective UCL so a saved legacy file cannot send mail in cleartext.
        if dump=$(rspamadm --var=LOCAL_CONFDIR="${1%/local.d}" configdump -j "$module" 2>/dev/null) &&
            printf '%s' "$dump" | python3 -c 'import json, sys; from boxwatchr.rspamd_admin import scanner_transport_error; sys.exit(scanner_transport_error(json.load(sys.stdin)))'; then
            continue
        fi
        echo "ERROR: $module needs verified TLS or a supported Unix socket. Check $USER_LOCAL_D/$module.conf." >&2
        if [ "$1" != /etc/rspamd/local.d ]; then
            return 1
        fi
        printf 'enabled = false;\n' > "$1/$module.conf"
    done
}

# Fill an rspamd local.d directory. Order matters, later files win:
#   1. baked defaults from the image
#   2. generated files the user may override (greylist.conf, classifier-bayes.conf)
#   3. *.conf and *.inc from /app/config/rspamd/local.d (only when $2 is "user")
#   4. settings that must win (TLS worker listeners, redis.conf, options.inc)
build_rspamd_local_d() {
    dir=$1
    rm -rf "$dir"
    mkdir -p "$dir"
    cp /usr/share/boxwatchr/rspamd-local.d/* "$dir"/

    cat > "$dir/greylist.conf" << 'EOF'
enabled = false;
EOF

    cat > "$dir/classifier-bayes.conf" << 'EOF'
backend = "redis";
new_schema = true;
min_tokens = 11;
min_learns = 200;
EOF
    if [ "$2" = "user" ] && [ "$(cat /app/data/.rspamd-install 2>/dev/null)" = "legacy" ]; then
        cat >> "$dir/classifier-bayes.conf" << 'EOF'
autolearn {
    spam_threshold = 6.0;
    ham_threshold = -0.5;
    check_balance = true;
    min_balance = 0.9;
}
EOF
    else
        printf 'autolearn = false;\n' >> "$dir/classifier-bayes.conf"
    fi

    if [ "$2" = "user" ]; then
        for f in "$USER_LOCAL_D"/*.conf "$USER_LOCAL_D"/*.inc; do
            if [ -f "$f" ]; then
                cp "$f" "$dir"/
            fi
        done
    fi
    # Rspamd 4's no_stat request flag only suppresses scan counters. Keep
    # classification available and deny learning in the classifier instead.
    bayes="$dir/classifier-bayes.conf"
    if ! grep -Eq '(^|[;[:space:]])learn_condition[[:space:]]*=' "$bayes"; then
        cat >> "$bayes" << 'EOF'

learn_condition = "return require('lua_bayes_learn').can_learn";
EOF
    fi
    cat >> "$bayes" << 'EOF'

learn_condition = "return function(task) return not task:get_request_header('Boxwatchr-Scan-Only') end";
EOF
    cp /usr/share/boxwatchr/rspamd-local.d/worker-*.inc "$dir"/

    case "$RSPAMD_UI_EXPOSE" in
        true|TRUE|True|1|yes) bind="*:11334" ;;
        *) bind="127.0.0.1:11334" ;;
    esac
    hash=$(rspamadm pw -q -p "$RSPAMD_PASSWORD")

    cat > "$dir/worker-controller.inc" << EOF
# This file is generated automatically on every rspamd start.
# Do not edit it manually. Set RSPAMD_PASSWORD and RSPAMD_UI_EXPOSE in the .env file instead.
password = "$hash";
enable_password = "$hash";
bind_socket = "$bind ssl";
ssl_cert = "/run/boxwatchr/rspamd-cert.pem";
ssl_key = "/run/boxwatchr/rspamd-key.pem";
secure_ip = [];
allow_file_and_shm_inputs = false;
EOF

    cat > "$dir/redis.conf" << 'EOF'
servers = "127.0.0.1";
EOF

    cat > "$dir/options.inc" << 'EOF'
dns {
    nameserver = ["127.0.0.1:5335"];
}
map_watch_interval = 60s;
EOF

    check_scanner_transports "$dir"
}

# supervisord starts rspamd through here so every (re)start picks up the
# current files in /app/config/rspamd/local.d.
if [ "$1" = "rspamd" ]; then
    rm -f /run/boxwatchr/rspamd-state.json
    build_rspamd_local_d /etc/rspamd/local.d user
    fallback=false
    if ! out=$(rspamadm configtest 2>&1); then
        echo "$out" >&2
        echo "ERROR: rspamd config check failed with the files from $USER_LOCAL_D. Starting rspamd without them until the file is fixed." >&2
        build_rspamd_local_d /etc/rspamd/local.d
        fallback=true
    fi
    python3 -c 'import sys; from boxwatchr.rspamd_admin import prepare_runtime; prepare_runtime(sys.argv[1] == "true")' "$fallback"
    exec /usr/bin/rspamd -f -u _rspamd -g _rspamd
fi

# Checks the files in /app/config/rspamd/local.d against a scratch copy of
# the config, so the app can test its changes before restarting rspamd.
if [ "$1" = "rspamd-configtest" ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' TERM INT
    build_rspamd_local_d "$tmp/local.d" user
    status=0
    rspamadm --var=LOCAL_CONFDIR="$tmp" configtest || status=$?
    exit "$status"
fi

if [ "$1" = "local-certificate" ]; then
    dir=$2
    mkdir -p "$dir"
    if [ ! -e "$dir/cert.pem" ] && [ ! -e "$dir/key.pem" ]; then
        umask 077
        tmp=$(mktemp -d "$dir/.tls.XXXXXX")
        trap 'rm -rf "$tmp"' EXIT
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
            -days 365 -subj '/CN=localhost' \
            -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1' \
            -addext 'basicConstraints=critical,CA:FALSE' \
            -addext 'extendedKeyUsage=serverAuth' \
            -keyout "$tmp/key.pem" -out "$tmp/cert.pem"
        chmod 0644 "$tmp/cert.pem"
        mv "$tmp/key.pem" "$tmp/cert.pem" "$dir/"
    fi
    if [ ! -s "$dir/key.pem" ] || [ ! -s "$dir/cert.pem" ]; then
        echo "ERROR: Missing local TLS certificate or key in $dir." >&2
        exit 1
    fi
    exit 0
fi

PUID=${PUID:-1000}
PGID=${PGID:-1000}
export PUID PGID

case "$PUID" in
    ''|*[!0-9]*) echo "ERROR: PUID must be a number, got '$PUID'."; exit 1 ;;
esac
case "$PGID" in
    ''|*[!0-9]*) echo "ERROR: PGID must be a number, got '$PGID'."; exit 1 ;;
esac

if [ -n "$TIMEZONE" ] && [ -z "$TZ" ]; then
    export TZ="$TIMEZONE"
fi

# Everything below runs as root and changes owners and modes, so none of
# these may point somewhere else.
for path in /app/config/rspamd /app/config/rspamd/local.d /app/config/rspamd/maps \
            /app/data/redis /app/data/rspamd-ui-password /app/data/.rspamd-install \
            /app/data/codex /app/data/claude; do
    if [ -L "$path" ]; then
        echo "ERROR: $path is a symbolic link. Replace it with a real directory or file."
        exit 1
    fi
done

mkdir -p /app/data/redis /app/config/rspamd/local.d /app/config/rspamd/maps
# Sign-ins of the LLM command-line tools (build arg LLM_CLIS), owned by PUID below.
for tool in codex claude; do
    if command -v "$tool" > /dev/null; then
        install -d -m 0700 "/app/data/$tool"
    fi
done

rm -f /app/data/.preflight
if ! touch /app/data/.preflight 2>/dev/null; then
    echo "ERROR: /app/data is not writable. Check that the data volume is mounted with correct permissions."
    exit 1
fi
rm -f /app/data/.preflight

if [ ! -e /app/data/.rspamd-install ]; then
    defaults=supervised
    if [ -e /app/data/boxwatchr.db ] || [ -e /app/data/redis/dump.rdb ]; then
        defaults=legacy
    fi
    install_tmp=$(mktemp /app/data/.rspamd-install.XXXXXX)
    printf '%s\n' "$defaults" > "$install_tmp"
    chmod 0644 "$install_tmp"
    mv -f "$install_tmp" /app/data/.rspamd-install
fi

group=$(getent group "$PGID" | cut -d: -f1)
if [ -z "$group" ]; then
    if ! groupadd -g "$PGID" boxwatchr; then
        echo "ERROR: could not create a group with PGID $PGID."
        exit 1
    fi
    group=boxwatchr
fi

user=$(getent passwd "$PUID" | cut -d: -f1)
if [ -z "$user" ]; then
    if ! useradd -u "$PUID" -g "$PGID" -M -s /usr/sbin/nologin boxwatchr; then
        echo "ERROR: could not create a user with PUID $PUID."
        exit 1
    fi
    user=boxwatchr
else
    echo "INFO: PUID $PUID already exists as user '$user', running boxwatchr as that user."
    # The supervisor socket is group-owned by PGID, so the user needs that group.
    if ! id -G "$user" | tr ' ' '\n' | grep -qx "$PGID"; then
        if ! usermod -a -G "$group" "$user"; then
            echo "ERROR: could not add user '$user' to group '$group' (PGID $PGID)."
            exit 1
        fi
    fi
fi

# Give PUID:PGID whatever it does not own yet. Symbolic links are skipped,
# never followed. Redis data belongs to the redis user, not PUID.
find /app/config \( ! -user "$PUID" -o ! -group "$PGID" \) ! -type l -exec chown -h "$PUID:$PGID" {} +
find /app/data -path /app/data/redis -prune -o \( ! -user "$PUID" -o ! -group "$PGID" \) ! -type l \
    -exec chown -h "$PUID:$PGID" {} +
# rspamd runs as _rspamd and reads the map files, redis needs to reach /app/data/redis.
chmod o+x /app/config /app/config/rspamd /app/data
chmod 0755 /app/config/rspamd/maps
if [ "$(stat -c %U /app/data/redis)" != "redis" ]; then
    chown -R -h redis:redis /app/data/redis
fi

if [ -z "$WEB_TLS_CERT" ] && [ -z "$WEB_TLS_KEY" ]; then
    runuser -u "$user" -- "$0" local-certificate /app/data/web-tls
    echo "INFO: dashboard TLS certificate: /app/data/web-tls/cert.pem"
    runuser -u "$user" -- openssl x509 -in /app/data/web-tls/cert.pem -noout -fingerprint -sha256
elif [ -z "$WEB_TLS_CERT" ] || [ -z "$WEB_TLS_KEY" ]; then
    echo "ERROR: Set WEB_TLS_CERT and WEB_TLS_KEY together." >&2
    exit 1
fi

runuser -u "$user" -- "$0" local-certificate /app/data/rspamd-tls
install -d -m 0755 /run/boxwatchr
runuser -u "$user" -- cat /app/data/rspamd-tls/cert.pem > /run/boxwatchr/rspamd-cert.pem
(umask 077; runuser -u "$user" -- cat /app/data/rspamd-tls/key.pem > /run/boxwatchr/rspamd-key.pem)
chgrp _rspamd /run/boxwatchr/rspamd-key.pem
chmod 0640 /run/boxwatchr/rspamd-key.pem

# A backup restore cannot write /app/data/redis, so it leaves the redis dump
# in /app/data/restore. Swap it in before redis starts. The staging directory
# is written by PUID, so links are refused rather than followed as root.
restore_rdb=/app/data/restore/dump.rdb
if [ -e "$restore_rdb" ] || [ -L "$restore_rdb" ]; then
    if [ -L /app/data/restore ] || [ -L "$restore_rdb" ] || [ ! -f "$restore_rdb" ]; then
        echo "WARNING: $restore_rdb is not a regular file, the redis data was not restored."
    else
        if [ -e /app/data/redis/dump.rdb ]; then
            mv -f /app/data/redis/dump.rdb /app/data/redis/dump.rdb.pre-restore
        fi
        mv -f "$restore_rdb" /app/data/redis/dump.rdb
        chown -h redis:redis /app/data/redis/dump.rdb
        rm -rf /app/data/restore
        echo "INFO: restored the redis data from a backup, the previous dump (if any) is /app/data/redis/dump.rdb.pre-restore."
    fi
fi

# unbound resolves recursively unless DNS_FORWARDERS lists resolvers to
# forward every query to (comma-separated, IP or IP@port). For hosts that
# block or intercept outbound DNS.
forward_conf=/etc/unbound/forward.conf
: > "$forward_conf"

write_forward_zone() {
    # Docker's resolver lives on 127.0.0.11, which unbound refuses to query by default.
    case "$1" in
        *"forward-addr: 127."*) printf 'server:\n    do-not-query-localhost: no\n' > "$forward_conf" ;;
    esac
    printf 'forward-zone:\n    name: "."\n    forward-first: no\n%s' "$1" >> "$forward_conf"
}

root_dns_reachable() {
    # One A query straight at three root servers, 3 s each.
    python3 - <<'PY'
import sys
sys.path.insert(0, "/app")
from boxwatchr.netcheck import dns_works
ok = any(dns_works(name="a.root-servers.net", server=(ip, 53), timeout=3, attempts=1)
         for ip in ("198.41.0.4", "199.9.14.201", "192.33.4.12"))
sys.exit(0 if ok else 1)
PY
}
if [ -n "$DNS_FORWARDERS" ]; then
    addrs=""
    set -f
    for addr in $(printf '%s' "$DNS_FORWARDERS" | tr ',' ' '); do
        case "$addr" in
            *[!0-9.@]*|@*|*@)
                echo "ERROR: DNS_FORWARDERS entry '$addr' is not an IPv4 address (IP or IP@port)."
                exit 1 ;;
        esac
        addrs="$addrs    forward-addr: $addr
"
    done
    set +f
    if [ -n "$addrs" ]; then
        write_forward_zone "$addrs"
        echo "INFO: unbound forwards all DNS queries to $DNS_FORWARDERS."
    fi
elif ! root_dns_reachable; then
    # Hosts that block or intercept outbound DNS: without a forwarder the
    # recursive lookups time out and rspamd loses its maps and DNSBLs. Fall
    # back to the resolvers the container got from Docker (the host's).
    addrs=""
    for addr in $(awk '/^nameserver[ \t]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {print $2}' /etc/resolv.conf); do
        addrs="$addrs    forward-addr: $addr
"
    done
    if [ -n "$addrs" ]; then
        write_forward_zone "$addrs"
        echo "INFO: root DNS servers are not reachable, unbound forwards to $(awk '/^nameserver/ {printf "%s ", $2}' /etc/resolv.conf)from /etc/resolv.conf. Set DNS_FORWARDERS to choose the resolver."
    else
        echo "WARNING: root DNS servers are not reachable and /etc/resolv.conf has no IPv4 resolver. Set DNS_FORWARDERS."
    fi
fi

RSPAMD_PASSWORD_FILE=/app/data/rspamd-ui-password
if [ -z "$RSPAMD_PASSWORD" ]; then
    if [ -s "$RSPAMD_PASSWORD_FILE" ]; then
        RSPAMD_PASSWORD=$(cat "$RSPAMD_PASSWORD_FILE")
    else
        RSPAMD_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)
        # mktemp creates the file 0600; mv replaces whatever is at the target.
        pwtmp=$(mktemp /app/data/.rspamd-ui-password.XXXXXX)
        printf '%s\n' "$RSPAMD_PASSWORD" > "$pwtmp"
        mv -f "$pwtmp" "$RSPAMD_PASSWORD_FILE"
    fi
    chown -h "$PUID:$PGID" "$RSPAMD_PASSWORD_FILE"
    chmod 0600 "$RSPAMD_PASSWORD_FILE"
    echo "INFO: RSPAMD_PASSWORD not set. The rspamd web interface password is in $RSPAMD_PASSWORD_FILE."
fi
export RSPAMD_PASSWORD

if [ ! -e /var/lib/rspamd/stats.ucl ]; then
    touch /var/lib/rspamd/stats.ucl
    chown _rspamd:_rspamd /var/lib/rspamd/stats.ucl
fi

# Socket directory for supervisord, readable by PGID so the app can restart rspamd.
mkdir -p /run/supervisor
chown "root:$PGID" /run/supervisor
chmod 0750 /run/supervisor

SUPERVISOR_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)
export SUPERVISOR_PASSWORD

# Not exec'd: supervisord exits 0 after the fatal listener stops it, so the
# exit code is decided here. Signals are passed on to supervisord.
rm -f /run/supervisor/fatal
/usr/bin/supervisord -c /etc/supervisor/conf.d/supervisord.conf &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null' TERM INT
rc=0
while :; do
    wait "$pid" && rc=0 || rc=$?
    # wait returns early when a trapped signal arrives.
    kill -0 "$pid" 2>/dev/null || break
done
if [ -f /run/supervisor/fatal ]; then
    exit 1
fi
exit "$rc"
