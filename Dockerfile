FROM debian:trixie-slim

# Install system dependencies, the rspamd repository, rspamd itself,
# Python, pip, and supervisord all in one layer to keep the image small.
# We clean up the apt cache at the end to reduce image size.
ENV DEBIAN_FRONTEND=noninteractive

# Fingerprint of the rspamd packages signing key. docs.rspamd.com/downloads
# does not publish it; this value was read from
# https://rspamd.com/apt-stable/gpg.key and matches keyserver.ubuntu.com
# ("Vsevolod Stakhov (Rspamd packages key)").
ARG RSPAMD_FINGERPRINT=3FA347D5E599BE4595CA2576FFA232EDBF21E25E

# Tracks the rspamd 4.x line. The exact version is written to /app/RSPAMD_VERSION.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gpg \
    libzbar0t64 \
    openssl \
    python3 \
    python3-pip \
    redis-server \
    supervisor \
    tzdata \
    unbound \
    && mkdir -p /etc/apt/keyrings /app \
    && curl -fsSL https://rspamd.com/apt-stable/gpg.key -o /tmp/rspamd.key \
    && keys=$(gpg --show-keys --with-colons /tmp/rspamd.key | awk -F: '$1 == "pub" { getline; print ($1 == "fpr") ? $10 : "?" }') \
    && if [ "$keys" != "${RSPAMD_FINGERPRINT}" ]; then \
           echo "ERROR: rspamd key file must hold exactly one key with fingerprint ${RSPAMD_FINGERPRINT}, got: $keys" >&2; exit 1; \
       fi \
    && gpg --dearmor < /tmp/rspamd.key > /etc/apt/keyrings/rspamd.gpg \
    && rm -rf /tmp/rspamd.key /root/.gnupg \
    && echo "deb [signed-by=/etc/apt/keyrings/rspamd.gpg] https://rspamd.com/apt-stable/ trixie main" > /etc/apt/sources.list.d/rspamd.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends 'rspamd=4.*' \
    && dpkg-query -W -f='${Version}' rspamd > /app/RSPAMD_VERSION \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# OCR for image-only mails adds about 40 MB, so it is opt-in:
#   docker build --build-arg WITH_OCR=true .
ARG WITH_OCR=false
RUN if [ "$WITH_OCR" = "true" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng tesseract-ocr-deu \
        && apt-get clean \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# Copy the supervisord config into the location supervisord expects.
COPY docker/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# Copy the unbound config.
COPY docker/unbound.conf /etc/unbound/unbound.conf

# Copy the startup script and the supervisord event listener.
COPY docker/docker-entrypoint.sh /docker-entrypoint.sh
COPY docker/supervisord-fatal-listener.sh /usr/local/bin/supervisord-fatal-listener.sh
RUN chmod +x /docker-entrypoint.sh /usr/local/bin/supervisord-fatal-listener.sh \
    && touch /etc/unbound/forward.conf

# Baked rspamd local.d overrides: disable unused workers and modules.
# The entrypoint rebuilds /etc/rspamd/local.d from these on every rspamd start
# and applies the files from /app/config/rspamd/local.d/ on top.
COPY docker/rspamd/ /usr/share/boxwatchr/rspamd-local.d/

# Set the working directory for the application.
WORKDIR /app

# Copy requirements first so Docker can cache the pip install layer.
# This means pip only re-runs when requirements.txt actually changes.
COPY requirements.txt .

# Install Python dependencies.
RUN pip install --break-system-packages --no-cache-dir -r requirements.txt --root-user-action=ignore

# Copy the rest of the application code.
COPY boxwatchr/ ./boxwatchr/
COPY main.py .
COPY VERSION .

# Settings and data are NOT copied into the image. Mount /app/config and
# /app/data as volumes so they survive upgrades.

ARG WEB_PORT=8143
ENV WEB_PORT=${WEB_PORT}

# HTTPS dashboard. The HTTPS rspamd web UI (11334) listens on 127.0.0.1
# inside the container unless RSPAMD_UI_EXPOSE=true is set.
EXPOSE ${WEB_PORT}

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD redis-cli ping | grep -q PONG \
        && curl --noproxy '*' --cacert /app/data/rspamd-tls/cert.pem -sf https://127.0.0.1:11334/ping > /dev/null \
        && python3 -c "from boxwatchr.health import service_check; raise SystemExit(bool(service_check()))"

# Run the startup script which prepares users and directories and launches supervisord.
CMD ["/docker-entrypoint.sh"]
