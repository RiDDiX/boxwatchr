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

# The official Codex and Claude Code command-line tools for the LLM step,
# signed in to your own ChatGPT or Claude subscription. Each adds a few
# hundred MB, so they are opt-in:
#   docker build --build-arg LLM_CLIS="codex claude" .
ARG LLM_CLIS=""
# The sha256 values must be updated together with CODEX_VERSION and CLAUDE_VERSION.
ARG CODEX_VERSION=0.179.0
ARG CODEX_SHA256_AMD64=8b465d21c85547983e2b4c789f5c05075b746fcff7cd67455b65481c78c93e74
ARG CODEX_SHA256_ARM64=822d7addc8c196cb61a6e34a6f5f95bbd8a60932c348784e70d6535582097a04
ARG CLAUDE_VERSION=2.1.353
ARG CLAUDE_SHA256_AMD64=6c8bbf41f69362e84ab62bfc261cd6d191de8c8c004fe4c4a93774e4c08df399
ARG CLAUDE_SHA256_ARM64=c0a351036fc325af165946ea617f801764388bfa24adf211f778fcbcefb5b75c
RUN set -e; \
    case "$(dpkg --print-architecture)" in \
        amd64) codex_arch=x86_64; claude_arch=x64; codex_sum=$CODEX_SHA256_AMD64; claude_sum=$CLAUDE_SHA256_AMD64 ;; \
        arm64) codex_arch=aarch64; claude_arch=arm64; codex_sum=$CODEX_SHA256_ARM64; claude_sum=$CLAUDE_SHA256_ARM64 ;; \
        *) if [ -n "$LLM_CLIS" ]; then echo "ERROR: LLM_CLIS needs amd64 or arm64, not $(dpkg --print-architecture)." >&2; exit 1; fi ;; \
    esac; \
    for tool in $LLM_CLIS; do \
        case "$tool" in \
            codex) \
                curl -fsSL "https://github.com/openai/codex/releases/download/rust-v${CODEX_VERSION}/codex-${codex_arch}-unknown-linux-musl.tar.gz" -o /tmp/codex.tar.gz; \
                echo "$codex_sum  /tmp/codex.tar.gz" | sha256sum -c -; \
                tar -xzOf /tmp/codex.tar.gz "codex-${codex_arch}-unknown-linux-musl" > /usr/local/bin/codex; \
                rm /tmp/codex.tar.gz ;; \
            claude) \
                curl -fsSL "https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/linux-${claude_arch}/claude" -o /tmp/claude; \
                echo "$claude_sum  /tmp/claude" | sha256sum -c -; \
                mv /tmp/claude /usr/local/bin/claude ;; \
            *) echo "ERROR: LLM_CLIS takes codex and claude, got '$tool'." >&2; exit 1 ;; \
        esac; \
        chmod 0755 "/usr/local/bin/$tool"; \
    done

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
