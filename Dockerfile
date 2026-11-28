# syntax=docker/dockerfile:1

# Pull official multi-arch secret scanner binaries cleanly
FROM trufflesecurity/trufflehog:latest AS trufflehog
FROM zricethezav/gitleaks:latest AS gitleaks

FROM python:3.12-slim-bookworm

ARG DEBIAN_FRONTEND=noninteractive
ARG UID=1000
ARG GID=1000

# Core passive OSINT, DNS/WHOIS, metadata inspection/stripping, and Git tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dnsutils \
    git \
    jq \
    libimage-exiftool-perl \
    mat2 \
    ripgrep \
    whois \
    && rm -rf /var/lib/apt/lists/*

# Copy secret scanner binaries from official upstream images
COPY --from=trufflehog /usr/bin/trufflehog /usr/local/bin/trufflehog
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks

# Install Python OSINT CLIs in isolated pipx environments to prevent dependency conflicts
ENV PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN pip install --no-cache-dir pipx \
    && pipx install sherlock-project \
    && pipx install maigret \
    && pipx install holehe \
    && pipx install ignorant \
    && pipx install ghunt \
    && pipx install git-filter-repo \
    && chmod -R a+rX /opt/pipx

# Small helper to verify every installed tool inside the container
RUN printf '%s\n' \
    '#!/usr/bin/env bash' \
    'set -euo pipefail' \
    'echo "=== OSINT Container Toolchain ==="' \
    'for cmd in git dig whois curl jq rg exiftool mat2 trufflehog gitleaks sherlock maigret holehe ignorant ghunt git-filter-repo; do' \
    '  if command -v "$cmd" >/dev/null 2>&1; then' \
    '    printf "  [OK] %-16s %s\n" "$cmd" "$(command -v "$cmd")"' \
    '  else' \
    '    printf "  [MISSING] %s\n" "$cmd"' \
    '  fi' \
    'done' \
    > /usr/local/bin/osint-tools \
    && chmod +x /usr/local/bin/osint-tools

# Non-root user matching typical host UID/GID so discovery/ outputs stay host-owned
RUN groupadd -g "${GID}" osint \
    && useradd -m -u "${UID}" -g "${GID}" -s /bin/bash osint \
    && mkdir -p /workspace/PII /workspace/discovery /workspace/private /workspace/scripts \
    && chown -R osint:osint /workspace

USER osint
WORKDIR /workspace

CMD ["sleep", "infinity"]
