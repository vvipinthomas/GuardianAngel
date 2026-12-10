# GuardianAngel — self-hosted image with the scanners the crew uses.
# Pin scanner versions (and update them on a schedule — outdated scanners miss new rules).
FROM node:25-bookworm-slim

ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=8.21.2
ARG OSV_SCANNER_VERSION=1.9.2
ARG SEMGREP_VERSION=1.189.0

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates curl python3 python3-venv tini \
    && python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && ARCH=$(dpkg --print-architecture) && case "$ARCH" in amd64) T=64bit; G=x64; O=amd64;; arm64) T=ARM64; G=arm64; O=arm64;; esac \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${T}.tar.gz" | tar -xz -C /usr/local/bin trivy \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${G}.tar.gz" | tar -xz -C /usr/local/bin gitleaks \
    && curl -fsSL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${O}" && chmod +x /usr/local/bin/osv-scanner \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY public ./public
COPY scripts ./scripts

RUN useradd -r -u 10001 -m -d /home/ga ga && mkdir -p /data /keyring && chown ga:ga /data /keyring && chmod 700 /keyring
USER ga
ENV NODE_ENV=production GA_DATA_DIR=/data GA_KEYRING_DIR=/keyring PORT=4000 SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:4000/health',{headers:{host:'localhost:4000'}}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "--disable-warning=ExperimentalWarning", "src/server.js"]
