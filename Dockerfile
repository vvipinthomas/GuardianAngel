# GuardianAngel — self-hosted image with the scanners the crew uses.
#
# Scanner supply chain: Gitleaks, OSV-Scanner and Trivy are compiled from source at their release COMMITS (content-
# addressed, so a moved tag cannot change what is built) with a current Go toolchain, and only the modules that carry
# known CVEs are raised to fixed versions (checked against the Go checksum database). Upstream release binaries are
# built with older Go versions and ship their own CVEs. Update the versions and commits on a schedule.

# ---------- stage 1: scanners ----------
FROM golang:1.27.5-trixie AS scanners
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_COMMIT=83d9cd684c87d95d656c1458ef04895a7f1cbd8e
ARG OSV_SCANNER_VERSION=2.8.0
ARG OSV_SCANNER_COMMIT=5c1b03db0f3b2748c69987dccbe5b360ed0135f7
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_COMMIT=4443afacf0ed5869ea54462418ba06d9aaecdc0d
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
WORKDIR /src
# fetch <dir> <repo> <commit>: shallow checkout of exactly that commit
RUN printf '#!/bin/sh\nset -e\ngit init -q "$1" && cd "$1" && git fetch -q --depth 1 "$2" "$3" && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$3"\n' > /usr/local/bin/fetch && chmod +x /usr/local/bin/fetch
RUN fetch gitleaks https://github.com/gitleaks/gitleaks "$GITLEAKS_COMMIT" && cd gitleaks \
    && go get github.com/klauspost/compress@v1.20.2 golang.org/x/crypto@v0.55.0 golang.org/x/text@v0.41.0 && go mod tidy \
    && go build -ldflags "-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=v${GITLEAKS_VERSION}" -o /out/gitleaks .
RUN fetch osv-scanner https://github.com/google/osv-scanner "$OSV_SCANNER_COMMIT" && cd osv-scanner \
    && go build -ldflags "-s -w" -o /out/osv-scanner ./cmd/osv-scanner
RUN fetch trivy https://github.com/aquasecurity/trivy "$TRIVY_COMMIT" && cd trivy \
    && go get golang.org/x/net@v0.64.0 && go mod tidy \
    && go build -buildvcs=false -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /out/trivy ./cmd/trivy

# ---------- stage 2: GuardianAngel ----------
FROM node:26-trixie-slim
ARG SEMGREP_VERSION=1.190.0
ARG NPM_TAR_VERSION=7.5.24

# Every available Debian security update on top of the base image, then the tools.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
      git ca-certificates python3 python3-venv tini \
    && python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
    # semgrep pins mcp 1.29.0 (CVE fixed in the 1.30.0 patch) and drags in setuptools; neither setuptools nor pip is needed at runtime
    && /opt/semgrep/bin/pip install --no-cache-dir --no-deps "mcp==1.30.0" && /opt/semgrep/bin/pip uninstall -y setuptools \
    && /opt/semgrep/bin/python -m pip uninstall -y pip \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep && semgrep --version \
    # npm bundles tar 7.5.22 (CVE fixed in the 7.5.24 patch release of the same line)
    && npm install -g npm@latest \
    && cd /usr/local/lib/node_modules/npm/node_modules && npm pack -q "tar@${NPM_TAR_VERSION}" && rm -rf tar \
    && mkdir tar && tar -xzf "tar-${NPM_TAR_VERSION}.tgz" -C tar --strip-components=1 && rm "tar-${NPM_TAR_VERSION}.tgz" \
    && npm --version && npm cache clean --force \
    && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /root/.npm /root/.cache
COPY --from=scanners /out/ /usr/local/bin/
RUN gitleaks version && osv-scanner --version && trivy --version

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY public ./public
COPY scripts ./scripts

# Two unprivileged users: "ga" runs the server and owns the keys and data; "garunner" runs untrusted repository code
# (install/build/test) in the separate runner container and can read neither (see src/harness/runner.js).
# They share only the work volume, through the "gawork" group.
RUN groupadd -r -g 10010 gawork \
    && useradd -r -u 10001 -m -d /home/ga -G gawork ga && useradd -r -u 10002 -m -d /home/garunner -G gawork garunner \
    && mkdir -p /data /keyring /work && chown ga:ga /data /keyring && chmod 700 /data /keyring \
    && chown ga:gawork /work && chmod 2770 /work
USER ga
ENV NODE_ENV=production GA_DATA_DIR=/data GA_KEYRING_DIR=/keyring GA_WORK_DIR=/work PORT=4000 SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:4000/health',{headers:{host:'localhost:4000'}}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "--disable-warning=ExperimentalWarning", "src/server.js"]
