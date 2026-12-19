# Security policy

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security problem.**

Report it privately through [GitHub security advisories](https://github.com/vvipinthomas/GuardianAngel/security/advisories/new). Include the version or commit, a description, steps to reproduce and the impact you expect. A proof of concept helps; please don't access data that isn't yours or degrade services for others.

What to expect:

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment and severity (CVSS 4.0) | within 10 working days |
| Fix for critical / high issues | as fast as possible, normally within 30 days |
| Public advisory and CVE | when a fixed release is available, crediting you unless you prefer otherwise |

We follow coordinated disclosure and will not take legal action against good-faith research that respects this policy.

## Supported versions

Security fixes go to the latest minor release. Run a tagged release, not `main`, in production.

## Security design

GuardianAngel is built against the failure classes behind the 2026 AI-gateway incidents: default master keys, pre-auth SQL injection, MCP stdio command injection, host-header abuse and leaked provider keys.

| Threat | Control |
|---|---|
| Default / shared admin credential | None exists. The first admin is created with a one-time bootstrap token (hashed at rest, single use). |
| Secret files on disk | None required. A random root key is unlocked through independent **key slots**: an auto key on a separate volume, Azure Key Vault / AWS KMS / Google Cloud KMS via workload identity, scrypt-protected admin passphrases or a 150-bit recovery code. With no unattended slot available the server starts **locked** and serves only the unlock page (rate-limited). Retiring the legacy master secret also deletes its pre-migration copy. |
| Account takeover | scrypt (N=2^15) passwords, configurable length (≥ 12), lockout, **TOTP MFA mandatory for admins** (optionally for everyone; each code is accepted once), server-side sessions (HttpOnly, SameSite=Strict, Secure on https), configurable expiry. Disabled or unapproved accounts lose sessions and keys immediately. |
| SSO attacks | Authorization-code flow with PKCE (S256), single-use state bound to the browser by a cookie, nonce, ID-token signature verified against the provider's JWKS (RS256/PS256/ES256), issuer, audience/azp and expiry checks, email-domain allow-lists (mandatory for multi-tenant Entra apps). Accounts are matched only on an email the identity provider **verified** (`email_verified: true` for OIDC; for multi-tenant Entra, Microsoft's domain-ownership proof `xms_edov` or `verified_primary_email`), which closes the "nOAuth" takeover, and no takeover of an account linked to a different identity. |
| Account enumeration | Registration and password-reset replies never reveal whether an address exists. Verification and reset links are single-use and short-lived; a new link retires the old one. |
| CSRF / clickjacking / XSS | Per-session CSRF token on every state change; strict CSP (`script-src 'self'`, no inline script or style), `frame-ancestors 'none'`, all UI output escaped. |
| SQL injection | Prepared statements with bound parameters only. |
| Remote code execution via MCP | The gateway never spawns processes for MCP. Only remote Streamable HTTP servers; cloud instance-metadata endpoints (AWS, Azure, Google Cloud, Alibaba — IPv4, IPv6 and IPv4-mapped forms), link-local, multicast and reserved addresses blocked; redirects refused. |
| SSRF through model-server discovery | The provider connection test, model discovery and model loading are admin-only (gateway permission) and go through the same guard as MCP: cloud-metadata, link-local, multicast and reserved addresses are refused, and redirects are not followed. Private and local addresses stay allowed, because local model servers live there. |
| Spoofed client IP / downgrade to HTTP | Proxy headers are ignored unless `GA_TRUST_PROXY` is set. `1` trusts the first `X-Forwarded-For` entry (for proxies that replace it, such as Caddy); `cloudflare` trusts only `CF-Connecting-IP`, because Cloudflare appends to a client-sent `X-Forwarded-For`. Behind a trusted proxy, plain-HTTP requests are redirected (308) to the configured HTTPS origin, never to the request's Host header. |
| Host-header / DNS rebinding | Requests with an unknown `Host` are rejected (421). |
| Provider / forge / SSO / SMTP credential theft | Sealed with a hybrid ML-KEM-768 + X25519 envelope (AES-256-GCM, 128-bit tags enforced). Only virtual-key hashes are stored. Git tokens go through `GIT_CONFIG_*` env, never argv or remote URLs. |
| Data leakage to model providers | PII pseudonymisation with restore — including Canadian identifiers (SIN, provincial health numbers, passport, driver's licence, bank account, postal code, date of birth; English and French labels) — on chat messages, tool-call arguments and embeddings; a policy floor that pseudonymises PII for every key; credential blocking; custom keyword/regex guardrails on prompts and replies (including streams); zero-retention-only routing; region allow-lists that **fail closed** (with a `canada` preset); memory-only response cache. See [docs/privacy-canada.md](docs/privacy-canada.md). |
| Ungoverned spend | Stacked key / user / team budgets with reset periods, rebuilt from a per-request ledger; approval workflow with four-eyes rule; IP allow-list and prompt-size limit for the gateway. |
| Tool poisoning / rug pulls | Hash-pinned tool definitions, poisoning heuristics, quarantine on change, explicit human approval. |
| Prompt injection via tool output | Output scanned; a warning is prepended so the model treats it as data. Secrets in tool arguments are blocked. |
| Runaway agents / cost | Per-agent budgets and step limits, global kill switch that aborts in-flight runs and blocks new jobs. |
| Breaking production with "fixes" | Behaviour baseline + feature inventory compared after every change; batch-then-bisect withholds any breaking fix; deprecated package releases are skipped; merging is always human. |
| Untrusted repository code | A repository's install, build and test commands run only in the **isolated runner** (`src/harness/runner.js`): a separate container, different user, no access to `/data` or `/keyring`, no GuardianAngel secrets, sharing only the work volume. Without a runner they are not executed at all (fixes are verified by feature inventory and flagged for review) unless an operator opts in with `GA_ALLOW_LOCAL_EXEC=1`. Custom install/test commands are admin-only; `local` repositories must sit under `GA_LOCAL_REPO_ROOTS`. Scanners only read code. |
| Cross-tenant access (multi-tenant deployments) | Silo per tenant: separate container, database, keys, bootstrap token and backup prefix. Tenant keys are derived per tenant (HKDF, bound to a random tenant id, so a re-used name gets new keys); the root secret never enters a container. Routing comes only from the host name and the registry, client `x-ga-*` headers are stripped, and each instance refuses any other tenant. The operator API needs a token plus optional Cloudflare Access, is rate limited and hash-chain audited. See [docs/multi-tenancy.md](docs/multi-tenancy.md). |
| Webhook spoofing | GitHub HMAC-SHA256 and GitLab secret token verified in constant time; the bot's own commits are ignored. |
| Tampering with history | Audit log = SHA-256 hash chain, each entry signed with ML-DSA-65; `/api/audit/verify` re-checks the chain. Remediation reports are signed. |
| Container escape / privilege | Non-root user, read-only root FS, `cap_drop: ALL`, `no-new-privileges`, port bound to localhost by default; Kubernetes manifest with seccomp `RuntimeDefault` and a NetworkPolicy. |
| Supply chain | Three runtime dependencies (`@noble/*`, audited, zero-dependency). The image applies every Debian security update at build time and compiles Gitleaks, OSV-Scanner and Trivy from pinned release commits with a current Go toolchain. Every pull request runs the end-to-end suite, Semgrep, Gitleaks, Trivy (source and image — any fixable critical CVE fails the build), OSV-Scanner and `npm audit`; CodeQL and Dependabot (with a release cooldown) watch the default branch; workflows run with read-only tokens. |

## Hardening checklist for operators

- Put TLS in front (`deploy/docker-compose.tls.yml`, or a Cloudflare Tunnel with `deploy/docker-compose.tunnel.yml`) and set `GA_PUBLIC_URL` and `GA_ALLOWED_HOSTS`. Set `GA_TRUST_PROXY` to match the proxy (`1` for Caddy/nginx, `cloudflare` for Cloudflare), and claim the admin with the bootstrap token as soon as the instance is reachable.
- Keep the isolated runner (Compose and Kubernetes start it by default). Never mount the data or keyring volumes into it. On Google Kubernetes Engine, note that containers in one pod share the metadata server: give the workload identity no permissions beyond KMS wrap/unwrap on GuardianAngel's key.
- For Canadian personal information, set allowed data regions to `canada`, tag every provider with its region, keep "always pseudonymise" on, and choose a retention period (see [docs/privacy-canada.md](docs/privacy-canada.md)).
- Create a recovery kit and keep it offline. In the cloud, add a KMS slot and remove the auto key.
- Require MFA for every role, or enforce it at your identity provider and keep "trust the provider's MFA" on.
- Set a maximum key lifetime, budgets for every team, and an IP allow-list for the gateway if callers have fixed addresses.
- Keep `ga-data` and `ga-keyring` on different disks or back them up separately.
- Run a tagged release and subscribe to the repository's security advisories.
- Multi-tenant Cloudflare: treat `GA_MASTER_SECRET` like a root CA key (it derives every tenant's keys), put Cloudflare Access in front of the operator API, and keep `GA_PLATFORM_TOKEN` in a password manager.

## Known limitations

Defence in depth reduces risk; it does not remove it. These are the open items we know about:

- **DNS rebinding against outbound URLs.** MCP and model-server addresses are checked when resolved, but a hostile DNS server could answer differently at connect time. Prefer IP addresses or names under your control for internal servers.
- **npm's bundled `tar`.** npm 12 ships node-tar 7.x, which has published high-severity CVEs fixed only in tar 8, and npm cannot yet load tar 8. npm unpacks packages only inside the isolated runner, which holds no keys or secrets.
- **Base-image CVEs.** Debian publishes some high-severity CVEs before a fix exists; the image applies every available update at build time, and CI fails on any fixable critical CVE.
- **Pattern-based PII detection.** Identifiers are found by pattern and checksum; names, street addresses and free-text health information are not.
- **GKE metadata server.** Containers in one pod share it (see the checklist above).
