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
| Account takeover | scrypt (N=2^15) passwords, configurable length (≥ 12), lockout, **TOTP MFA mandatory for admins** (optionally for everyone), server-side sessions (HttpOnly, SameSite=Strict, Secure on https), configurable expiry. Disabled or unapproved accounts lose sessions and keys immediately. |
| SSO attacks | Authorization-code flow with PKCE (S256), single-use state bound to the browser by a cookie, nonce, ID-token signature verified against the provider's JWKS (RS256/PS256/ES256), issuer, audience/azp and expiry checks, email-domain allow-lists (mandatory for multi-tenant Entra apps), refusal of unverified emails, and no takeover of an account linked to a different identity. |
| Account enumeration | Registration and password-reset replies never reveal whether an address exists. Verification and reset links are single-use and short-lived; a new link retires the old one. |
| CSRF / clickjacking / XSS | Per-session CSRF token on every state change; strict CSP (`script-src 'self'`, no inline script or style), `frame-ancestors 'none'`, all UI output escaped. |
| SQL injection | Prepared statements with bound parameters only. |
| Remote code execution via MCP | The gateway never spawns processes for MCP. Only remote Streamable HTTP servers; cloud-metadata/link-local addresses blocked; redirects refused. |
| Host-header / DNS rebinding | Requests with an unknown `Host` are rejected (421). |
| Provider / forge / SSO / SMTP credential theft | Sealed with a hybrid ML-KEM-768 + X25519 envelope (AES-256-GCM, 128-bit tags enforced). Only virtual-key hashes are stored. Git tokens go through `GIT_CONFIG_*` env, never argv or remote URLs. |
| Data leakage to model providers | PII pseudonymisation with restore; credential blocking; custom keyword/regex guardrails on prompts and replies (including streams); optional zero-retention-only routing and region allow-lists; memory-only response cache. |
| Ungoverned spend | Stacked key / user / team budgets with reset periods, rebuilt from a per-request ledger; approval workflow with four-eyes rule; IP allow-list and prompt-size limit for the gateway. |
| Tool poisoning / rug pulls | Hash-pinned tool definitions, poisoning heuristics, quarantine on change, explicit human approval. |
| Prompt injection via tool output | Output scanned; a warning is prepended so the model treats it as data. Secrets in tool arguments are blocked. |
| Runaway agents / cost | Per-agent budgets and step limits, global kill switch that aborts in-flight runs and blocks new jobs. |
| Breaking production with "fixes" | Behaviour baseline + feature inventory compared after every change; batch-then-bisect withholds any breaking fix; deprecated package releases are skipped; merging is always human. |
| Untrusted repository code | Scanners and tests run with an env allow-list (no GuardianAngel secrets), argv arrays (no shell), timeouts and `--ignore-scripts` installs. **Recommended:** run GuardianAngel on an isolated host, since a repository's own tests are code you choose to execute. |
| Webhook spoofing | GitHub HMAC-SHA256 and GitLab secret token verified in constant time; the bot's own commits are ignored. |
| Tampering with history | Audit log = SHA-256 hash chain, each entry signed with ML-DSA-65; `/api/audit/verify` re-checks the chain. Remediation reports are signed. |
| Container escape / privilege | Non-root user, read-only root FS, `cap_drop: ALL`, `no-new-privileges`, port bound to localhost by default; Kubernetes manifest with seccomp `RuntimeDefault` and a NetworkPolicy. |
| Supply chain | Three runtime dependencies (`@noble/*`, audited, zero-dependency). Every pull request runs the end-to-end suite, Semgrep, Gitleaks, Trivy, OSV-Scanner and `npm audit`; CodeQL and Dependabot watch the default branch; workflows run with read-only tokens. |

## Hardening checklist for operators

- Put TLS in front (`deploy/docker-compose.tls.yml`) and set `GA_PUBLIC_URL` and `GA_ALLOWED_HOSTS`.
- Create a recovery kit and keep it offline. In the cloud, add a KMS slot and remove the auto key.
- Require MFA for every role, or enforce it at your identity provider and keep "trust the provider's MFA" on.
- Set a maximum key lifetime, budgets for every team, and an IP allow-list for the gateway if callers have fixed addresses.
- Keep `ga-data` and `ga-keyring` on different disks or back them up separately.
- Run a tagged release and subscribe to the repository's security advisories.
