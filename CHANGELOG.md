# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

Security hardening and Canadian privacy release. **Upgrade note:** Docker Compose now needs `GA_RUNNER_TOKEN` in `.env`
(see the Quick start in the README for Linux/macOS and Windows PowerShell commands), and Kubernetes needs the `guardianangel-runner` secret (see the
manifest header).

### Design & experience
- **Vigil 2 design system.** One token file (`public/tokens.css`) now drives the console, home page and user guide:
  modern system-UI type, a 4-pt spacing grid, consistent radii, elevation and motion. Refreshed buttons, inputs,
  chips, tables, tabs, dialogs (animated, blurred backdrop), toasts, nav and empty states. See
  [docs/design-system.md](docs/design-system.md) and the live reference page at `/design/`.
- **Day and Night themes**, designed separately, with an Auto / Day / Night switch on every page (console sidebar,
  phone top bar, sign-in screens, site and guide headers). Applied before first paint, remembered per browser,
  follows the OS in Auto and syncs across tabs.
- **Accessibility measured:** all 58 token pairs meet WCAG 2.2 AA in both themes (`npm run contrast`); two-ring
  focus outline; reduced-motion support; status never shown by colour alone.
- **New screenshots** in both themes (overview, crew run, MCP quarantine, providers, spend, trust, phone, design
  system), captured from a seeded demo instance (`test/demo.mjs`, `test/shots.mjs`); WebP, about a third the size.
- Key features highlighted in the README (screenshot gallery), the guide (feature grid, new *Themes & accessibility*
  section) and the home page (Day & Night gallery).

### Security
- **Isolated runner for repository code.** A repository's install, build and test commands now run in a separate
  runner container (different user, no access to the keyring or database, no GuardianAngel secrets). Before, they ran
  beside the server and could read its keys. Without a runner, repository code is not executed unless
  `GA_ALLOW_LOCAL_EXEC=1` is set. Custom install/test commands are admin-only.
- **Local repositories** must be under `GA_LOCAL_REPO_ROOTS` (default `/repos`) and can never point at
  GuardianAngel's own data, keyring or work folders.
- **SSO account takeover ("nOAuth") closed:** accounts are matched only on an email the identity provider verified
  (`email_verified: true`; multi-tenant Entra needs `xms_edov` or `verified_primary_email`).
- **Data residency fails closed:** with allowed regions set, a provider without a matching region is never used
  (before, providers with no region were let through). New `canada` preset.
- **Embeddings** go through the full guardrail pipeline (PII pseudonymisation, secret blocking, custom rules, size and
  rate limits, privacy-aware routing). Before, they bypassed it.
- **Tool-call arguments** carried in a conversation are pseudonymised before the provider sees them, and restored in
  streamed replies.
- **MCP SSRF:** cloud metadata endpoints are blocked in every address form, including IPv4-mapped IPv6, AWS IPv6,
  Azure's wire server and Alibaba Cloud.
- **TOTP codes** are accepted only once (replay refused).
- **Container image:** Debian 13 with all security updates applied at build time, Node.js 26, npm 12. Gitleaks 8.30.1,
  OSV-Scanner 2.8.0 and Trivy 0.77.0 are compiled from pinned release commits with Go 1.27.5, and Semgrep 1.190.0.
  No critical or fixable high CVEs are left in the image. CI now fails on any fixable critical CVE in the image.
- Dependabot waits 5 days before proposing new releases.

### Added — local models that just connect (LM Studio, Ollama, vLLM, any OpenAI-compatible server)
- **Connection & models** panel in Gateway → Providers. It tests the address and lists the provider's models with
  type, load state and context length, automatically for local servers and when editing a provider.
- **Address auto-fix:** inside Docker, `localhost` is corrected to `host.docker.internal`, and a missing `http://` or
  `/v1` is added. The working address is saved. Failures list every address tried, with a plain-language reason.
- **Load** puts a model in memory (LM Studio REST API or just-in-time load; Ollama `keep_alive`). **Test** sends a real
  prompt through the gateway adapter.
- Ticked models become gateway routes when the provider is saved (`POST /api/providers/:id/routes`).
- New admin endpoints `/api/providers/discover`, `/load` and `/test`, behind the same SSRF guard as MCP.
- **Model request timeout** is now editable under Trust → Policy (10–1800 s) for large models that load on first use.

### Changed
- Trust page and signed reports show the **full ML-DSA-65 public key**, wrapped in a scrollable box with a Copy button
  (it used to be cut short and could overflow its card).
- Documentation brought up to date: README, user guide (install with `GA_RUNNER_TOKEN`, Windows PowerShell, Cloudflare
  Tunnel, multi-tenancy, Canadian privacy, local models, troubleshooting), home page, CONTRIBUTING and SECURITY
  (including a list of known limitations).

### Added — self-hosting behind Cloudflare Tunnel
- `deploy/docker-compose.tunnel.yml` and [docs/self-host-tunnel.md](docs/self-host-tunnel.md): run the full stack (with the
  isolated runner) on your own machine with a public HTTPS address, on any Cloudflare plan.
- `GA_TRUST_PROXY=cloudflare` takes the client IP from `CF-Connecting-IP`. Behind Cloudflare, the first
  `X-Forwarded-For` entry can be forged by the client, which would defeat IP allow-lists and rate limits.
- Behind a trusted proxy, plain-HTTP requests are redirected to HTTPS (308) when `GA_PUBLIC_URL` is https.

### Added — multi-tenancy (one silo per organisation)
- **Cloudflare:** set `GA_TENANT_DOMAIN` and each organisation is served at `https://<slug>.<domain>` by its own
  container, SQLite database, encryption keys (derived per tenant with HKDF from `GA_MASTER_SECRET`, which never enters
  a container), bootstrap token and R2 backup prefix. An operator API on the tenant domain creates, suspends, resumes and
  permanently deletes organisations. It needs `GA_PLATFORM_TOKEN` (plus Cloudflare Access when configured), is rate
  limited and records every action in a hash-chained audit log. Client-supplied routing headers are stripped, and every
  tenant's Durable Object refuses requests for any other tenant.
- **Docker Compose / Kubernetes:** one Compose project or one namespace per tenant (`GA_PORT` and `GA_TRUST_PROXY` are
  now configurable in Compose). See [docs/multi-tenancy.md](docs/multi-tenancy.md).
- `test/tenancy.mjs`: 25 isolation checks, run by `npm test` and in CI.
- Without `GA_TENANT_DOMAIN` the Cloudflare deployment behaves exactly as before.

### Added — Canadian personal information (PIPEDA, Quebec Law 25, PHIPA)
- Detection of SINs, Ontario/Quebec/BC health numbers, passport and driver's licence numbers, bank accounts,
  postal codes and dates of birth, with English and French labels.
- **Always pseudonymise** policy floor (on by default): no key can send raw personal information.
- **Retention period** (default 365 days): usage records, agent runs, job logs and decided budget requests are purged
  automatically.
- Agent run inputs, outputs and tool results are sealed at rest.
- **Download my data** (access requests) and pseudonymisation of a deleted person's email in kept records.
- [docs/privacy-canada.md](docs/privacy-canada.md): configuration guide for Canadian deployments.

### Fixed
- **Windows hosts:** the security crew could not regenerate npm lockfiles (`spawn npm ENOENT`), so every dependency fix was dropped. npm and npx now run through Node's bundled CLI on Windows, still without a shell.

## [1.1.1] — 2026-12-10

First open-source release. A short-lived 1.1.0 tag was withdrawn because its console rendered a blank page; use 1.1.1.

### Added
- **Single sign-on:** Microsoft Entra ID and any OpenID Connect provider, with PKCE, JWKS signature validation, domain allow-lists, just-in-time accounts and group-to-role mapping.
- **Self-registration** with email verification and/or admin approval; forgot-password by email; built-in SMTP client (STARTTLS/TLS, sealed password).
- **Users, teams and budgets:** key, user and team budgets that reset daily, weekly or monthly; stacked model allow-lists; user lifecycle (disable, reset password/MFA, unlock, delete).
- **My usage portal** for every user with a 30-day trend, projections and budget requests; approval queue with a four-eyes rule.
- **Custom guardrails:** keyword and regex rules that block, redact or flag prompts and replies (including streams); opt-in per key or team; dry-run tester.
- **Security policy:** password length, session length, lockout, MFA for all roles, maximum key lifetime, developer budget cap, gateway IP allow-list, maximum prompt size.
- **Keystore with key slots — no secret file required:** auto key on a separate volume, Azure Key Vault, AWS KMS, Google Cloud KMS, admin passphrases and a recovery kit; locked start-up with browser unlock; `scripts/keys.mjs` for headless management.
- **Deployment kit** for AWS, Azure, Google Cloud (shared cloud-init), Kubernetes and Caddy TLS.
- QR code for MFA enrolment.
- `test/ui-smoke.mjs`: a browser smoke test that opens every console page and the main dialogs in headless Chrome or Edge; runs in CI on every push and pull request.

### Changed
- `GA_MASTER_SECRET` is now optional. Existing installs migrate automatically to an "env" key slot on first start.
- npm dependency fixes skip releases the maintainers marked deprecated.
- AES-GCM decryption enforces 128-bit authentication tags.
- `/health` and the MCP client/server info report the real package version.
- Trivy 0.77.0 in the image.

### Fixed
- The console rendered a blank page in the withdrawn 1.1.0 tag: the Access page's tabs were registered before their container object was declared ("Cannot access 'ACCESS' before initialization").

### Security
- All findings from Semgrep, Gitleaks, Trivy, OSV-Scanner and `npm audit` resolved or documented before release.

## [1.0.0]

Initial release: AI gateway, MCP control plane, agents and the security crew.
