# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

Security hardening and Canadian privacy release. **Upgrade note:** Docker Compose now needs `GA_RUNNER_TOKEN` in `.env`
(see the Quick start in the README for Linux/macOS and Windows PowerShell commands), and Kubernetes needs the `guardianangel-runner` secret (see the
manifest header).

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
