# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
