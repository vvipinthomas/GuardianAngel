# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [1.1.1] — 2026-12-10

### Fixed
- The console rendered a blank page: the Access page's tabs were registered before their container object was declared, so the script stopped at load ("Cannot access 'ACCESS' before initialization").
- MCP client and server info now report the real package version.

### Added
- `test/ui-smoke.mjs`: a browser smoke test that opens every console page and the main dialogs in headless Chrome or Edge; runs in CI on every push and pull request.

## [1.1.0] — 2026-12-10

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

### Changed
- `GA_MASTER_SECRET` is now optional. Existing installs migrate automatically to an "env" key slot on first start.
- npm dependency fixes skip releases the maintainers marked deprecated.
- AES-GCM decryption enforces 128-bit authentication tags.
- Trivy 0.77.0 in the image.

### Security
- All findings from Semgrep, Gitleaks, Trivy, OSV-Scanner and `npm audit` resolved or documented before release.

## [1.0.0]

Initial release: AI gateway, MCP control plane, agents and the security crew.
