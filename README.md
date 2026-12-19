<div align="center">

<img src="public/icon.svg" alt="" width="88" height="88">

# GuardianAngel

**Governed AI for everyone in your organisation — and a security crew that fixes vulnerabilities without breaking what works.**

One open-source, self-hosted app: an OpenAI-compatible **AI gateway** with SSO, budgets and guardrails · an **MCP and agent control plane** · a **security crew** that finds, fixes and *proves* every fix across your GitHub and GitLab repositories, legacy apps included.

[![CI](https://github.com/vvipinthomas/GuardianAngel/actions/workflows/ci.yml/badge.svg)](https://github.com/vvipinthomas/GuardianAngel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Post-quantum](https://img.shields.io/badge/crypto-ML--KEM--768%20%2B%20ML--DSA--65-6f42c1.svg)](#security-by-design)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Quick start](#quick-start) · [Features](#-feature-highlights) · [Screenshots](#-screenshots) · [Deploy](#deploy-anywhere) · [Security](#security-by-design) · [User guide](public/guide/index.html) · [Contributing](CONTRIBUTING.md)

<picture><source media="(prefers-color-scheme: dark)" srcset="public/img/overview-dark.webp"><img src="public/img/overview-light.webp" alt="GuardianAngel console overview: open findings, verified fixes, AI gateway spend, PII kept private and trust posture" width="860"></picture>

</div>

---

## ✨ Feature highlights

<table>
<tr><td width="50%" valign="top">

**🔐 Identity & governance**
- ✅ Microsoft Entra ID + any OpenID Connect SSO
- ✅ Email self-registration (verify + approve)
- ✅ Roles, teams, MFA with QR enrolment
- ✅ Security policy: passwords, sessions, lockout, IP allow-list
- ✅ Signed, tamper-evident audit log of every action

**💸 Cost control**
- ✅ Budgets per key, user **and** team — daily / weekly / monthly
- ✅ *My usage* portal with trends and projections
- ✅ Budget requests with one-click approvals (four-eyes rule)
- ✅ Spend by model, key, user and team

**🛡️ Privacy & guardrails**
- ✅ PII pseudonymised before it leaves, restored in replies
- ✅ Credentials and prompt injection blocked
- ✅ Custom keyword/regex rules on prompts **and** replies
- ✅ Canadian identifiers (SIN, health cards, passport, licence, bank) — PIPEDA · Law 25 · PHIPA
- ✅ Zero-retention-only routing; data-region allow-lists that fail closed (`canada` preset)
- ✅ Personal-data export, erasure by pseudonym, retention purge

</td><td width="50%" valign="top">

**🔀 AI gateway**
- ✅ One OpenAI-compatible endpoint, ~20 providers + any compatible server
- ✅ Local models: LM Studio, Ollama, vLLM — connection test, model discovery, one-click load
- ✅ Automatic fallback, cost-first routing, rate limits
- ✅ Streaming, tools and embeddings

**🧰 MCP & agents**
- ✅ Approved-only MCP tools, hash-pinned
- ✅ Automatic quarantine of poisoned or changed tools
- ✅ Agents with skills, budgets, step limits and a kill switch

**🩺 Security crew**
- ✅ Semgrep, Trivy, Gitleaks, OSV-Scanner + offline engines
- ✅ Smallest safe fix, verified against your tests in an isolated runner
- ✅ Breaking fixes isolated by bisect and withheld
- ✅ Legacy-safe mode for end-of-life stacks
- ✅ PRs/MRs on GitHub and GitLab — humans merge

**🔑 Keys & deployment**
- ✅ No secret files: cloud KMS, passphrase or recovery kit
- ✅ Post-quantum ML-KEM-768 + ML-DSA-65
- ✅ Docker, AWS, Azure, Google Cloud, Kubernetes, Cloudflare
- ✅ Multi-tenant: one silo (container, database, keys) per organisation

**🎨 Design & experience**
- ✅ Day and Night themes, designed separately — Auto follows your OS
- ✅ WCAG 2.2 AA contrast measured for every token pair, both themes
- ✅ Keyboard-first, visible focus, reduced-motion aware, mobile tab bar
- ✅ One token file — the [Vigil 2 design system](docs/design-system.md)

</td></tr>
</table>

## Why GuardianAngel?

Every team now uses AI, and every security team is drowning in findings. The tools in between have become the problem:

- **AI gateways became the target.** In 2026, chained flaws in a popular open-source LLM proxy gave attackers unauthenticated code execution on the one box holding every provider key.
- **AI spend and data are ungoverned.** People paste customer data into prompts, keys get shared, and nobody knows who spent what until the invoice arrives.
- **Finding vulnerabilities scaled; fixing them didn't.** Upgrades that *might* break the build sit in the backlog for weeks, especially in legacy apps nobody wants to touch.

GuardianAngel is built against all three, in one container you control.

## What you get

| | |
|---|---|
| 🔐 **Governed AI access** | Microsoft Entra ID and any OpenID Connect SSO (Okta, Google, Auth0, Keycloak), or email registration with verification and admin approval. Roles, teams, MFA, a security policy (password, session, lockout, IP allow-list, key lifetime, prompt size). |
| 💸 **Budgets that stack** | Per key, per user and per team — daily, weekly or monthly. A request must fit all three. Model allow-lists stack the same way. |
| 📊 **A portal for every person** | *My usage*: remaining budget, 30-day trend, projection at the current pace, and **Request more budget** — approvers decide in one click, nobody approves their own request. |
| 🛡️ **Privacy & guardrails** | PII is pseudonymised before it leaves (`⟦EMAIL_1⟧`) and restored in the reply — even in streams. Credentials and prompt injection blocked. Your own keyword/regex rules on prompts *and* replies, with a dry-run tester. |
| 🔀 **AI gateway** | One OpenAI-compatible endpoint (`/v1/chat/completions`, `/v1/embeddings`, `/v1/models`) for OpenAI, Anthropic, Gemini, Azure, Bedrock, Groq, Mistral, DeepSeek, xAI, Ollama, LM Studio, vLLM and any OpenAI-compatible server. Fallback, cost routing, rate limits, spend by model/key/user/team. |
| 🧰 **MCP control plane** | Approve tools one by one; every tool is hash-pinned. Tool poisoning and "rug-pull" changes are quarantined automatically. One `/mcp` endpoint per key exposes only what that key may call. |
| 🤖 **Agents** | Model + instructions + SKILL.md skills + approved tools + budget + step limit. A global kill switch. Every call goes through the same guardrails and budgets. |
| 🩺 **Security crew** | Scout → Verifier → Sentinel → Triage → Medic → Verifier → Herald. Scans with Semgrep, Trivy, Gitleaks and OSV-Scanner, applies the smallest safe fix, re-runs your tests, **withholds any fix that breaks something**, and opens a PR/MR a human merges. |
| 🔑 **No secret files** | Keys unlock through independent slots: an auto key on a separate volume, **Azure Key Vault / AWS KMS / Google Cloud KMS** via workload identity, an admin passphrase, or an offline recovery kit. A stolen data volume opens nothing. |
| ⚛️ **Post-quantum by default** | Secrets sealed with ML-KEM-768 + X25519 → AES-256-GCM. Audit log and reports signed with ML-DSA-65 over a SHA-256 hash chain. |

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/crew-run-dark.webp"><img src="public/img/crew-run-light.webp" alt="A crew run: lodash fixed, a minimist upgrade withheld because it broke a test, a code patch verified" width="760"></picture></p>

## 📸 Screenshots

Every screen ships in a **Day** and a **Night** theme (GitHub shows the one that matches your system). Captured from a seeded demo instance (`test/demo.mjs` + `test/shots.mjs`).

<table>
<tr><td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/crew-run-dark.webp"><img src="public/img/crew-run-light.webp" alt="Crew run: agents, live log, findings with outcomes" width="420"></picture><br><sub><b>Crew run</b> — every fix verified; a breaking upgrade withheld</sub></td>
<td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/mcp-quarantine-dark.webp"><img src="public/img/mcp-quarantine-light.webp" alt="MCP control plane with a poisoned and a changed tool quarantined" width="420"></picture><br><sub><b>MCP control plane</b> — poisoned and rug-pulled tools quarantined</sub></td></tr>
<tr><td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/providers-dark.webp"><img src="public/img/providers-light.webp" alt="Gateway providers: cloud and local LM Studio models" width="420"></picture><br><sub><b>AI gateway</b> — cloud and local models behind one endpoint</sub></td>
<td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/trust-dark.webp"><img src="public/img/trust-light.webp" alt="Trust page: key slots, post-quantum keys, signed audit" width="420"></picture><br><sub><b>Trust</b> — key slots, post-quantum keys, signed audit</sub></td></tr>
<tr><td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/spend-dark.webp"><img src="public/img/spend-light.webp" alt="Spend by model, key, user and team" width="420"></picture><br><sub><b>Spend</b> — by model, key, user and team</sub></td>
<td align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="public/img/design-system-dark.webp"><img src="public/img/design-system-light.webp" alt="Vigil 2 design system reference page" width="420"></picture><br><sub><b>Design system</b> — tokens, components, live contrast (<code>/design/</code>)</sub></td></tr>
</table>

<p align="center"><img src="public/img/mobile-run-light.webp" alt="Crew run on a phone, Day theme" width="200"> &nbsp; <img src="public/img/mobile-run-dark.webp" alt="Crew run on a phone, Night theme" width="200"><br><sub>Phones get a bottom tab bar; Day and Night side by side.</sub></p>

## Quick start

You need **Git** and **Docker**. The only secret to create is a random token shared by the server and its isolated test runner.

**Linux / macOS / Git Bash**

```bash
git clone https://github.com/vvipinthomas/GuardianAngel.git
cd GuardianAngel
echo "GA_RUNNER_TOKEN=$(openssl rand -hex 32)" > .env                # shared secret for the isolated test runner
docker compose up -d --build
docker compose logs guardianangel | grep -A2 "bootstrap token"
```

**Windows PowerShell** (no OpenSSL needed; writes the file as ASCII, which Docker Compose requires)

```powershell
git clone https://github.com/vvipinthomas/GuardianAngel.git
cd GuardianAngel
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
"GA_RUNNER_TOKEN=" + (($b | ForEach-Object { $_.ToString('x2') }) -join '') | Set-Content -Encoding ascii .env
docker compose up -d --build
docker compose logs guardianangel | Select-String "bootstrap token" -Context 0,2
```

Open **http://localhost:4000/app/**, paste the one-time token, create the admin and scan the MFA QR code. Then:

1. **Trust → Encryption → Create recovery kit** — store it offline.
2. **Gateway → Providers / Routes / Keys** — connect a model and issue a key.
3. **Access → Sign-in** — add Entra ID or another OIDC provider (optional).
4. **Protect → Connect GitHub / GitLab** — tick repositories; the crew starts immediately.

### Connect a local model (LM Studio, Ollama)

1. Start the model server: LM Studio → **Developer → Start server** (port 1234), or `ollama serve` (port 11434).
2. In GuardianAngel, go to **Gateway → Providers → Add provider** and pick *LM Studio* or *Ollama*. The console tests the connection straight away and lists the models it finds, with whether each is loaded.
3. **Load** puts a model in memory now; **Test** sends a real prompt. Tick the models you want and **Save**: each becomes a gateway route named after the model.

Inside Docker, `localhost` means the GuardianAngel container. The console corrects it to `host.docker.internal` (and adds a missing `/v1`) when that is the address that answers.

Use it from any OpenAI SDK:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:4000/v1", api_key="sk-ga-…")
client.chat.completions.create(model="smart", messages=[{"role": "user", "content": "Hello"}])
```

## Deploy anywhere

| Where | How | Keys unlock with |
|---|---|---|
| Any server / on-prem / air-gapped | `docker compose up -d` (+ [`deploy/docker-compose.tls.yml`](deploy/docker-compose.tls.yml) for automatic HTTPS) | Auto key on a separate volume |
| **AWS** | EC2 + EBS + Caddy — [`deploy/aws`](deploy/aws/README.md) | AWS KMS via instance profile |
| **Azure** | VM + Managed Disk + Caddy — [`deploy/azure`](deploy/azure/README.md) | Key Vault via managed identity |
| **Google Cloud** | Compute Engine + PD + Caddy — [`deploy/gcp`](deploy/gcp/README.md) | Cloud KMS via service account |
| **Kubernetes** (EKS, AKS, GKE) | Hardened StatefulSet — [`deploy/kubernetes`](deploy/kubernetes/guardianangel.yaml) | KMS via workload identity |
| **Your PC or VM + Cloudflare Tunnel** | Docker Compose with `deploy/docker-compose.tunnel.yml`: public HTTPS on any Cloudflare plan, no open ports. See [docs/self-host-tunnel.md](docs/self-host-tunnel.md) | auto key on a separate volume |
| **Cloudflare** | Workers + Containers + R2 — `npm run cf:setup && npm run cf:deploy` | Worker secret |

All three cloud guides share one [`cloud-init.yaml`](deploy/cloud-init.yaml) and grant only *wrap/unwrap on one key* — no access keys or client secrets are created.

## How it fits together

```mermaid
flowchart LR
  subgraph People
    U[Users<br/>SSO · MFA]:::p
    A[Apps & agents<br/>sk-ga-… keys]:::p
  end
  subgraph GA[GuardianAngel server]
    direction TB
    G[Governance<br/>roles · teams · budgets · approvals]
    R[Guardrails<br/>PII · secrets · injection · custom rules]
    GW[AI gateway<br/>routing · fallback · spend]
    M[MCP control plane<br/>pinned · quarantined · approved]
    C[Security crew<br/>scan · fix · verify · PR]
    K[(Keystore<br/>ML-KEM sealed · key slots)]
    L[(Audit log<br/>ML-DSA signed chain)]
  end
  U --> G
  A --> R --> GW --> P[(Model providers)]
  A --> M --> T[(MCP servers)]
  C --> F[(GitHub / GitLab)]
  C --> RUN[Isolated runner<br/>repo install · build · tests<br/>no keys, no data]
  K -. unlock .- KMS[(Cloud KMS / recovery kit)]
  classDef p fill:#eef,stroke:#88a
```

## Security by design

GuardianAngel is designed against the failure classes behind real AI-gateway incidents. Highlights (full table in [SECURITY.md](SECURITY.md)):

- **No default credentials** — the first admin uses a one-time token; admins always need MFA.
- **No secret files** — key slots with cloud KMS, passphrases and a recovery kit; the server starts *locked* rather than insecure.
- **SSO done right** — PKCE, browser-bound single-use state, nonce, full ID-token signature validation; no account takeover through a second identity.
- **Untrusted code stays boxed in** — repository install/build/test commands run only in a separate runner container with no keys, data or secrets.
- **Canadian privacy built in** — SIN, provincial health numbers, passport, driver's licence and bank details pseudonymised before they leave; data residency fails closed. See [docs/privacy-canada.md](docs/privacy-canada.md).
- **No injectable SQL** — prepared statements only. **No process spawning for MCP.** **No unknown Host headers.**
- **Strict CSP**, CSRF tokens, server-side sessions, rate limits on every unauthenticated endpoint.
- **Every action audited** in a tamper-evident, post-quantum-signed hash chain.
- **Humans merge.** Agents open pull requests; a kill switch stops them all.

Every pull request runs the end-to-end and tenant-isolation suites plus Semgrep, Gitleaks, Trivy, OSV-Scanner and `npm audit`, and CodeQL runs on the default branch.

## Tested end to end

`npm test` runs two suites.

- **End to end (`test/e2e.mjs`, 185 checks)** boots real GuardianAngel processes and the isolated runner against local fakes: an OpenAI-compatible provider, LM Studio and Ollama servers, an MCP server, an OSV mirror, an OpenID Connect identity provider, an SMTP server, and Azure Key Vault / AWS KMS / Google Cloud KMS endpoints. It covers SSO with forged-token, replay and unverified-email attempts; TOTP replay; registration and password reset by email; stacked budgets and approvals; guardrails on streams, tool calls and embeddings; Canadian PII detection and data residency; personal-data export, erasure and retention; local-model discovery and loading; SSRF guards; locked start-up and recovery; the full crew pipeline with bisect isolation of a breaking upgrade; backups and cold-start restore.
- **Tenant isolation (`test/tenancy.mjs`, 25 checks)** runs the Cloudflare Worker and its Durable Objects against in-memory fakes: routing, per-tenant keys and backups, header spoofing, suspension and deletion.

```bash
docker run --rm -v "$PWD:/app:ro" -v /app/node_modules -w /app --entrypoint node guardianangel:latest test/e2e.mjs
docker run --rm -v "$PWD:/app:ro" -w /app --entrypoint node guardianangel:latest test/tenancy.mjs
```

`test/ui-smoke.mjs` drives Chrome or Edge through every console page and dialog (set `UI_SHOTS=<folder>` to save screenshots).

## Honest limits

- Multi-tenancy uses the silo model: one instance per organisation (see [docs/multi-tenancy.md](docs/multi-tenancy.md)). It isolates tenants strongly, but each tenant costs one container, and there is no cross-tenant reporting.
- OpenAI-compatible API with ~20 built-in provider types plus any OpenAI-compatible endpoint.
- One instance per database (SQLite on a block disk); no horizontal scaling yet.
- SSO is OpenID Connect; SAML-only identity providers need an OIDC bridge.
- Automatic manifest edits: npm, PyPI requirements, Maven, Gradle, NuGet. AI patches are limited to one file and 80 lines and must pass verification.
- Repository tests run in the isolated runner container (Compose and Kubernetes). Cloudflare Containers run a single container, so there the crew does not execute repository code: fixes are verified by feature inventory and flagged for review.
- PII detection is pattern-based: it finds identifiers (SIN, health card, passport, card numbers, emails…), not names or street addresses. For Canadian deployments see [docs/privacy-canada.md](docs/privacy-canada.md).
- No tool can promise "all vulnerabilities fixed". GuardianAngel promises that nothing it ships broke the behaviour it could observe, and shows you the evidence.

## Roadmap

Ideas we'd love help with — see [issues](https://github.com/vvipinthomas/GuardianAngel/issues):

- PostgreSQL storage and multiple replicas
- SAML 2.0 and SCIM user provisioning
- Budget alerts to Slack / Teams and soft limits
- More automatic fix ecosystems (Go modules, Cargo, Composer, Bundler)
- HashiCorp Vault Transit and PKCS#11 HSM key slots
- Signed container images and SLSA provenance on every release

## Contributing

GuardianAngel is built in the open and contributions of every size are welcome — code, docs, translations, threat models and bug reports. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and look for issues labelled **good first issue**. By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). How decisions are made, and how AI-assisted contributions are handled, is in [GOVERNANCE.md](GOVERNANCE.md).

**Found a vulnerability?** Please don't open a public issue — report it privately via [GitHub security advisories](https://github.com/vvipinthomas/GuardianAngel/security/advisories/new). See [SECURITY.md](SECURITY.md).

If GuardianAngel helps you, a ⭐ helps others find it.

## License

[Apache License 2.0](LICENSE). Use it, change it, ship it — commercially or not.
