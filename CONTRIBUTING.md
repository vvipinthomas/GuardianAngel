# Contributing to GuardianAngel

Thanks for helping! GuardianAngel protects other people's AI traffic, credentials and code, so we hold contributions to a high bar for security and clarity — and we'll help you get there.

## Ways to contribute

- **Report a bug** — open an issue with the bug template. Include version, deployment type and steps.
- **Suggest a feature** — open an issue with the feature template; explain the problem before the solution.
- **Improve docs** — the user guide is `public/guide/index.html`; deployment guides are in `deploy/`.
- **Write code** — look for `good first issue` and `help wanted`. Comment on the issue first so work isn't duplicated.
- **Security research** — see [SECURITY.md](SECURITY.md). Never in public issues.

## Development setup

```bash
git clone https://github.com/<you>/GuardianAngel.git
cd GuardianAngel
npm ci                 # Node.js 22.13+
npm start              # http://localhost:4000 — data in ./data, auto-unlock key in ./keyring
```

Both `data/` and `keyring/` are git-ignored. Never commit anything from them.

### Run the tests

There are two suites:

- `test/e2e.mjs` starts real GuardianAngel processes and the isolated runner against local fakes: an OpenAI-compatible provider, LM Studio and Ollama, an MCP server, an OSV mirror, an OIDC identity provider, SMTP, and Azure/AWS/GCP KMS.
- `test/tenancy.mjs` runs the Cloudflare Worker and its Durable Objects against in-memory fakes, to check tenant isolation.

The scanners the e2e suite exercises are inside the Docker image, so the most faithful run is:

```bash
docker compose build
docker run --rm -v "$PWD:/app:ro" -v /app/node_modules -w /app --entrypoint node guardianangel:latest test/e2e.mjs
docker run --rm -v "$PWD:/app:ro" -w /app --entrypoint node guardianangel:latest test/tenancy.mjs
```

`npm test` runs both locally if you have `git` (scanner-dependent checks need Semgrep, Trivy, Gitleaks and OSV-Scanner on `PATH`).

### Browser smoke test

`test/ui-smoke.mjs` opens every console page and the main dialogs in headless Chrome or Edge against a fresh instance and fails on any script error. Run it whenever you touch `public/`:

```bash
docker run -d --name ga-ui -p 127.0.0.1:4100:4000 -e GA_PUBLIC_URL=http://localhost:4100 -e GA_ALLOWED_HOSTS=localhost:4100 guardianangel:latest
TOKEN=$(docker logs ga-ui 2>&1 | sed -n 's/.*bootstrap token: \([^ │]*\).*/\1/p')
node test/ui-smoke.mjs http://localhost:4100 "$TOKEN" "$(command -v google-chrome)" /tmp/ga-chrome
docker rm -f ga-ui
```

Set `UI_SHOTS=/some/folder` to save a 1280×900 screenshot of every page and dialog, which helps when reviewing layout changes.

### Scan before you push

CI runs these on every pull request; running them locally saves a round trip:

```bash
docker run --rm -v "$PWD:/src:ro" --entrypoint sh guardianangel:latest -c '
  cd /src && semgrep scan --config p/javascript --config p/nodejsscan --config p/secrets --error --exclude node_modules --exclude test . &&
  gitleaks dir /src --no-banner && trivy fs --exit-code 1 --scanners vuln,secret,misconfig --skip-dirs node_modules /src &&
  osv-scanner scan source -r /src'
```

## Pull request checklist

- [ ] One focused change per PR, with a clear description of the problem and the fix.
- [ ] Tests added or updated in `test/e2e.mjs` (or `test/tenancy.mjs` for the Cloudflare Worker) for new behaviour, and both suites pass.
- [ ] No new runtime dependency without discussion in an issue first (we currently have three).
- [ ] Every SQL statement uses bound parameters; every user-visible string is escaped (`h```).
- [ ] No secrets, tokens, real customer data or personal information in code, tests, fixtures or screenshots.
- [ ] Security-relevant changes (auth, crypto, keystore, guardrails, sandboxing) explain the threat model in the PR.
- [ ] User-facing changes update the user guide and, if relevant, `README.md` and `CHANGELOG.md`.
- [ ] Commits are signed off (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).

## Code style

- Plain modern JavaScript (ES modules), no build step, no framework. Keep the console CSP-strict: no inline scripts or styles.
- Small, explicit functions; comments explain *why*, not *what*.
- Fail closed: when unsure, block and explain to the user what to do next.
- Error messages tell people what happened and what to do, in plain language.

## AI-assisted contributions

You may use AI tools. You are responsible for every line you submit: understand it, test it, and make sure it doesn't include code you have no right to contribute. Say in the PR description if a substantial part was AI-generated. See [GOVERNANCE.md](GOVERNANCE.md#ai-assisted-contributions).

## Reviews and merging

A maintainer reviews every PR. Changes to `src/auth.js`, `src/sso.js`, `src/keystore.js`, `src/kms.js`, `src/crypto.js`, `src/gateway/guardrails.js` and `.github/` need two approvals. We squash-merge with a descriptive title.

Thank you for making AI safer to use. 💛
