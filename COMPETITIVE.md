# Competitive review: where GuardianAngel wins (Dec 2026)

## The market today

| Category | Leaders | The painful gap |
|---|---|---|
| LLM gateways | Portkey (now Palo Alto Networks), Kong AI Gateway, Cloudflare AI Gateway, Bifrost, TrueFoundry | The gateway holds every provider key, and in 2026 it became the target. Widely used open-source gateways shipped chains of critical CVEs (pre-auth SQLi, KEV-listed RCE via MCP stdio endpoints, exploitable default master keys, package supply-chain compromises). Cloudflare is SaaS-only. Kong is heavy if you don't already run Kong. Cost attribution and MCP/agent governance break down across many teams. |
| MCP governance | Docker MCP Gateway, Kong, TrueFoundry, Bifrost, Gravitee | Tool poisoning, rug pulls (a tool silently changes after approval), and injected instructions in tool output. Most gateways proxy tools but don't pin and re-approve definitions. |
| Remediation | Snyk (Remediation Agent, breakability scores), GitHub Copilot Autofix / Dependabot, Renovate, ArmorCode, Root | Detection scaled; remediation didn't. The median time to fully fix a critical vuln is about 43 days. Developers lose hours a week to noisy alerts. Upgrades that break builds stall fixes, especially on legacy apps. Early AI fixers were "enthusiastic and only occasionally right." |

## GuardianAngel's answer: the six most painful problems, solved cheaply and quickly

1. **"Our AI gateway is now our biggest attack surface."** Secure by construction: no default credentials, mandatory admin MFA, prepared SQL only, no process spawning for MCP, host-header allow-list, post-quantum-sealed keys, and a signed audit chain. *Cost: free, self-hosted, one container.*
2. **"We can't send customer data to model providers."** PII is pseudonymised and restored, so answers stay useful while providers see only placeholders. Zero-retention-only routing and region allow-lists cover PIPEDA/FIPPA/GDPR data-residency needs.
3. **"MCP tools are a blind spot."** One approved-tools endpoint per key, hash-pinned definitions, automatic quarantine on change, and poisoning heuristics, with human approval for every tool.
4. **"Fixes break production, so we don't ship them."** Behaviour baseline + feature inventory + **batch-then-bisect** prove every shipped fix preserves what worked. Breaking fixes are isolated and withheld with evidence instead of failing the whole PR.
5. **"Legacy apps can't be touched."** Detection of end-of-life components, a legacy-safe mode with minimal same-major bumps, `overrides`/`dependencyManagement` pins for transitive deps, compensating-control advice where no safe fix exists, and local and air-gapped repos.
6. **"Too slow to roll out across hundreds of repos."** One token imports every repo, clones are cached, webhooks keep repos protected continuously, and jobs run in parallel. Dependency fixes need **no LLM at all** (zero AI cost); AI is used only for code patches and plain-English briefs.

## Where competitors are still stronger (be honest in sales)

- **Provider breadth:** some gateways list 100+ providers; GuardianAngel ships about 20 types plus generic OpenAI-compatible.
- **Raw throughput:** Kong and Bifrost publish much lower gateway overhead. GuardianAngel is one Node process with local SQLite; multi-replica storage is on the roadmap.
- **Breakability intelligence:** Snyk scores upgrade risk from a database of breaking changes. GuardianAngel instead *measures* breakage on your code, which is more reliable for your app but costs test runs.
- **Certifications:** SOC 2 / ISO reports belong to the operating company, not the software.

## Sources
- Check Point Research, *When LLM gateways go wrong*: https://research.checkpoint.com/2026/when-llm-gateways-go-wrong/
- Snyk, *Remediation Agents, Demystified*: https://snyk.io/blog/remediation-agents-demystified/
- Help Net Security, ArmorCode survey (Oct 2026): https://www.helpnetsecurity.com/2026/10/07/software-security-vulnerability-management-survey/
- Root, *Shift Out* report: https://em360tech.com/sites/default/files/2025-12/final-25-root-the-shift-out-report.pdf
- Gravitee, *MCP Server Security*: https://www.gravitee.io/mcp-security-guide.html
- Docker, *MCP Security Explained*: https://www.docker.com/blog/mcp-security-explained/
