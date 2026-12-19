# Canadian personal information in GuardianAngel

This guide is for operators and privacy officers who run GuardianAngel for organisations covered by **PIPEDA**,
**Quebec's Law 25** (Act respecting the protection of personal information in the private sector), Alberta and
British Columbia **PIPA**, and provincial health-information laws such as Ontario's **PHIPA**.

GuardianAngel gives you technical controls. It does not make you compliant on its own: you still need a privacy
officer, a privacy impact assessment for cross-border transfers (Law 25, s. 17), breach procedures and agreements
with your model providers.

## Recommended configuration

| Where | Setting | Why |
|---|---|---|
| Trust → Policy | **Allowed data regions: `canada`** | Prompts go only to providers whose region is in Canada (`ca-central-1`, `ca-west-1`, `canadacentral`, `canadaeast`, `northamerica-northeast1/2`, `ca-toronto-1`, `ca-montreal-1`, or `canada` for a self-hosted model). A provider with **no region set is never used** while a region policy is on. |
| Gateway → Providers | **Region** on every provider | Bedrock's region is read from its endpoint. Set the others yourself, for example `canadacentral` for an Azure OpenAI resource in Canada Central. |
| Trust → Policy | **PII only to zero-retention or local models** | A request that contained personal information can only reach a provider you marked zero-retention, or a local model. |
| Trust → Security policy | **Always pseudonymise personal information** (on by default) | No key can send raw personal information, including keys on the "observe" profile. |
| Trust → Security policy | **Retention period** (default 365 days, at least 30) | Usage records, agent runs, job logs and decided budget requests older than this are deleted every 6 hours. |
| Gateway → Keys | Profile **strict** | Also blocks credentials and prompt injection. |
| Gateway → Guardrails | Your own rules | For example client numbers, file numbers or project names in your own format. |

## What is detected and pseudonymised

Personal information is replaced by a placeholder such as `⟦SIN_1⟧` before the request leaves. The provider never
sees the real value, and the value is put back in the reply the user receives. This applies to chat messages, the
arguments of earlier tool calls in the conversation, and embeddings. Embeddings are never restored, because there is
no reply text.

| Type | Detected when |
|---|---|
| Social Insurance Number | 9 digits that pass the SIN check (Luhn, not starting with 0 or 8), or any 9 digits after a label such as `SIN`, `social insurance number`, `NAS`, `numéro d'assurance sociale` |
| Health card numbers | Ontario OHIP with version code (`1234-567-890-AB`), Quebec RAMQ (`ABCD 1234 5678`), British Columbia PHN (mod-11 check), or any number after `health card`, `OHIP`, `PHN`, `carte d'assurance maladie`, `carte soleil`, `RAMQ`… |
| Passport | After `passport` or `passeport` |
| Driver's licence | Ontario and Quebec formats, or after `driver's licence`, `DL#` or `permis de conduire` |
| Bank account | `transit-institution-account` (`12345-003-1234567`), or after `account number`, `transit`, `numéro de compte`… |
| Date of birth | A date after `date of birth`, `DOB`, `born`, `date de naissance` or `né le` |
| Postal code | Canadian format (`K1A 0B1`) |
| Also | Email, payment card (Luhn), phone, IBAN, US SSN, IP address |

Labelled values need at least four digits and are taken only when nothing but punctuation (or "is"/"est") sits
between the label and the value. That keeps ordinary order numbers, dates and versions untouched. Try your own
examples in **Gateway → Guardrails → Test**.

**Not detected:** names, street addresses and free-text descriptions of health conditions. No pattern can find these
reliably. Where they matter, keep **PII only to zero-retention or local models** and **Canadian regions** on, so that
whatever is not caught still stays in Canada with a provider that keeps nothing.

## Individual rights

- **Access (PIPEDA 4.9, Law 25 s. 27):** every person can download what GuardianAngel holds about them from **My
  usage → Download my data**. Admins can export it for anyone with `GET /api/users/{id}/export`. The export holds the
  account, keys (no hashes), usage records, budget requests and audit entries, but no secrets.
- **Erasure:** deleting an account revokes its keys and replaces its email with a stable pseudonym in the usage
  records that are kept for cost reporting.
- **Audit log:** entries are kept, because they are the accountability record and are hash-chained and signed, so
  they cannot be edited without detection. They hold email addresses and IP addresses, never prompt content.

## What GuardianAngel stores

| Data | Stored? |
|---|---|
| Prompts and replies through `/v1` | **No.** Only counts, cost, model, latency and guardrail outcomes. The response cache is in memory only. |
| Agent runs (console) | Yes, **sealed at rest** (ML-KEM-768 + X25519, AES-256-GCM), deleted after the retention period |
| Provider, Git, SSO, SMTP and MCP credentials | Sealed at rest |
| Passwords | scrypt hashes |
| Repository code | In the work volume, shared with the isolated runner only |
