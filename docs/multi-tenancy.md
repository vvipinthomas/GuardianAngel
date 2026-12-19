# Multi-tenancy (one silo per organisation)

GuardianAngel serves several organisations (tenants) with the **silo model**. Each tenant gets its own:

| | per tenant |
|---|---|
| Address | `https://<slug>.<your tenant domain>` |
| Server process / container | yes: separate memory, separate crash domain |
| SQLite database | yes |
| Encryption keys | yes. On Cloudflare they are derived per tenant (HKDF) from a root secret that never enters any container. |
| First-admin bootstrap token | yes |
| Backups | yes. On Cloudflare they live under their own R2 prefix `tenants/<slug>/`. |
| Users, SSO, roles, budgets, keys, audit chain | yes: everything inside the app |

No table, cache, key or process is shared between tenants. A bug or a compromise inside one tenant's instance cannot read another tenant's data, because that data and its keys are simply not there. This is the strongest isolation model and the one Canadian privacy regulators expect for health and financial data. It costs more (one container per tenant), and there is no cross-tenant reporting by design.

Inside a tenant, nothing changes: the first admin uses the bootstrap token, then configures SSO, users and policies as in a single install.

## Cloudflare

Requires the Workers Paid plan (Containers).

1. Pick a tenant domain, for example `ga.example.com`, in a zone on your Cloudflare account.
2. In `wrangler.jsonc`, set `"GA_TENANT_DOMAIN": "ga.example.com"` and add the routes:
   ```jsonc
   "routes": [
     { "pattern": "ga.example.com", "custom_domain": true },
     { "pattern": "*.ga.example.com/*", "zone_name": "example.com" }
   ]
   ```
   Then add a proxied wildcard DNS record `*.ga` (AAAA `100::`).
3. Set the secrets:
   ```sh
   npx wrangler secret put GA_MASTER_SECRET    # root of every tenant's keys: 32+ random characters. Keep it in a password manager / HSM.
   npx wrangler secret put GA_PLATFORM_TOKEN   # operator API token: 32+ random characters
   npx wrangler secret put GA_BOOTSTRAP_TOKEN  # required by the config; unused in multi-tenant mode (any random value)
   ```
4. Recommended: put **Cloudflare Access** in front of `ga.example.com/platform/*` and set `GA_ACCESS_TEAM_DOMAIN` (e.g. `yourteam.cloudflareaccess.com`) and `GA_ACCESS_AUD` (the application's AUD tag). The operator API then requires both a valid Access login *and* the token, and the audit log records the operator's email.
5. `npm run cf:deploy`

**Losing `GA_MASTER_SECRET` makes every tenant's backups unreadable.** If it leaks, every tenant's keys must be treated as exposed. Store it like a root CA key.

### Operator API

All calls go to `https://ga.example.com/platform/api` with `Authorization: Bearer $GA_PLATFORM_TOKEN`.

| Call | Effect |
|---|---|
| `GET /tenants` | list organisations |
| `POST /tenants` with `{"slug":"acme","name":"Acme Ltd"}` | create an organisation. The response contains its URL and **bootstrap token**: send it to the customer's admin over a secure channel. |
| `POST /tenants/acme/suspend` | block all access at once. Data is kept. |
| `POST /tenants/acme/resume` | restore access |
| `DELETE /tenants/acme?confirm=acme` | **permanently** delete: stops the container and erases all its backups and state. Use it for the end of a contract or an erasure request. |
| `GET /audit` | hash-chained log of every operator action, with integrity verification |

```sh
curl -sS https://ga.example.com/platform/api/tenants \
  -H "Authorization: Bearer $GA_PLATFORM_TOKEN" -H 'content-type: application/json' \
  -d '{"slug":"acme","name":"Acme Ltd"}'
```

The API locks out an IP address for 15 minutes after 10 failed attempts. Slugs are 3–32 lowercase letters, digits or single dashes. Reserved names such as `www`, `admin` and `api` are refused. A slug that is deleted and re-created gets a new identity and new keys, so the old backups can never be opened by the new tenant.

### How isolation is enforced (defence in depth)

1. **Routing.** The Worker derives the tenant only from the host name and its registry. It strips every client-supplied `x-ga-*` header and refuses unknown, suspended or deleted tenants.
2. **Instance binding.** Each Durable Object is named `tenant:<slug>`. It refuses requests for any other slug, and it pins the tenant's id on first use. The single-instance object never accepts tenant headers.
3. **Keys.** A container receives only its own derived master secret and bootstrap token. It never receives the root secret, the platform token or another tenant's values.
4. **Storage.** Backups are written to and restored from the tenant's own R2 prefix only. Deletion refuses to run without a tenant prefix.
5. **Internal endpoints.** `/_ga/*` is dropped at the edge and needs a per-instance random token.
6. **Operator plane.** It is served only on the operator host, needs a token (plus Cloudflare Access when configured) and is rate limited. Every action is recorded in a tamper-evident hash chain.

`test/tenancy.mjs` checks each of these points (`npm test`, and in CI).

## Docker Compose (self-hosted)

Run one Compose **project** per tenant. The commands below use `openssl` for random tokens. On Windows PowerShell, generate one with `$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ($b | % { $_.ToString('x2') }) -join ''` instead, and write `.env` files with `Set-Content -Encoding ascii`. Each project has its own containers, volumes (`ga-<slug>_ga-data`, …) and network.

```sh
mkdir -p tenants && umask 077
cat > tenants/acme.env <<EOF
GA_PORT=4101
GA_PUBLIC_URL=https://acme.ga.example.com
GA_ALLOWED_HOSTS=acme.ga.example.com
GA_TRUST_PROXY=1
GA_RUNNER_TOKEN=$(openssl rand -hex 32)
EOF
docker compose -p ga-acme --env-file tenants/acme.env up -d
```

Give each tenant a different `GA_PORT`, and route host names to ports in your TLS proxy, for example with Caddy:

```
acme.ga.example.com { reverse_proxy 127.0.0.1:4101 { flush_interval -1 } }
beta.ga.example.com { reverse_proxy 127.0.0.1:4102 { flush_interval -1 } }
```

Suspend with `docker compose -p ga-acme stop`. Delete with `docker compose -p ga-acme down -v` (this removes the volumes, so take a final export first if the contract requires one). For strong isolation between tenants, also use a separate VM or host per tenant.

## Kubernetes

Use one **namespace per tenant**. The manifest's NetworkPolicy only admits the ingress controller, so tenants cannot reach each other inside the cluster.

```sh
T=acme
kubectl create namespace ga-$T
kubectl -n ga-$T create secret generic guardianangel-runner --from-literal=token=$(openssl rand -hex 32)
sed "s/namespace: guardianangel/namespace: ga-$T/" deploy/kubernetes/guardianangel.yaml | kubectl apply -f -
# then an Ingress for $T.ga.example.com → service guardianangel in namespace ga-$T, and GA_PUBLIC_URL / GA_ALLOWED_HOSTS
```

When you use cloud KMS, give each tenant its own key and workload identity, so one tenant's pod cannot decrypt another tenant's data even with cluster-level access to its volume.
