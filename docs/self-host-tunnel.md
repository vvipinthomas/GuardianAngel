# Self-host with a public HTTPS address (Docker + Cloudflare Tunnel)

This setup runs the full GuardianAngel, including the isolated test runner, on your own machine or VM. It publishes it at `https://ga.example.com` through a Cloudflare Tunnel:

- It works on any Cloudflare plan, the free plan included. Unlike Cloudflare Containers, it doesn't need Workers Paid.
- You open no inbound ports and have no TLS certificates to manage. The server keeps listening on `127.0.0.1` only.
- The tunnel connects outbound to Cloudflare's edge, with post-quantum key exchange.

You need Docker, `cloudflared` and a domain on Cloudflare.

## 1. Create the tunnel (once)

```sh
cloudflared tunnel login                                    # pick the domain
cloudflared tunnel create guardianangel                     # writes ~/.cloudflared/<tunnel-id>.json
cloudflared tunnel route dns guardianangel ga.example.com   # adds a CNAME to the tunnel
```

Make a **private folder outside the repository** (for example `~/.guardianangel-tunnel`, readable only by you). Copy the credentials JSON into it as `credentials.json`, then add this `config.yml`:

```yaml
tunnel: <tunnel-id>
credentials-file: /etc/cloudflared/credentials.json
ingress:
  - hostname: ga.example.com
    service: http://guardianangel:4000
    originRequest:
      httpHostHeader: ga.example.com
  - service: http_status:404
```

`credentials.json` lets anyone run your tunnel. Never commit it. To revoke it, run `cloudflared tunnel delete guardianangel`.

## 2. Configure `.env`

Start from the README quick start, which creates `GA_RUNNER_TOKEN`, then add:

```sh
GA_PUBLIC_URL=https://ga.example.com
GA_ALLOWED_HOSTS=ga.example.com,localhost:4000,127.0.0.1:4000
GA_TRUST_PROXY=cloudflare
GA_TUNNEL_DIR=/home/you/.guardianangel-tunnel     # Windows: C:/Users/you/.guardianangel-tunnel
```

Use `GA_TRUST_PROXY=cloudflare`, not `1`, behind Cloudflare. Cloudflare *appends* to an `X-Forwarded-For` header that a client sends, so the first entry can be forged. In this mode GuardianAngel reads `CF-Connecting-IP` instead, which Cloudflare's edge always sets itself. Plain-HTTP requests are redirected to HTTPS (308) whatever the zone's "Always Use HTTPS" setting is.

## 3. Start

```sh
docker compose -f docker-compose.yml -f deploy/docker-compose.tunnel.yml up -d --build
docker compose logs guardianangel | grep -A2 "bootstrap token"   # PowerShell: | Select-String "bootstrap token" -Context 0,2
```

Open `https://ga.example.com/app/` **straight away** and create the admin with the one-time token. Until an admin exists, the instance is waiting to be claimed. The token appears only in the server log, so nobody else can claim it, but don't leave it unclaimed.

All three containers restart automatically (`restart: unless-stopped`). On a desktop, set Docker to start when you sign in.

## Recommended hardening

- **Cloudflare Access** on `ga.example.com/app/*` and `/api/*` adds single sign-on and MFA at the edge before anyone reaches the console. Leave `/v1/*`, `/mcp` and `/hooks/*` reachable for API keys and webhooks.
- In the zone's SSL/TLS settings, turn on **Always Use HTTPS** and **HSTS**, and set **Minimum TLS Version 1.2** or higher.
- Use **WAF rate limiting** on `/api/login`, in addition to GuardianAngel's own lockout.
- **Back up** the `ga-data` and `ga-keyring` volumes separately, and create a recovery kit in Trust → Encryption.

## Stop or remove

```sh
docker compose -f docker-compose.yml -f deploy/docker-compose.tunnel.yml down        # stop (data kept)
cloudflared tunnel delete guardianangel                                             # revoke the tunnel
```

Then delete the `ga.example.com` CNAME in the Cloudflare dashboard (DNS → Records).
