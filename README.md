# Margo Labyrinth

**Zero-LLM, stdlib-only Python `asyncio` AI scraper labyrinth, deterministic per-IP HMAC honeytokens, and air-gapped PostgreSQL wire-protocol decoy tarpit.**

Extracted from [Wannlabs Margo](https://wannlabs.com/margo/) — read our weekly sanitized threat telemetry and engineering write-ups at **[wannlabs.com/research](https://wannlabs.com/research/)** ([RSS](https://wannlabs.com/research/rss.xml)).

---

## Why We Built This

When running small-business sites and self-hosted SaaS behind Caddy, we ran into two problems:

1. **Aggressive RAG & dataset scrapers ignoring `robots.txt`** — including rotating datacenter fleets presenting desktop Chrome User-Agents and traversing dozens of levels deep.
2. **Secret-hunting bots probing `.env`, `.git/config`, and port `5432`** looking for leaked database credentials and API keys.

Most tarpits either spawn a thread per socket (eating RAM) or accidentally blast full HTML pages at line speed when per-IP concurrency caps overflow — turning your own box into an egress cannon.

**Margo Labyrinth** solves both in **pure Python 3.10+ stdlib (`asyncio`) with zero external dependencies**, fitting comfortably inside a **128 MB RAM / read-only** container:

- **Bounded `asyncio` HTTP tarpit:** Stalls aggressive crawlers inside an infinite deterministic HTML/sitemap/JSON maze while capping concurrency per IP — overflow sockets receive a **60-byte `429 Too Many Requests`** instead of wasting your bandwidth.
- **Deterministic per-IP HMAC honeytokens:** Decoy `.env`, `.git/config`, and fake JSON API responses embed cryptographically tagged credentials (`mlab_live_<ip_tag>_<sig>`, `mlab_pg_<ip_tag>_<sig>`). If an attacker steals a decoy `.env` from `IP-A` and replays the credentials from proxy `IP-B`, the HMAC tag links both sessions with 100% precision.
- **Air-gapped PostgreSQL wire-protocol decoy:** Speaks enough of PostgreSQL v3 (`SSLRequest` -> `StartupMessage` -> `AuthenticationCleartextPassword` -> `PasswordMessage` -> `FATAL 28P01`) to capture usernames, target DBs, and replayed honeytoken passwords — without ever touching a real database.
- **Search-engine safe:** Only traffic that ignores `robots.txt` (or probes exploit paths like `/.env` / `/.git/`) is routed into the labyrinth.

---

## Architecture

```
Internet Bot / Scraper
   │
   ├─ Normal user or verified search crawler ──▶ Your Real App (fast, untouched)
   │
   └─ Ignores robots.txt or probes /.env, /.git ──▶ Caddy ──▶ margo-labyrinth (:8088)
                                                                 ├─ Bounded asyncio slots (4/IP)
                                                                 ├─ Overflow ──▶ 60B HTTP 429
                                                                 ├─ Decoy .env / .git / API (HMAC tokens)
                                                                 └─ Infinite deterministic HTML/XML maze
                                                                          │
   Attacker replays stolen decoy Postgres password from Proxy IP-B ───────┼──▶ pg_decoy (:5432)
                                                                          └──▶ Cross-IP HMAC Correlation (JSONL)
```

---

## 60-Second Quickstart

### Run locally (zero `pip install` dependencies)

```bash
git clone https://github.com/mwannopensource/margo-labyrinth.git
cd margo-labyrinth
MARGO_LABYRINTH_SECRET="$(openssl rand -hex 32)" \
  python3 -m margo_labyrinth.cli --http-port 8088 --pg-port 15432 --log-file ./events.jsonl
```

Test it in another terminal:

```bash
# 1. Request a decoy .env as Attacker IP-A
curl -s -H "X-Forwarded-For: 198.51.100.10" http://127.0.0.1:8088/.env

# 2. Replay the stolen API token from a totally different Proxy IP-B
curl -s -H "X-Forwarded-For: 203.0.113.99" \
  -H "Authorization: Bearer <paste_mlab_live_token_here>" \
  http://127.0.0.1:8088/_labyrinth/api/v1/query

# 3. Inspect correlated cross-IP replay telemetry
cat ./events.jsonl
```

### Run with Docker Compose (Read-Only, 128 MB RAM Cap)

```bash
MARGO_LABYRINTH_SECRET="$(openssl rand -hex 32)" docker compose up -d
```

---

## Caddy Integration

See [`examples/Caddyfile`](examples/Caddyfile) for a drop-in reverse-proxy snippet:

1. Disallow your trap prefix (e.g. `/_labyrinth/`) in `robots.txt`.
2. Add one hidden, screen-reader-ignored (`aria-hidden="true" tabindex="-1" rel="nofollow"`) trap link in your HTML footer pointing to `/_labyrinth/index-d1-0001/`.
3. Route `/_labyrinth*`, `/.env*`, and `/.git/*` to `margo-labyrinth:8088` in Caddy.

> **Important:** Always keep your **real** PostgreSQL instance bound strictly to loopback or a private WireGuard/Tailscale interface — never expose a real database on the public port used by `pg_decoy`.

---

## Running Tests

```bash
pytest -v
```

---

## Weekly Telemetry & Credits

Built by **[Wannlabs](https://wannlabs.com/)** in Calgary, Canada as the open-source core of **[Margo](https://wannlabs.com/margo/)**.
Read our weekly sanitized AI Maze findings at **[wannlabs.com/research](https://wannlabs.com/research/)**.

Licensed under the [MIT License](LICENSE).
