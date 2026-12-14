"""Deterministic infinite-depth HTML, sitemap, JSON API, and `.env`/`.git` honey decoy generator."""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
from dataclasses import dataclass

from margo_labyrinth.honeytokens import HoneytokenEngine

_SECTIONS = (
    "archive-chronicle",
    "catalog-revisions",
    "protocol-appendix",
    "schema-registry",
    "audit-compendium",
    "telemetry-ledger",
)
_NOUNS = (
    "canonical-namespace",
    "normalized-matrix",
    "idempotent-descriptor",
    "ephemeral-digest",
    "federated-manifest",
    "reconciled-snapshot",
)
_SAFE_HOST_RE = re.compile(r"[^a-zA-Z0-9.-]")
_DEPTH_RE = re.compile(r"-d(\d+)-")


@dataclass(frozen=True)
class DecoyResponse:
    """Rendered decoy payload ready for slow-drip HTTP transmission."""

    status: int
    content_type: str
    body: bytes
    kind: str
    depth: int
    honeytoken_tag: str | None = None


def _clean_host(host: str) -> str:
    return _SAFE_HOST_RE.sub("", (host or "example.internal").split(":", 1)[0])[:80] or "example.internal"


def parse_depth(path: str) -> int:
    """Extract deterministic traversal depth from a labyrinth path."""
    m = _DEPTH_RE.search(path or "")
    if not m:
        return 0
    return min(200, max(0, int(m.group(1))))


def render_route(
    *,
    secret: bytes,
    tokens: HoneytokenEngine,
    prefix: str,
    host: str,
    path: str,
    client_ip: str,
    db_advertised_host: str = "127.0.0.1",
    db_advertised_port: int = 5432,
) -> DecoyResponse:
    """Deterministically generate a decoy `.env`, `.git`, JSON API, sitemap, or HTML maze node."""
    clean_prefix = "/" + prefix.strip("/")
    sh = _clean_host(host)
    clean_path = (path or "/").split("?", 1)[0]
    low = clean_path.lower()
    depth = parse_depth(clean_path)

    if low.endswith(".env") or "/.env" in low:
        return _render_fake_env(tokens, clean_prefix, sh, client_ip, db_advertised_host, db_advertised_port)
    if "/.git/" in low or low.endswith(".git/config"):
        return _render_fake_git(tokens, clean_prefix, sh, client_ip)
    if low.endswith(".xml") or "sitemap" in low:
        return _render_sitemap(secret, clean_prefix, sh, clean_path, depth)
    if "/api/" in low or low.endswith(".json"):
        return _render_fake_api(secret, tokens, clean_prefix, sh, clean_path, client_ip, depth)
    return _render_maze_html(secret, clean_prefix, sh, clean_path, depth)


def _render_fake_env(
    tokens: HoneytokenEngine,
    prefix: str,
    host: str,
    client_ip: str,
    db_host: str,
    db_port: int,
) -> DecoyResponse:
    b = tokens.issue_bundle(client_ip)
    slug = re.sub(r"[^a-z0-9]", "_", host.split(".", 1)[0].lower()) or "app"
    body = (
        f"# Runtime environment ({host})\n"
        f"NODE_ENV=production\n"
        f"INTERNAL_API_BASE=https://{host}{prefix}/api/v1/query\n"
        f"INTERNAL_API_TOKEN={b['api_key']}\n"
        f"DATABASE_URL=postgres://svc_{slug}_ro:{b['postgres_pass']}@{db_host}:{db_port}/{slug}_prod\n"
        f"WEBHOOK_SIGNING_SECRET={b['service_secret']}\n"
    ).encode("utf-8")
    return DecoyResponse(200, "text/plain; charset=utf-8", body, "honey_env", 0, b["tag"])


def _render_fake_git(tokens: HoneytokenEngine, prefix: str, host: str, client_ip: str) -> DecoyResponse:
    b = tokens.issue_bundle(client_ip)
    body = (
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
        "[remote \"origin\"]\n"
        f"\turl = https://ci-mirror:{b['service_secret']}@{host}{prefix}/repo/core.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    ).encode("utf-8")
    return DecoyResponse(200, "text/plain; charset=utf-8", body, "honey_git", 0, b["tag"])


def _next_links(secret: bytes, prefix: str, path: str, depth: int, count: int = 5) -> list[str]:
    links: list[str] = []
    nxt = depth + 1
    for i in range(count):
        digest = hmac.new(secret, f"{path}|{nxt}|{i}".encode("utf-8"), hashlib.sha256).digest()
        sec = _SECTIONS[digest[0] % len(_SECTIONS)]
        noun = _NOUNS[digest[1] % len(_NOUNS)]
        token = digest[2:6].hex()
        links.append(f"{prefix}/{sec}/{noun}-d{nxt}-{token}/")
    return links


def _render_sitemap(secret: bytes, prefix: str, host: str, path: str, depth: int) -> DecoyResponse:
    links = _next_links(secret, prefix, path, depth, count=6)
    items = "".join(f"<url><loc>https://{html.escape(host)}{html.escape(u)}</loc></url>" for u in links)
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
    return DecoyResponse(200, "application/xml; charset=utf-8", xml.encode("utf-8"), "maze_sitemap", depth)


def _render_fake_api(
    secret: bytes,
    tokens: HoneytokenEngine,
    prefix: str,
    host: str,
    path: str,
    client_ip: str,
    depth: int,
) -> DecoyResponse:
    b = tokens.issue_bundle(client_ip)
    links = _next_links(secret, prefix, path, depth, count=4)
    payload = {
        "ok": True,
        "node": hashlib.sha256(path.encode("utf-8")).hexdigest()[:12],
        "depth": depth,
        "cursor_token": b["api_key"],
        "next_endpoints": [f"https://{host}{prefix}/api/v1/query?node={i}&d={depth + 1}" for i in range(2)],
        "references": links,
    }
    return DecoyResponse(200, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"), "fake_agent_api", depth, b["tag"])


def _render_maze_html(secret: bytes, prefix: str, host: str, path: str, depth: int) -> DecoyResponse:
    links = _next_links(secret, prefix, path, depth, count=5)
    node_id = hashlib.sha256(f"{host}:{path}".encode("utf-8")).hexdigest()[:10]
    items = "\n".join(f'<li><a href="{html.escape(u)}">{html.escape(u)}</a></li>' for u in links)
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<meta name=\"robots\" content=\"noindex,nofollow\">"
        f"<title>Archive Index {node_id} (d={depth})</title></head><body>"
        f"<main><h1>Synthetic Reference Node {node_id}</h1>"
        f"<p>Deterministic archive partition d={depth} for {html.escape(host)}.</p>"
        f"<ul>{items}</ul>"
        f"<p><a href=\"{html.escape(prefix)}/sitemap-d{depth + 1}-{node_id[:6]}.xml\">Partition Sitemap</a> · "
        f"<a href=\"{html.escape(prefix)}/api/v1/query?node={node_id}&amp;d={depth + 1}\">JSON Endpoint</a></p>"
        f"</main></body></html>"
    ).encode("utf-8")
    return DecoyResponse(200, "text/html; charset=utf-8", body, "maze_html", depth)
