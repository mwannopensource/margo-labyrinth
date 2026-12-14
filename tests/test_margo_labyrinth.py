"""Comprehensive unit and async integration tests for margo-labyrinth."""
from __future__ import annotations

import asyncio
import json
import struct
from pathlib import Path

from margo_labyrinth.honeytokens import HoneytokenEngine
from margo_labyrinth.http_tarpit import AsyncHttpTarpit, HttpTarpitConfig
from margo_labyrinth.labyrinth import parse_depth, render_route
from margo_labyrinth.pg_decoy import AsyncPostgresDecoy, PgDecoyConfig

SECRET = b"0123456789abcdef0123456789abcdef"


def test_honeytoken_determinism_and_cross_ip_replay_correlation() -> None:
    engine = HoneytokenEngine(secret=SECRET, prefix="mlab")
    bundle_a = engine.issue_bundle("198.51.100.10")
    bundle_a2 = engine.issue_bundle("198.51.100.10")
    assert bundle_a == bundle_a2
    assert bundle_a["api_key"].startswith("mlab_live_")
    assert bundle_a["postgres_pass"].startswith("mlab_pg_")

    # Forged signature must never validate
    forged = f"mlab_live_{bundle_a['tag']}_0000000000000000"
    assert engine.verify_and_correlate(forged, "203.0.113.99") == []

    # Valid token replayed from different proxy IP must correlate back to origin IP
    hits = engine.verify_and_correlate(f"Authorization: Bearer {bundle_a['api_key']}", "203.0.113.99")
    assert len(hits) == 1
    assert hits[0].kind == "api_key"
    assert hits[0].origin_ip == "198.51.100.10"
    assert hits[0].replayed_from_different_ip is True


def test_labyrinth_routes_render_deterministic_decoys_and_depth() -> None:
    engine = HoneytokenEngine(secret=SECRET, prefix="mlab")
    assert parse_depth("/_labyrinth/archive-chronicle/canonical-namespace-d7-a1b2c3d4/") == 7
    assert parse_depth("/_labyrinth/") == 0

    env_resp = render_route(secret=SECRET, tokens=engine, prefix="/_labyrinth", host="demo.example", path="/.env", client_ip="198.51.100.10")
    assert env_resp.kind == "honey_env"
    assert b"DATABASE_URL=postgres://" in env_resp.body
    assert b"mlab_pg_" in env_resp.body

    git_resp = render_route(secret=SECRET, tokens=engine, prefix="/_labyrinth", host="demo.example", path="/.git/config", client_ip="198.51.100.10")
    assert git_resp.kind == "honey_git"
    assert b"mlab_sec_" in git_resp.body

    html_resp = render_route(secret=SECRET, tokens=engine, prefix="/_labyrinth", host="demo.example", path="/_labyrinth/a/b-d3-deadbeef/", client_ip="198.51.100.10")
    assert html_resp.kind == "maze_html"
    assert html_resp.depth == 3
    assert b"-d4-" in html_resp.body


def test_http_tarpit_slot_overflow_returns_tiny_429_and_correlates_replay(tmp_path: Path) -> None:
    async def _scenario() -> None:
        log_file = tmp_path / "events.jsonl"
        engine = HoneytokenEngine(secret=SECRET, prefix="mlab")
        tarpit = AsyncHttpTarpit(
            secret=SECRET,
            tokens=engine,
            config=HttpTarpitConfig(
                host="127.0.0.1",
                port=0,
                max_slots_per_ip=1,
                base_drip_sec=0.15,
                max_drip_sec=0.25,
                log_path=log_file,
            ),
        )
        port = await tarpit.start()
        try:
            async def _req(path: str, ip: str, extra_header: str = "") -> bytes:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                req = f"GET {path} HTTP/1.1\r\nHost: demo.example\r\nX-Forwarded-For: {ip}\r\n{extra_header}\r\n"
                writer.write(req.encode("ascii"))
                await writer.drain()
                data = await reader.read()
                writer.close()
                await writer.wait_closed()
                return data

            # Fetch decoy .env from IP-A
            env_raw = await _req("/.env", "198.51.100.10")
            assert env_raw.startswith(b"HTTP/1.1 200 OK")
            token_line = [ln for ln in env_raw.decode().splitlines() if ln.startswith("INTERNAL_API_TOKEN=")][0]
            stolen_token = token_line.split("=", 1)[1].strip()

            # Concurrency overflow: 2 simultaneous requests from IP-B with max_slots_per_ip=1
            res1, res2 = await asyncio.gather(
                _req("/_labyrinth/test-d1-aaaa/", "203.0.113.55", f"Authorization: Bearer {stolen_token}\r\n"),
                _req("/_labyrinth/test-d1-bbbb/", "203.0.113.55"),
            )
            statuses = sorted([res1.split(b"\r\n", 1)[0], res2.split(b"\r\n", 1)[0]])
            assert b"HTTP/1.1 200 OK" in statuses
            assert b"HTTP/1.1 429 Too Many Requests" in statuses
            assert tarpit.stats()["total_overflow_429"] == 1

            # Verify JSONL recorded cross-IP replay
            events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            assert any(
                any(r["cross_ip_replay"] and r["origin_ip"] == "198.51.100.10" for r in ev.get("replays", []))
                for ev in events
            )
        finally:
            await tarpit.stop()

    asyncio.run(_scenario())


def test_postgres_wire_decoy_captures_honeytoken_password_replay(tmp_path: Path) -> None:
    async def _scenario() -> None:
        log_file = tmp_path / "pg.jsonl"
        engine = HoneytokenEngine(secret=SECRET, prefix="mlab")
        bundle = engine.issue_bundle("198.51.100.44")

        decoy = AsyncPostgresDecoy(
            tokens=engine,
            config=PgDecoyConfig(host="127.0.0.1", port=0, auth_delay_sec=0.02, log_path=log_file),
        )
        port = await decoy.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            # Send SSLRequest first
            writer.write(struct.pack("!II", 8, 80877103))
            await writer.drain()
            assert await reader.readexactly(1) == b"N"

            # Send StartupMessage (protocol 3.0 = 196608)
            params = b"user\x00svc_app_ro\x00database\x00app_prod\x00\x00"
            writer.write(struct.pack("!II", 8 + len(params), 196608) + params)
            await writer.drain()

            # Expect AuthenticationCleartextPassword (`R`, len=8, code=3)
            auth_req = await reader.readexactly(9)
            assert auth_req == b"R" + struct.pack("!II", 8, 3)

            # Send stolen honeytoken password
            pw_bytes = bundle["postgres_pass"].encode("utf-8") + b"\x00"
            writer.write(b"p" + struct.pack("!I", 4 + len(pw_bytes)) + pw_bytes)
            await writer.drain()

            err_resp = await reader.read()
            assert err_resp.startswith(b"E")
            assert b"28P01" in err_resp
            writer.close()
            await writer.wait_closed()

            # Allow handler finally block to flush JSONL
            await asyncio.sleep(0.05)
            events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            assert len(events) == 1
            assert events[0]["user"] == "svc_app_ro"
            assert events[0]["replays"][0]["kind"] == "postgres_pass"
            assert events[0]["replays"][0]["origin_ip"] == "198.51.100.44"
            assert events[0]["replays"][0]["cross_ip_replay"] is True
        finally:
            await decoy.stop()

    asyncio.run(_scenario())
