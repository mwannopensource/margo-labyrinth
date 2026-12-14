"""Single-threaded asyncio HTTP tarpit with bounded per-IP slots and 60-byte 429 overflow protection."""
from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from margo_labyrinth.honeytokens import HoneytokenEngine
from margo_labyrinth.labyrinth import render_route

_OVERFLOW_RESPONSE = (
    b"HTTP/1.1 429 Too Many Requests\r\n"
    b"Content-Type: text/plain\r\n"
    b"Retry-After: 30\r\n"
    b"Content-Length: 18\r\n"
    b"Connection: close\r\n\r\n"
    b"Rate limit active\n"
)


@dataclass(frozen=True)
class HttpTarpitConfig:
    """Configuration for the bounded asyncio HTTP labyrinth server."""

    host: str = "127.0.0.1"
    port: int = 8088
    prefix: str = "/_labyrinth"
    max_global_slots: int = 256
    max_slots_per_ip: int = 4
    base_drip_sec: float = 0.6
    max_drip_sec: float = 6.0
    chunk_size: int = 512
    log_path: Path | None = None
    db_advertised_host: str = "127.0.0.1"
    db_advertised_port: int = 5432


class AsyncHttpTarpit:
    """Zero-dependency asyncio HTTP tarpit that prevents slot-overflow egress cannons."""

    def __init__(self, secret: bytes, tokens: HoneytokenEngine, config: HttpTarpitConfig) -> None:
        self._secret = secret
        self._tokens = tokens
        self._cfg = config
        self._global_active = 0
        self._ip_active: dict[str, int] = defaultdict(int)
        self._total_served = 0
        self._total_overflow_429 = 0
        self._server: asyncio.AbstractServer | None = None

    def stats(self) -> dict[str, Any]:
        return {
            "ok": True,
            "active_slots": self._global_active,
            "max_global_slots": self._cfg.max_global_slots,
            "active_ips": sum(1 for v in self._ip_active.values() if v > 0),
            "total_served": self._total_served,
            "total_overflow_429": self._total_overflow_429,
        }

    def _log_event(self, event: dict[str, Any]) -> None:
        if self._cfg.log_path is None:
            return
        self._cfg.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._cfg.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def _try_acquire(self, ip: str) -> bool:
        if self._global_active >= self._cfg.max_global_slots:
            return False
        if self._ip_active[ip] >= self._cfg.max_slots_per_ip:
            return False
        self._global_active += 1
        self._ip_active[ip] += 1
        return True

    def _release(self, ip: str) -> None:
        self._global_active = max(0, self._global_active - 1)
        remaining = max(0, self._ip_active.get(ip, 0) - 1)
        if remaining == 0:
            self._ip_active.pop(ip, None)
        else:
            self._ip_active[ip] = remaining

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        acquired = False
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            writer.close()
            return

        try:
            head_text = raw_head.decode("latin-1", errors="replace")
            lines = head_text.split("\r\n")
            req_parts = lines[0].split(" ")
            method = req_parts[0] if len(req_parts) >= 1 else "GET"
            path = req_parts[1] if len(req_parts) >= 2 else "/"
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            client_ip = headers.get("x-forwarded-for", "").split(",", 1)[0].strip() or peer_ip
            host = headers.get("host", "localhost")
            ua = headers.get("user-agent", "")[:240]

            if path == "/_health":
                payload = json.dumps(self.stats()).encode("utf-8")
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + payload
                )
                await writer.drain()
                return

            # Scan request line & headers for any replayed honeytokens.
            replays = self._tokens.verify_and_correlate(head_text, client_ip)

            if not self._try_acquire(client_ip):
                self._total_overflow_429 += 1
                writer.write(_OVERFLOW_RESPONSE)
                await writer.drain()
                self._log_event({
                    "ts": round(time.time(), 3),
                    "protocol": "http",
                    "ip": client_ip,
                    "method": method,
                    "path": path[:200],
                    "status": 429,
                    "kind": "slot_overflow_429",
                    "replays": self._tokens.serialize_hits(replays),
                })
                return

            acquired = True
            self._total_served += 1
            decoy = render_route(
                secret=self._secret,
                tokens=self._tokens,
                prefix=self._cfg.prefix,
                host=host,
                path=path,
                client_ip=client_ip,
                db_advertised_host=self._cfg.db_advertised_host,
                db_advertised_port=self._cfg.db_advertised_port,
            )

            drip_sec = min(self._cfg.max_drip_sec, self._cfg.base_drip_sec * (1.0 + 0.35 * min(decoy.depth, 12)))
            head = (
                f"HTTP/1.1 {decoy.status} OK\r\n"
                f"Content-Type: {decoy.content_type}\r\n"
                f"Content-Length: {len(decoy.body)}\r\n"
                f"X-Robots-Tag: noindex, nofollow\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(head)
            await writer.drain()

            chunks = [decoy.body[i : i + self._cfg.chunk_size] for i in range(0, len(decoy.body), self._cfg.chunk_size)] or [b""]
            delay = drip_sec / max(1, len(chunks))
            for chunk in chunks:
                if delay > 0:
                    await asyncio.sleep(delay)
                writer.write(chunk)
                await writer.drain()

            self._log_event({
                "ts": round(time.time(), 3),
                "protocol": "http",
                "ip": client_ip,
                "host": host[:120],
                "method": method,
                "path": path[:200],
                "ua": ua,
                "status": decoy.status,
                "kind": decoy.kind,
                "depth": decoy.depth,
                "drip_sec": round(drip_sec, 3),
                "honeytoken_tag": decoy.honeytoken_tag,
                "replays": self._tokens.serialize_hits(replays),
            })
        except (ConnectionResetError, BrokenPipeError, asyncio.TimeoutError):
            pass
        finally:
            if acquired:
                self._release(client_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self._cfg.host, self._cfg.port)
        sock = self._server.sockets[0]
        return int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
