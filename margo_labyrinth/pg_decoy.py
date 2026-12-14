"""Standalone asyncio PostgreSQL wire-protocol decoy tarpit (zero real database access)."""
from __future__ import annotations

import asyncio
import json
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from margo_labyrinth.honeytokens import HoneytokenEngine

_SSL_REQUEST_CODE = 80877103


@dataclass(frozen=True)
class PgDecoyConfig:
    """Configuration for the air-gapped Postgres wire-protocol tarpit."""

    host: str = "127.0.0.1"
    port: int = 5432
    auth_delay_sec: float = 2.0
    max_connections: int = 64
    log_path: Path | None = None


def parse_startup_params(payload: bytes) -> dict[str, str]:
    """Parse PostgreSQL v3 StartupMessage key/value null-terminated pairs."""
    parts = payload.split(b"\x00")
    params: dict[str, str] = {}
    idx = 0
    while idx + 1 < len(parts):
        k = parts[idx].decode("utf-8", errors="replace").strip()
        v = parts[idx + 1].decode("utf-8", errors="replace").strip()
        if not k:
            break
        params[k[:48]] = v[:128]
        idx += 2
    return params


def build_auth_cleartext_packet() -> bytes:
    """Return PostgreSQL `AuthenticationCleartextPassword` (`R`, len=8, code=3)."""
    return b"R" + struct.pack("!II", 8, 3)


def build_auth_error_packet(username: str) -> bytes:
    """Return PostgreSQL `ErrorResponse` (`E`) for password authentication failure (SQLSTATE 28P01)."""
    clean_user = (username or "postgres")[:64]
    fields = (
        b"SFATAL\x00"
        b"C28P01\x00"
        + f"Mpassword authentication failed for user \"{clean_user}\"\x00".encode("utf-8")
        + b"\x00"
    )
    return b"E" + struct.pack("!I", 4 + len(fields)) + fields


class AsyncPostgresDecoy:
    """Air-gapped PostgreSQL protocol listener that captures usernames & honeytoken password replays."""

    def __init__(self, tokens: HoneytokenEngine, config: PgDecoyConfig) -> None:
        self._tokens = tokens
        self._cfg = config
        self._active = 0
        self._server: asyncio.AbstractServer | None = None

    def _log_event(self, event: dict[str, Any]) -> None:
        if self._cfg.log_path is None:
            return
        self._cfg.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._cfg.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._active >= self._cfg.max_connections:
            writer.close()
            return
        self._active += 1
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        try:
            header = await asyncio.wait_for(reader.readexactly(8), timeout=8.0)
            length, code = struct.unpack("!II", header)
            if code == _SSL_REQUEST_CODE:
                # Decline TLS (`N`) so the client proceeds to plaintext StartupMessage.
                writer.write(b"N")
                await writer.drain()
                header = await asyncio.wait_for(reader.readexactly(8), timeout=8.0)
                length, code = struct.unpack("!II", header)

            if length < 8 or length > 8192:
                return
            body = await asyncio.wait_for(reader.readexactly(length - 8), timeout=8.0)
            params = parse_startup_params(body)
            user = params.get("user", "postgres")
            database = params.get("database", user)

            writer.write(build_auth_cleartext_packet())
            await writer.drain()

            # Read PasswordMessage (`p` + uint32 len + password\0)
            pw_head = await asyncio.wait_for(reader.readexactly(5), timeout=8.0)
            msg_type = pw_head[:1]
            pw_len = struct.unpack("!I", pw_head[1:5])[0]
            password = ""
            if msg_type == b"p" and 5 <= pw_len <= 1024:
                pw_raw = await asyncio.wait_for(reader.readexactly(pw_len - 4), timeout=8.0)
                password = pw_raw.rstrip(b"\x00").decode("utf-8", errors="replace")

            replays = self._tokens.verify_and_correlate(f"{user} {database} {password}", client_ip)
            if self._cfg.auth_delay_sec > 0:
                await asyncio.sleep(self._cfg.auth_delay_sec)
            writer.write(build_auth_error_packet(user))
            await writer.drain()

            self._log_event({
                "ts": round(time.time(), 3),
                "protocol": "postgres",
                "ip": client_ip,
                "user": user,
                "database": database,
                "password_len": len(password),
                "replays": self._tokens.serialize_hits(replays),
            })
        except Exception:
            pass
        finally:
            self._active = max(0, self._active - 1)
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
