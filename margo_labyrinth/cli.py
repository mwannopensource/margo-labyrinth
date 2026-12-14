"""Unified CLI entrypoint for running the HTTP labyrinth and optional Postgres wire decoy."""
from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import signal
import sys
from pathlib import Path

from margo_labyrinth.honeytokens import HoneytokenEngine
from margo_labyrinth.http_tarpit import AsyncHttpTarpit, HttpTarpitConfig
from margo_labyrinth.pg_decoy import AsyncPostgresDecoy, PgDecoyConfig


async def _run(args: argparse.Namespace) -> None:
    raw_secret = os.environ.get("MARGO_LABYRINTH_SECRET", "").encode("utf-8")
    secret = raw_secret if len(raw_secret) >= 16 else secrets.token_bytes(32)
    tokens = HoneytokenEngine(secret=secret, prefix=args.token_prefix)

    http_tarpit = AsyncHttpTarpit(
        secret=secret,
        tokens=tokens,
        config=HttpTarpitConfig(
            host=args.http_host,
            port=args.http_port,
            prefix=args.prefix,
            max_global_slots=args.max_slots,
            max_slots_per_ip=args.max_slots_per_ip,
            base_drip_sec=args.base_drip,
            max_drip_sec=args.max_drip,
            log_path=args.log_file,
            db_advertised_host=args.db_host,
            db_advertised_port=args.pg_port or 5432,
        ),
    )
    bound_http = await http_tarpit.start()
    print(f"[margo-labyrinth] HTTP tarpit listening on http://{args.http_host}:{bound_http} (prefix={args.prefix})", flush=True)

    pg_decoy: AsyncPostgresDecoy | None = None
    if args.pg_port > 0:
        pg_decoy = AsyncPostgresDecoy(
            tokens=tokens,
            config=PgDecoyConfig(
                host=args.pg_host,
                port=args.pg_port,
                auth_delay_sec=args.pg_delay,
                log_path=args.log_file,
            ),
        )
        bound_pg = await pg_decoy.start()
        print(f"[margo-labyrinth] Postgres wire decoy listening on {args.pg_host}:{bound_pg}", flush=True)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    await stop_event.wait()
    await http_tarpit.stop()
    if pg_decoy is not None:
        await pg_decoy.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Margo Labyrinth: zero-LLM asyncio scraper tarpit and honeytoken decoy.")
    parser.add_argument("--http-host", default=os.environ.get("MARGO_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--http-port", type=int, default=int(os.environ.get("MARGO_HTTP_PORT", "8088")))
    parser.add_argument("--prefix", default=os.environ.get("MARGO_PREFIX", "/_labyrinth"))
    parser.add_argument("--token-prefix", default=os.environ.get("MARGO_TOKEN_PREFIX", "mlab"))
    parser.add_argument("--max-slots", type=int, default=256)
    parser.add_argument("--max-slots-per-ip", type=int, default=4)
    parser.add_argument("--base-drip", type=float, default=0.6)
    parser.add_argument("--max-drip", type=float, default=6.0)
    parser.add_argument("--db-host", default=os.environ.get("MARGO_DB_HOST", "db.internal"))
    parser.add_argument("--pg-host", default=os.environ.get("MARGO_PG_HOST", "127.0.0.1"))
    parser.add_argument("--pg-port", type=int, default=int(os.environ.get("MARGO_PG_PORT", "0")), help="Set >0 (e.g. 5432) to enable decoy Postgres listener")
    parser.add_argument("--pg-delay", type=float, default=2.0)
    parser.add_argument("--log-file", type=Path, default=Path(os.environ.get("MARGO_LOG_FILE", "/tmp/margo-labyrinth.jsonl")))
    args = parser.parse_args(argv)
    asyncio.run(_run(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
