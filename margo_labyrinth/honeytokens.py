"""Deterministic per-IP HMAC honeytoken issuer and cross-IP / cross-protocol replay correlator."""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

_DEFAULT_PREFIX = "mlab"
_MAX_LEDGER_ENTRIES = 4096


def _hmac_hex(secret: bytes, label: str, length: int = 16) -> str:
    return hmac.new(secret, label.encode("utf-8", errors="ignore"), hashlib.sha256).hexdigest()[:length]


@dataclass(frozen=True)
class TokenHit:
    """Verified honeytoken match recovered from an HTTP header, body, or wire protocol."""

    kind: str
    tag: str
    origin_ip: str | None
    replayed_from_different_ip: bool


class HoneytokenEngine:
    """Issues deterministic per-IP synthetic credentials and correlates cross-IP replays."""

    def __init__(self, secret: bytes, prefix: str = _DEFAULT_PREFIX) -> None:
        if len(secret) < 16:
            raise ValueError("Honeytoken HMAC secret must be at least 16 bytes")
        clean_prefix = re.sub(r"[^a-z0-9]", "", prefix.lower()) or _DEFAULT_PREFIX
        self._secret = secret
        self._prefix = clean_prefix
        self._tag_to_ip: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
            ("api_key", re.compile(rf"\b{re.escape(clean_prefix)}_live_([0-9a-f]{{8}})_([0-9a-f]{{16}})\b")),
            ("postgres_pass", re.compile(rf"\b{re.escape(clean_prefix)}_pg_([0-9a-f]{{8}})_([0-9a-f]{{12}})\b")),
            ("service_secret", re.compile(rf"\b{re.escape(clean_prefix)}_sec_([0-9a-f]{{8}})_([0-9a-f]{{12}})\b")),
        )

    def ip_tag(self, ip: str) -> str:
        """Stable 8-hex-char HMAC tag identifying an origin IP without storing plaintext IP in the token."""
        return _hmac_hex(self._secret, f"ip-tag|{(ip or '').strip()}", 8)

    def issue_bundle(self, ip: str) -> dict[str, str]:
        """Issue a correlated set of synthetic API, Postgres, and service honeytokens for `ip`."""
        clean_ip = (ip or "unknown").strip()
        tag = self.ip_tag(clean_ip)
        self._remember(tag, clean_ip)
        return {
            "tag": tag,
            "api_key": f"{self._prefix}_live_{tag}_{_hmac_hex(self._secret, f'sig|api_key|{tag}', 16)}",
            "postgres_pass": f"{self._prefix}_pg_{tag}_{_hmac_hex(self._secret, f'sig|postgres_pass|{tag}', 12)}",
            "service_secret": f"{self._prefix}_sec_{tag}_{_hmac_hex(self._secret, f'sig|service_secret|{tag}', 12)}",
        }

    def _remember(self, tag: str, ip: str) -> None:
        if tag in self._tag_to_ip:
            self._tag_to_ip.move_to_end(tag)
        else:
            self._tag_to_ip[tag] = (ip, time.time())
        while len(self._tag_to_ip) > _MAX_LEDGER_ENTRIES:
            self._tag_to_ip.popitem(last=False)

    def verify_and_correlate(self, payload: str, current_ip: str) -> list[TokenHit]:
        """Scan arbitrary text (HTTP headers, body, SQL auth) for valid issued honeytokens."""
        if not payload:
            return []
        hits: list[TokenHit] = []
        seen: set[tuple[str, str]] = set()
        for kind, pat in self._patterns:
            sig_len = 16 if kind == "api_key" else 12
            for match in pat.finditer(payload):
                tag, sig = match.group(1), match.group(2)
                expected = _hmac_hex(self._secret, f"sig|{kind}|{tag}", sig_len)
                if not hmac.compare_digest(sig, expected):
                    continue
                if (kind, tag) in seen:
                    continue
                seen.add((kind, tag))
                origin_entry = self._tag_to_ip.get(tag)
                origin_ip = origin_entry[0] if origin_entry else None
                cross_ip = bool(origin_ip and current_ip and origin_ip != current_ip)
                hits.append(
                    TokenHit(
                        kind=kind,
                        tag=tag,
                        origin_ip=origin_ip,
                        replayed_from_different_ip=cross_ip,
                    )
                )
        return hits

    def serialize_hits(self, hits: list[TokenHit]) -> list[dict[str, Any]]:
        """Convert TokenHit records to JSON-safe dicts for structured telemetry logs."""
        return [
            {
                "kind": h.kind,
                "tag": h.tag,
                "origin_ip": h.origin_ip,
                "cross_ip_replay": h.replayed_from_different_ip,
            }
            for h in hits
        ]
