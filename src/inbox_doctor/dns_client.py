"""Pure-stdlib DNS-over-HTTPS (DoH) client and mock client for offline tests."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Mapping, Protocol

TYPE_CODES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}

DOH_ENDPOINTS: tuple[str, ...] = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


class DNSClient(Protocol):
    """Minimal DNS query interface returning normalized record strings."""

    def query(self, name: str, rtype: str) -> list[str]:
        ...


def _normalize_txt_data(raw: str) -> str:
    """Join multi-chunk quoted TXT strings into one contiguous value."""
    text = raw.strip()
    if '"' not in text:
        return text
    chunks: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False
    for ch in text:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            if in_quotes:
                chunks.append("".join(current))
                current = []
                in_quotes = False
            else:
                in_quotes = True
            continue
        if in_quotes:
            current.append(ch)
    if current:
        chunks.append("".join(current))
    return "".join(chunks) if chunks else text.replace('"', "")


class DoHDNSClient:
    """Zero-dependency DNS-over-HTTPS client using Google DNS with Cloudflare fallback."""

    def __init__(
        self,
        timeout: float = 6.0,
        endpoints: tuple[str, ...] = DOH_ENDPOINTS,
    ) -> None:
        self.timeout = timeout
        self.endpoints = endpoints
        self._cache: dict[tuple[str, str], list[str]] = {}

    def query(self, name: str, rtype: str) -> list[str]:
        norm_name = name.strip().rstrip(".").lower()
        norm_type = rtype.strip().upper()
        key = (norm_name, norm_type)
        if key in self._cache:
            return list(self._cache[key])

        expected_code = TYPE_CODES.get(norm_type)
        params = urllib.parse.urlencode({"name": norm_name, "type": norm_type})
        last_error: Exception | None = None

        for endpoint in self.endpoints:
            url = f"{endpoint}?{params}"
            req = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/dns-json",
                    "User-Agent": "inbox-doctor/0.1.0",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                status = payload.get("Status", 0)
                if status not in (0, 3):  # 0=NOERROR, 3=NXDOMAIN
                    continue
                answers = payload.get("Answer") or []
                results: list[str] = []
                for ans in answers:
                    ans_type = ans.get("type")
                    if expected_code is not None and ans_type != expected_code:
                        continue
                    data = str(ans.get("data") or "")
                    if norm_type == "TXT":
                        results.append(_normalize_txt_data(data))
                    elif norm_type in ("CNAME", "PTR", "NS"):
                        results.append(data.strip().rstrip(".").lower())
                    else:
                        results.append(data.strip())
                self._cache[key] = results
                return list(results)
            except Exception as exc:  # pragma: no cover - network fallback path
                last_error = exc
                continue

        if last_error is not None:
            raise RuntimeError(f"DoH query failed for {norm_name} {norm_type}: {last_error}") from last_error
        self._cache[key] = []
        return []


class MockDNSClient:
    """Case-insensitive in-memory DNS client for deterministic offline testing."""

    def __init__(self, records: Mapping[tuple[str, str], list[str]] | None = None) -> None:
        self.records: dict[tuple[str, str], list[str]] = {}
        self.queries: list[tuple[str, str]] = []
        if records:
            for (name, rtype), values in records.items():
                norm_key = (name.strip().rstrip(".").lower(), rtype.strip().upper())
                self.records[norm_key] = list(values)

    def query(self, name: str, rtype: str) -> list[str]:
        norm_key = (name.strip().rstrip(".").lower(), rtype.strip().upper())
        self.queries.append(norm_key)
        return list(self.records.get(norm_key, []))
