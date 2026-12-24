"""Tiny urllib wrapper: GET with retry/backoff, GitHub headers, Link-header pagination."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from email.message import Message

UA = "cve2rule/0.1"


def _backoff(err: urllib.error.HTTPError | None, attempt: int) -> float:
    try:
        return float(err.headers.get("Retry-After"))  # type: ignore[union-attr, arg-type]
    except (AttributeError, TypeError, ValueError):
        return 5.0 * (attempt + 1)


def fetch(url: str, headers: dict | None = None, timeout: int = 60, retries: int = 4) -> tuple[bytes | None, Message]:
    """GET url -> (body, headers). A 404 returns (None, empty headers); 429/5xx and network errors are retried."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, Message()
            if (e.code == 429 or e.code >= 500) and attempt + 1 < retries:
                time.sleep(_backoff(e, attempt))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt + 1 == retries:
                raise
            time.sleep(_backoff(None, attempt))
    raise RuntimeError("unreachable")


def get_json(url: str, headers: dict | None = None, **kw):
    body, _ = fetch(url, headers, **kw)
    return None if body is None else json.loads(body)


def get_text(url: str, headers: dict | None = None, **kw) -> str | None:
    body, _ = fetch(url, headers, **kw)
    return None if body is None else body.decode("utf-8", "replace")


def get_json_pages(url: str | None, headers: dict | None = None):
    """Yield list items across pages linked by `Link: <...>; rel="next"` (GitHub REST style)."""
    while url:
        body, hdrs = fetch(url, headers)
        if body is None:
            return
        yield from json.loads(body)
        m = re.search(r'<([^>]+)>;\s*rel="next"', hdrs.get("Link", ""))
        url = m.group(1) if m else None


def github_headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        h["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    return h
