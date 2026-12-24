"""NVD CVE API 2.0 - records changed inside the window (scores are often added after publication)."""
from __future__ import annotations

import os
import time
from datetime import datetime
from urllib.parse import urlencode

from ..http import get_json

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def _ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.000")  # UTC; the window may not exceed 120 days


def _cpe_range(m: dict, version: str) -> str:
    """Human-readable affected-version range for one cpeMatch (CPE version ranges, else the pinned version)."""
    lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
    hi = m.get("versionEndIncluding") or m.get("versionEndExcluding")
    if lo or hi:
        parts = []
        if lo:
            parts.append((">= " if m.get("versionStartIncluding") else "> ") + lo)
        if hi:
            parts.append(("<= " if m.get("versionEndIncluding") else "< ") + hi)
        return " ".join(parts)
    return ("= " + version) if version not in ("*", "-", "") else ""  # pinned exact version (parseable)


def parse(cve: dict) -> dict:
    scores = []
    for key in METRICS:
        for m in cve.get("metrics", {}).get(key, []):
            d = m["cvssData"]
            scores.append({"version": d["version"], "score": d["baseScore"], "vector": d["vectorString"],
                           "source": "nvd:" + m.get("source", "")})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    cwes = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    vendors, products, affected = [], [], []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue  # skip "running on"/platform conditions — only actually-affected products
                parts = m.get("criteria", "").split(":")
                if len(parts) <= 5:
                    continue
                vendor, product, ver = parts[3], parts[4], parts[5]
                if vendor not in ("*", "-", "") and vendor not in vendors:
                    vendors.append(vendor)
                if product not in ("*", "-", "") and product not in products:
                    products.append(product)
                rng = _cpe_range(m, ver)
                label = (f"{product} {rng}".strip() if rng else product)
                if label and label not in affected:
                    affected.append(label)
    return {"cve": cve["id"], "scores": scores, "summary": desc, "cwes": cwes,
            "vendors": vendors, "products": products, "affected": affected,
            "published": cve.get("published"), "refs": [r["url"] for r in cve.get("references", [])]}


_SEV_PARAM = {"v3": "cvssV3Severity", "v4": "cvssV4Severity"}


def fetch(since: datetime, until: datetime, severities: list[str] | None = None,
          versions: list[str] | None = None):
    """Records changed in the window. With `severities`, filter server-side by CVSS
    severity (v3 + v4 each) so we don't download NVD's full lastModified churn."""
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    nap = 0.7 if key else 6.5  # 50 req/30 s with a key, 5 req/30 s without
    # One paging pass per (version, severity); None = a single unfiltered pass (legacy).
    params_for = [_SEV_PARAM[v] for v in (versions or ["v3", "v4"]) if v in _SEV_PARAM]
    passes = []
    for sev in (severities or []):
        passes += [(p, sev) for p in params_for]
    passes = passes or [None]
    seen: set[str] = set()
    for i, filt in enumerate(passes):
        if i:
            time.sleep(nap)
        start = 0
        while True:
            params = {"lastModStartDate": _ts(since), "lastModEndDate": _ts(until),
                      "startIndex": start, "resultsPerPage": 2000}
            if filt:
                params[filt[0]] = filt[1]
            data = get_json(f"{API}?{urlencode(params)}", headers)
            for v in data["vulnerabilities"]:
                cid = v["cve"]["id"]
                if cid not in seen and v["cve"].get("vulnStatus") != "Rejected":
                    seen.add(cid)
                    yield parse(v["cve"])
            start += data["resultsPerPage"]
            if not data["resultsPerPage"] or start >= data["totalResults"]:
                break
            time.sleep(nap)


def fetch_by_id(cve_id: str) -> dict | None:
    """One specific CVE by id (manual on-demand intake) — no time window, no severity filter.
    Returns the parsed record, or None if NVD has no such (non-rejected) CVE."""
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    data = get_json(f"{API}?{urlencode({'cveId': cve_id})}", headers)
    for v in data.get("vulnerabilities", []):
        if v["cve"].get("vulnStatus") != "Rejected":
            return parse(v["cve"])
    return None
