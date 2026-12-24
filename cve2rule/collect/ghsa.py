"""GitHub Advisory Database - maintainer CVSS (often v4.0) shows up here before NVD scores the CVE."""
from __future__ import annotations

from datetime import datetime
from urllib.parse import urlencode

from ..http import get_json_pages, github_headers

API = "https://api.github.com/advisories"


def _version(vector: str | None, default: str) -> str:
    # "CVSS:3.0/AV:N/..." -> "3.0"
    if vector and vector.startswith("CVSS:"):
        return vector.split("/", 1)[0].split(":", 1)[1]
    return default


def fetch(since: datetime, until: datetime):
    q = urlencode({"severity": "critical", "published": f"{since:%Y-%m-%d}..{until:%Y-%m-%d}", "per_page": 100})
    for adv in get_json_pages(f"{API}?{q}", github_headers()):
        if not adv.get("cve_id") or adv.get("withdrawn_at"):
            continue
        scores = []
        for key, default in (("cvss_v4", "4.0"), ("cvss_v3", "3.1")):
            s = (adv.get("cvss_severities") or {}).get(key) or {}
            if s.get("score"):
                scores.append({"version": _version(s.get("vector_string"), default), "score": s["score"],
                               "vector": s.get("vector_string"), "source": "ghsa:" + adv["ghsa_id"]})
        cwes = [c.get("cwe_id") for c in (adv.get("cwes") or []) if c.get("cwe_id")]
        ecosystems, vendors, products, affected = [], [], [], []
        for v in (adv.get("vulnerabilities") or []):
            pkg = v.get("package") or {}
            eco, name = pkg.get("ecosystem"), pkg.get("name")
            if eco and eco not in ecosystems:
                ecosystems.append(eco)
            if name:
                ven, prod = name.split("/", 1) if "/" in name else ((eco or ""), name)
                if ven and ven not in vendors:
                    vendors.append(ven)
                if prod and prod not in products:
                    products.append(prod)
            rng = v.get("vulnerable_version_range")
            if rng:
                fp = v.get("first_patched_version")  # may be a dict {"identifier": ...}, a bare string, or null
                patched = fp.get("identifier") if isinstance(fp, dict) else fp
                label = (f"{name}: " if name else "") + rng + (f" (patched {patched})" if patched else "")
                if label not in affected:
                    affected.append(label)
        # `description` is the full advisory text; `summary` is a short (often truncated) title.
        yield {"cve": adv["cve_id"], "scores": scores,
               "summary": adv.get("description") or adv.get("summary"),
               "cwes": cwes, "ecosystems": ecosystems, "vendors": vendors, "products": products, "affected": affected,
               "published": adv.get("published_at"), "refs": [adv["html_url"], *adv.get("references", [])]}
