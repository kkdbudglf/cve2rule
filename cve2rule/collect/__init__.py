"""Stage 2 - collect recently published/changed CVEs and keep only CVSS >= min_cvss (then enrich with KEV/EPSS)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..state import State
from . import epss, ghsa, kev, nvd

SOURCES = {"nvd": nvd.fetch, "ghsa": ghsa.fetch}

# NVD CVSS severity labels whose band reaches >= min_cvss (server-side pre-filter, skips lastMod churn).
_SEV_BANDS = (("CRITICAL", 10.0), ("HIGH", 8.9), ("MEDIUM", 6.9), ("LOW", 3.9))


def severities_for(min_cvss: float) -> list[str]:
    return [name for name, hi in _SEV_BANDS if hi >= min_cvss]


def pick_score(scores: list[dict], policy: str = "max") -> dict | None:
    """Highest entry among CVSS v4.0 / v3.x; policy 'v3' ignores v4.0. v2 is never considered."""
    def eligible(s: dict) -> bool:
        v = str(s.get("version", ""))
        return bool(s.get("score")) and (v.startswith("3") or (policy == "max" and v.startswith("4")))
    return max(filter(eligible, scores), key=lambda s: s["score"], default=None)


def published_after(rec: dict, cutoff: datetime) -> bool:
    if not rec.get("published"):
        return True  # unknown publication date: keep rather than miss it
    t = datetime.fromisoformat(rec["published"])
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)) >= cutoff


def run(cfg: dict, state: State, since: datetime, until: datetime) -> dict:
    c = cfg["collect"]
    merged: dict[str, dict] = {}
    errors = {}
    for name in c["sources"]:
        try:
            recs = (nvd.fetch(since, until, severities_for(c["min_cvss"]), c.get("cvss_versions"))
                    if name == "nvd" else SOURCES[name](since, until))
            for rec in recs:
                cur = merged.setdefault(rec["cve"], {"cve": rec["cve"], "scores": [], "refs": [], "sources": [],
                                                     "cwes": [], "ecosystems": [], "vendors": [], "products": [], "affected": []})
                cur["scores"] += rec["scores"]
                cur["refs"] += [u for u in rec.get("refs", []) if u not in cur["refs"]]
                cur["sources"].append(name)
                for fld in ("cwes", "ecosystems", "vendors", "products", "affected"):
                    cur[fld] += [x for x in rec.get(fld, []) if x not in cur[fld]]
                # keep the fullest description across feeds (GHSA short summary vs NVD/GHSA full text)
                if rec.get("summary") and len(rec["summary"]) > len(cur.get("summary") or ""):
                    cur["summary"] = rec["summary"]
                cur["published"] = cur.get("published") or rec.get("published")
        except Exception as e:  # one feed being down must not stop the others
            errors[name] = repr(e)

    keep = []
    cutoff = until - timedelta(days=c["max_age_days"])
    for rec in merged.values():
        if not published_after(rec, cutoff):
            continue
        best = pick_score(rec["scores"], c["score_policy"])
        if best and best["score"] >= c["min_cvss"]:
            rec.update(cvss=best["score"], cvss_version=best["version"], vector=best.get("vector"))
            keep.append(rec)

    ids = [r["cve"] for r in keep]
    if ids and "kev" in c["enrich"]:
        try:
            known = kev.catalog()
            for r in keep:
                r["kev"] = r["cve"] in known
        except Exception as e:
            errors["kev"] = repr(e)
    if ids and "epss" in c["enrich"]:
        try:
            scores = epss.lookup(ids)
            for r in keep:
                r["epss"] = scores.get(r["cve"])
        except Exception as e:
            errors["epss"] = repr(e)

    new = state.upsert_collected(keep)
    return {"window": [since.isoformat(), until.isoformat()], "seen": len(merged), "critical": len(keep),
            "new": new, "errors": errors}


def collect_cve(cfg: dict, state: State, cve_id: str) -> dict:
    """Manual, on-demand intake of ONE CVE by id. Unlike `run`, this ignores the time window and the
    `min_cvss` gate (the analyst asked for this exact CVE) — it still enriches EPSS/KEV and upserts it."""
    c = cfg["collect"]
    errors: dict = {}
    try:
        rec = nvd.fetch_by_id(cve_id)
    except Exception as e:
        return {"cve": cve_id, "error": f"NVD 조회 실패: {e!r}"}
    if not rec:
        return {"cve": cve_id, "error": "NVD에 해당 CVE가 없습니다 (번호를 확인하세요)"}
    rec.setdefault("sources", ["nvd"])
    best = pick_score(rec.get("scores") or [], c["score_policy"])
    if best:
        rec.update(cvss=best["score"], cvss_version=best["version"], vector=best.get("vector"))
    if "kev" in c["enrich"]:
        try:
            rec["kev"] = rec["cve"] in kev.catalog()
        except Exception as e:
            errors["kev"] = repr(e)
    if "epss" in c["enrich"]:
        try:
            rec["epss"] = epss.lookup([rec["cve"]]).get(rec["cve"])
        except Exception as e:
            errors["epss"] = repr(e)
    new = state.upsert_collected([rec])
    return {"cve": rec["cve"], "new": new, "cvss": rec.get("cvss"),
            "cvss_version": rec.get("cvss_version"), "errors": errors}
