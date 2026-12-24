"""PoC gate - continue only when public reproduction code exists; otherwise keep the CVE under monitoring."""
from __future__ import annotations

from ..state import NO_POC, State, now
from .sources import Finder


def run(cfg: dict, state: State, cves: list[str] | None = None) -> list[dict]:
    finder = Finder(cfg["paths"]["work"] / "cache", cfg["poc"]["cache_hours"])
    targets = cves or [r["cve"] for r in state.by_status("collected", NO_POC)]
    out = []
    for cve in targets:
        hits, errors = finder.find(cve, cfg["poc"]["sources"])
        status = "poc_found" if hits else NO_POC
        state.set_status(cve, status, note=f"{len(hits)} PoC reference(s)" if hits else None,
                         data={"poc": {"checked": now(), "total": len(hits), "hits": hits[:50], "errors": errors}})
        out.append({"cve": cve, "status": status, "hits": len(hits), "top": hits[:3], "errors": errors})
    return out
