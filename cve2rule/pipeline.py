"""Whole-pipeline driver for cron/`cve2rule run` (each stage also runs standalone)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import collect, detonate, lab, poc, report, rules, translate
from .state import NEEDS_HUMAN, State

# status a CVE must be in -> stage that moves it forward
STAGES = {
    "poc_found": lab.build,
    "lab_ready": detonate.run,
    "reproduced": rules.draft,
    "rule_draft": rules.draft,
    "validated": report.run,
}


def advance(cfg: dict, state: State, cve: str) -> str:
    """Run stages from the CVE's current status until it parks (needs_human, reported, no_poc...)."""
    while True:
        before = state.get(cve)["status"]
        stage = STAGES.get(before)
        if stage is None:
            return before
        try:
            stage(cfg, state, cve)
        except Exception as e:  # every failure/exception escalates to a person
            state.set_status(cve, NEEDS_HUMAN, note=f"{stage.__module__}.{stage.__name__}: {e!r}"[:500])
        if state.get(cve)["status"] == before:
            return before


def tick(cfg: dict, state: State, hours: float | None = None) -> dict:
    until = datetime.now(timezone.utc)
    since = until - timedelta(hours=hours or cfg["schedule"]["lookback_hours"])
    collected = collect.run(cfg, state, since, until)
    gated = poc.run(cfg, state)
    translate.summarize_pending(cfg, state)   # the review queue lands already summarized in Korean
    queue = [r["cve"] for r in state.by_status("poc_found")][: cfg["schedule"]["max_cases_per_tick"]]
    advanced = {cve: advance(cfg, state, cve) for cve in queue}
    return {"collect": collected, "poc": [{k: g[k] for k in ("cve", "status", "hits")} for g in gated],
            "advanced": advanced, "needs_human": [r["cve"] for r in state.by_status(NEEDS_HUMAN)]}
