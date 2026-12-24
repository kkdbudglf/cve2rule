"""Summarize a CVE's English NVD description into a concise Korean analyst brief via headless
`claude -p`, cached in state.

Reuses the same Claude Code CLI as the lab/rule/report stages (no extra API key, covered by the
Claude Code login). On-demand only: the web console asks for a summary when an analyst opens
a CVE, and the Korean text is cached in state.data['summary_ko'] so it runs at most once per CVE.
This is an AI summary (distilled risk brief), not a literal translation.
"""
from __future__ import annotations

import json

from .config import ROOT
from .state import State
from .util import sh

PROMPT = (
    "너는 보안 분석가를 돕는 AI다. 아래 CVE 설명을 바탕으로 한국어 핵심 요약을 작성해라.\n"
    "- 2~4문장으로: 취약점 유형, 영향 받는 제품·구성요소, 공격 조건/벡터, 결과(영향)를 담아라.\n"
    "- 원문을 그대로 번역하지 말고 위험도를 빠르게 파악하도록 핵심만 요약·정제해라.\n"
    "- 제품명·함수명·버전·CVE 번호 등 고유 기술 용어는 원문 그대로 유지해라.\n"
    "- 요약문만 출력하고 머리말·목록기호·따옴표 등 군더더기는 붙이지 마라.\n\n"
    "CVE 설명:\n"
)


# A safeguard refusal / API error can come back instead of a summary (security-flavored CVE text
# sometimes trips content filters). Never cache that as the Korean brief — keep the English fallback.
_REFUSAL_MARKERS = ("api error", "safeguards flagged", "support.claude.com", "i can't help",
                    "i cannot help", "i'm unable", "i am unable", "cannot assist", "i won't")


def _claude(text: str, timeout: int = 120) -> str | None:
    r = sh(["claude", "-p", "--output-format", "json"], timeout=timeout, input=PROMPT + text, cwd=ROOT)
    try:
        d = json.loads(r.stdout)
    except (json.JSONDecodeError, TypeError, AttributeError):
        return None
    if not isinstance(d, dict) or d.get("is_error") or (d.get("subtype") and d.get("subtype") != "success"):
        return None
    out = (d.get("result") or d.get("text") or "").strip()
    if not out or any(m in out.lower() for m in _REFUSAL_MARKERS):
        return None
    return out


def summary_ko(cfg: dict, state: State, cve: str, force: bool = False) -> dict:
    row = state.get(cve)
    if not row:
        return {"cve": cve, "error": "unknown cve"}
    data = row.get("data") or {}
    if data.get("summary_ko") and not force:
        return {"cve": cve, "summary_ko": data["summary_ko"], "cached": True}
    src = row.get("summary")
    if not src:
        return {"cve": cve, "error": "no summary to summarize"}
    ko = _claude(src)
    if not ko:
        # mark as attempted-and-failed so the list doesn't keep re-requesting a flagged CVE
        state.set_status(cve, row["status"], data={"summary_ko_failed": True})
        return {"cve": cve, "error": "summary failed"}
    # same status -> merges data without emitting a state-change event
    state.set_status(cve, row["status"], data={"summary_ko": ko, "summary_ko_failed": False})
    return {"cve": cve, "summary_ko": ko, "cached": False}


def summarize_pending(cfg: dict, state: State) -> dict:
    """Preprocessing: Korean-summarize every poc_found CVE not yet done, so the analyst queue
    is registered already translated (run right after the PoC gate — 최신화)."""
    done = failed = 0
    for row in state.by_status("poc_found"):
        data = row.get("data") or {}
        if data.get("summary_ko") or data.get("summary_ko_failed") or not row.get("summary"):
            continue
        if summary_ko(cfg, state, row["cve"]).get("summary_ko"):
            done += 1
        else:
            failed += 1
    return {"translated": done, "failed": failed}
