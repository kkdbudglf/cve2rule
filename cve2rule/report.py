"""Stage 8 (portfolio form) - REPORT.md: tables filled deterministically from case artefacts, then the
cve-report skill writes only the <!-- narrative:* --> sections. Numbers in the report never come from the model."""
from __future__ import annotations

import json
from pathlib import Path
from string import Template

from .agent import run_agent
from .config import case_dir
from .rules import latest_run
from .rules.lint import parse
from .state import NEEDS_HUMAN, State

TEMPLATE = Path(__file__).parent / "templates" / "REPORT.md"
PROMPT = """Use the `cve-report` skill (.claude/skills/cve-report/SKILL.md) for {cve}.

Case directory: {case_dir}
REPORT.md already has every table filled from artefacts. Replace only the <!-- narrative:* --> markers;
do not change any table, number, hash or verdict. Then write README.md (short case summary) per the skill."""


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def facts(cdir: Path) -> dict:
    case = _json(cdir / "case.json")
    lab = _json(cdir / "lab" / "lab.json")
    run_dir = latest_run(cdir)
    run = _json(run_dir / "result.json")
    val = _json(cdir / "rules" / "validation" / "result.json")
    rules_file = next((cdir / "rules").glob("*.rules"), None)
    rules = parse(rules_file) if rules_file else []

    poc = case.get("poc", [])
    by_source: dict[str, int] = {}
    for h in poc:
        by_source[h["source"]] = by_source.get(h["source"], 0) + 1
    images = lab.get("images", {})
    verdict = run.get("verdict", {})
    flow = lambda r: next((v for k, v in r["opts"] if k == "flow"), "-")  # noqa: E731
    return {
        "cve": case.get("cve", cdir.name),
        "title": lab.get("title") or (case.get("summary") or "")[:80],
        "cvss": f"{case.get('cvss')} (v{case.get('cvss_version')}) `{case.get('vector')}`",
        "kev": "등재" if case.get("kev") else "미등재",
        "epss": case.get("epss") if case.get("epss") is not None else "-",
        "poc_summary": ", ".join(f"{k} {v}" for k, v in by_source.items()) or "-",
        "verdict": "confirmed (차분 재현)" if verdict.get("confirmed") else "not confirmed",
        "verdict_reasons": "; ".join(verdict.get("reasons", [])) or "취약본에서만 지표 관측, 조치본·정상 흐름 무관측",
        "impact": run.get("impact", "-"),
        "run": run_dir.name,
        "rule_count": len(rules),
        "replay_summary": f"{val.get('passed', 0)}/{val.get('total', 0)} PASS" if val else "미실행",
        "lab_table": "\n".join(f"| {role} | `{name}` | `{images.get(role, '-')}` |"
                               for role, name in lab.get("containers", {}).items()),
        "flow_table": "\n".join(f"| {k} | {v['exit_code']} | `{v['capture'].get('sha256', '-')[:16]}…` |"
                                for k, v in run.get("flows", {}).items()),
        "rule_table": "\n".join(f"| {r['sid']} | `{r['msg']}` | {flow(r)} |" for r in rules),
        "replay_table": "\n".join(f"| {c['name']} | {c['expect'] or '-'} | {c['got'] or '-'} | {'PASS' if c['pass'] else 'FAIL'} |"
                                  for c in val.get("cases", [])),
    }


def render(cdir: Path) -> Path:
    out = cdir / "REPORT.md"
    out.write_text(Template(TEMPLATE.read_text(encoding="utf-8")).safe_substitute(facts(cdir)), encoding="utf-8")
    return out


def run(cfg: dict, state: State, cve: str) -> dict:
    cdir = case_dir(cfg, cve)
    render(cdir)
    res = run_agent(cfg, PROMPT.format(cve=cve, case_dir=cdir), cdir / "logs" / "agent-report.log")
    if res.get("is_error"):
        state.set_status(cve, NEEDS_HUMAN, note=f"report: {str(res.get('result'))[:300]}")
        return {"cve": cve, "status": NEEDS_HUMAN}
    state.set_status(cve, "reported", note="report ready for analyst review")
    return {"cve": cve, "status": "reported", "report": str(cdir / "REPORT.md")}
