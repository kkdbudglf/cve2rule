"""Stages 6-7 - AI drafts rules from the capture differential; lint + replay gate them; failures loop back.

Feedback loop: a miss or a false positive sends the evidence back to the rule author (the agent) for
another round, up to rules.max_iterations, after which a person takes over.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..agent import run_agent
from ..config import case_dir
from ..lab import load_lab
from ..state import NEEDS_HUMAN, State
from . import diff as pcap_diff
from . import lint as rule_lint
from . import replay

PROMPT = """Use the `cve-ids-rule` skill (.claude/skills/cve-ids-rule/SKILL.md) for {cve}, iteration {it}/{max_it}.

Case directory: {case_dir}
Authoritative run: runs/{run}   (result.json; captures/{{vuln,fixed}}_<flow>.pcap for each selected PoC)
Selected PoC flows: {flows}
Capture differential: detection/pcap-diff.json — "flows".<flow> each holds attack_request / to_server / to_client.
For EACH flow write up to two rules:
  - a REQUEST rule from flows.<flow>.attack_request (the PoC attack request; identical on vuln and fixed, so
    NOT in to_server.vuln_only — take it from attack_request / the vuln_<flow>.pcap), and
  - a RESPONSE rule ONLY IF flows.<flow>.to_client.vuln_only.candidates holds a reliable content signature the
    fixed build does not return. Do not write a rule that keys on a bare HTTP status code.
  When several flows exercise the same weakness with the same signature, prefer ONE unified rule over duplicates.
  Lines under "incidental"/"volatile" are lab/transport artefacts - never match on them.
Rule prefix: {prefix}   SID range starts at: {sid_base}
{feedback}"""


def latest_run(cdir: Path) -> Path:
    return sorted(p for p in (cdir / "runs").iterdir() if (p / "result.json").exists())[-1]


def check(cfg: dict, cdir: Path, lab: dict | None) -> dict:
    """Lint + replay for whatever rules/ currently holds. Used by the loop and by `cve2rule rules check`."""
    rules_file = next((cdir / "rules").glob("*.rules"), None)
    cases_file = cdir / "rules" / "cases.json"
    if not rules_file or not cases_file.exists():
        return {"ok": False, "lint": [{"level": "error", "msg": "rules/*.rules or rules/cases.json missing"}]}
    issues = rule_lint.lint(rules_file, cfg["rules"]["prefix"], rule_lint.incidentals_for(cfg, lab))
    errors = [i for i in issues if i["level"] == "error"]
    if errors:
        return {"ok": False, "lint": issues}
    val = replay.run(cfg, cases_file, cdir / "rules" / "validation")
    return {"ok": val["passed"] == val["total"], "lint": issues, "replay": val}


def draft(cfg: dict, state: State, cve: str) -> dict:
    cdir = case_dir(cfg, cve)
    lab = load_lab(cdir)
    run = latest_run(cdir)
    caps = run / "captures"
    inc = rule_lint.incidentals_for(cfg, lab)
    try:
        flow_names = json.loads((run / "result.json").read_text(encoding="utf-8")).get("usable_flows") or ["attack"]
    except (OSError, json.JSONDecodeError):
        flow_names = ["attack"]
    # one capture differential per selected PoC flow; the AI synthesises rules across all of them
    diffs = {f: pcap_diff.diff(caps / f"vuln_{f}.pcap", caps / f"fixed_{f}.pcap", inc) for f in flow_names}
    (cdir / "detection").mkdir(exist_ok=True)
    (cdir / "detection" / "pcap-diff.json").write_text(
        json.dumps({"usable_flows": flow_names, "flows": diffs}, ensure_ascii=False, indent=2), encoding="utf-8")

    max_it, feedback, result = cfg["rules"]["max_iterations"], "", {}
    for it in range(1, max_it + 1):
        run_agent(cfg, PROMPT.format(cve=cve, it=it, max_it=max_it, case_dir=cdir, run=run.name,
                                     flows=", ".join(flow_names),
                                     prefix=cfg["rules"]["prefix"], sid_base=cfg["rules"]["sid_base"],
                                     feedback=feedback),
                  cdir / "logs" / f"agent-rules-{it}.log")
        result = check(cfg, cdir, lab)
        if result["ok"]:
            state.set_status(cve, "validated", note=f"iteration {it}", data={"validation": result})
            return {"cve": cve, "status": "validated", "iterations": it}
        state.set_status(cve, "rule_draft", note=f"iteration {it} failed")
        failures = [c for c in result.get("replay", {}).get("cases", []) if not c["pass"]]
        feedback = ("Previous attempt failed these gates - fix the rules, do not edit expectations to match:\n"
                    + json.dumps({"lint": result["lint"], "replay_failures": failures}, ensure_ascii=False, indent=2))
    state.set_status(cve, NEEDS_HUMAN, note=f"rules failed {max_it} iterations", data={"validation": result})
    return {"cve": cve, "status": NEEDS_HUMAN, "validation": result}
