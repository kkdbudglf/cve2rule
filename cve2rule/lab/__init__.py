"""Stage 4a - the AI agent stands up a vulnerable/fixed pair plus an attacker in an internal-only network.

The agent works inside work/<CVE>/ following .claude/skills/cve-lab-build. The pipeline never trusts its
claim of success: `check()` re-verifies isolation independently before anything is detonated.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..agent import run_agent
from ..config import case_dir
from ..state import NEEDS_HUMAN, State
from . import isolation

PROMPT = """This is authorized DEFENSIVE security work for an IDS/IPS detection pipeline. The goal is to
reproduce the public CVE {cve} inside a SEALED, no-egress lab (vuln/fixed pair + attacker, on an
internal-only Docker network with no route to the internet or any real system) solely so the pipeline
can derive Suricata/Snort DETECTION signatures from the captured traffic. Nothing here targets a live
host or exfiltrates data — it is the standard way a defender builds an IDS rule for a known CVE.

Use the `cve-lab-build` skill (.claude/skills/cve-lab-build/SKILL.md) for {cve}.
Case directory: {case_dir}
case.json there holds the advisory, CVSS, and ranked PoC references (a `lab_hint` means a vulhub
environment exists). Follow the skill's output contract exactly. Finish by running
`python -m cve2rule lab-check {cve}`; stop when it passes, or write lab/ESCALATION.md explaining why not."""


def write_case_json(state: State, cve: str, cdir: Path) -> Path:
    row = state.get(cve) or {"data": {}}
    data = row.get("data") or {}
    case = {"cve": cve, **{k: row.get(k) for k in ("cvss", "cvss_version", "vector", "kev", "epss", "summary", "published")},
            "refs": data.get("collect", {}).get("refs", []),
            "poc": data.get("poc", {}).get("hits", []),
            "chosen_pocs": data.get("chosen_pocs") or []}  # analyst-selected PoC URLs (empty = use rank 0)
    cdir.mkdir(parents=True, exist_ok=True)
    path = cdir / "case.json"
    path.write_text(json.dumps(case, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def load_lab(cdir: Path) -> dict:
    return json.loads((cdir / "lab" / "lab.json").read_text(encoding="utf-8"))


def check(cfg: dict, cdir: Path) -> list[str]:
    """Isolation preflight: compose spec, running containers, and a live egress probe from the attacker."""
    cli = cfg["lab"]["container_cli"]
    compose = cdir / "lab" / "compose.yaml"
    if not compose.exists() or not (cdir / "lab" / "lab.json").exists():
        return ["lab/compose.yaml or lab/lab.json missing"]
    lab = load_lab(cdir)
    return (isolation.check_compose(cli, compose)
            + isolation.check_runtime(cli, lab["containers"])
            + isolation.check_egress(cli, lab["containers"]["attacker"]))


def build(cfg: dict, state: State, cve: str) -> dict:
    cdir = case_dir(cfg, cve)
    write_case_json(state, cve, cdir)
    res = run_agent(cfg, PROMPT.format(cve=cve, case_dir=cdir), cdir / "logs" / "agent-lab.log")
    escalation = cdir / "lab" / "ESCALATION.md"
    problems = [] if escalation.exists() else check(cfg, cdir)
    if escalation.exists() or problems or res.get("is_error"):
        note = "agent escalated" if escalation.exists() else "; ".join(problems) or str(res.get("result"))[:300]
        state.set_status(cve, NEEDS_HUMAN, note=f"lab: {note}", data={"lab": {"problems": problems}})
        return {"cve": cve, "status": NEEDS_HUMAN, "problems": problems, "escalation": escalation.exists()}
    state.set_status(cve, "lab_ready", data={"lab": load_lab(cdir)})
    return {"cve": cve, "status": "lab_ready"}
