"""Stage 4b - run the published PoC against the vulnerable and the fixed target under capture.

lab/lab.json (written by the lab agent) drives this:
  containers  {"vuln": ..., "fixed": ..., "attacker": ...}
  flows       {"attack": [...argv...], "attack_2": [...], ...}   ({target} is substituted)
              # one flow per SELECTED PoC (single-PoC = just "attack"); each is the published PoC, verbatim

Reproduction is NOT judged by the HTTP response. For many CVEs the response cannot prove the exploit
ran - e.g. CVE-2026-107092's /api/update returns a hard-coded `{"status":"success"}` for every request
regardless of whether code executed. So we run the published PoC against the officially-affected version,
capture vuln_attack.pcap / fixed_attack.pcap, and move on to rule drafting. The detection rule is built
from the attack request (always) and, when the vulnerable response carries a signature the fixed build
does not, a response rule too (rules stage). Confirmation of real impact (RCE) is left to the analyst
reviewing the report, or an out-of-band marker if the lab provides one - never a bare response code.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .capture import Sniffer
from .config import case_dir
from .lab import check, load_lab
from .state import NEEDS_HUMAN, State
from .util import sh


def next_run_dir(runs: Path, name: str) -> Path:
    runs.mkdir(parents=True, exist_ok=True)
    n = len([p for p in runs.iterdir() if p.is_dir()]) + 1
    return runs / f"{n:02d}-{name}"


def run(cfg: dict, state: State, cve: str) -> dict:
    cdir = case_dir(cfg, cve)
    problems = check(cfg, cdir)
    if problems:  # never detonate outside a verified sandbox
        state.set_status(cve, NEEDS_HUMAN, note="isolation: " + "; ".join(problems))
        return {"cve": cve, "status": NEEDS_HUMAN, "problems": problems}

    lab = load_lab(cdir)
    flow_specs = lab.get("flows") or {}
    if not flow_specs:
        state.set_status(cve, NEEDS_HUMAN, note="repro: lab.json has no flows")
        return {"cve": cve, "status": NEEDS_HUMAN}

    cli = cfg["lab"]["container_cli"]
    run_dir = next_run_dir(cdir / "runs", lab.get("run_name", "differential"))
    sniff = Sniffer(cli, cfg["capture"]["sniffer_image"], cfg["capture"]["interface"], f"cve2rule.case={cve}")
    outputs: dict[str, str] = {}
    flows: dict[str, dict] = {}
    # One or more selected PoCs. Each flow is run against vuln and against fixed (so the fixed capture is
    # the baseline that makes a response-side signature "fixed-only", i.e. reliable). Captures are
    # <role>_<flow>.pcap — for the single-PoC flow named "attack" this stays vuln_attack.pcap/fixed_attack.pcap.
    for fname, argv in flow_specs.items():
        for role in ("vuln", "fixed"):
            target = lab["containers"][role]
            dest = run_dir / "captures" / f"{role}_{fname}.pcap"
            sniff.start(target)
            r = sh([cli, "exec", lab["containers"]["attacker"], *[a.format(target=target) for a in argv]], timeout=600)
            cap_meta = sniff.save(dest)   # writes the pcap to `dest`, returns file metadata (dict)
            out = r.stdout + r.stderr
            (run_dir / f"{role}_{fname}.out.txt").write_text(out, encoding="utf-8")
            outputs[f"{role}/{fname}"] = out
            flows[f"{role}/{fname}"] = {"exit_code": r.returncode, "capture": cap_meta,
                                       "captured_bytes": (dest.stat().st_size if dest.exists() else 0)}

    # A flow is usable when its traffic was captured on BOTH targets (vuln drives the request rule,
    # fixed is the baseline the response rule is diffed against). Reproduction = at least one usable flow;
    # the rule stage then synthesises across every usable flow.
    usable = sorted(f for f in flow_specs
                    if flows[f"vuln/{f}"]["captured_bytes"] > 0 and flows[f"fixed/{f}"]["captured_bytes"] > 0)
    captured = {f"{role}/{f}": flows[f"{role}/{f}"]["captured_bytes"] > 0
                for f in flow_specs for role in ("vuln", "fixed")}
    result = {"cve": cve, "run": run_dir.name, "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "flows": flows, "captured": captured, "usable_flows": usable,
              "policy": "capture-and-rule — HTTP response is recorded, not used as a pass/fail verdict",
              "impact": lab.get("impact", "reached_not_confirmed"),
              "responses": outputs}
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    if usable:
        note = run_dir.name + (f" ({len(usable)} flows)" if len(usable) > 1 else "")
        state.set_status(cve, "reproduced", note=note, data={"run": result})
        return {"cve": cve, "status": "reproduced", "run": run_dir.name, "usable_flows": usable}
    unc = [k for k, ok in captured.items() if not ok]
    state.set_status(cve, NEEDS_HUMAN, note=f"repro: no flow captured on both targets ({', '.join(unc)})",
                     data={"run": result})
    return {"cve": cve, "status": NEEDS_HUMAN, "run": run_dir.name, "uncaptured": unc}
