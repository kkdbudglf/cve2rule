"""`python -m cve2rule <command>` - every stage is callable on its own and prints JSON."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import collect, config, detonate, lab, leak, pipeline, poc, report, rules, translate, web
from .rules import diff as pcap_diff
from .rules import lint as rule_lint
from .rules import replay
from .state import FLOW, STATUSES, State

# stage command -> statuses it may start from (anything else is reported as skipped unless --force)
GUARDS = {
    "lab": ("poc_found",),
    "detonate": ("lab_ready",),
    "rules-draft": ("reproduced", "rule_draft"),
    "report": ("validated",),
}


def emit(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def guarded(state: State, cmd: str, cve: str, force: bool) -> dict | None:
    row = state.get(cve)
    status = row["status"] if row else None
    if force or status in GUARDS[cmd]:
        return None
    return {"cve": cve, "skipped": True, "status": status, "requires": GUARDS[cmd]}


def lab_json(path: str | None) -> dict | None:
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cve2rule", description="Critical CVE -> lab detonation -> pcap -> IDS rule drafts")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("collect", help="stage 2: fetch CVEs changed in the window, keep CVSS >= min_cvss")
    p.add_argument("--hours", type=float, help="look-back window (default: schedule.lookback_hours)")
    p = sub.add_parser("poc", help="PoC gate for collected/no_poc CVEs (or the given ones)")
    p.add_argument("cves", nargs="*")
    for name, help_ in (("lab", "stage 4a: AI builds the isolated vuln/fixed lab"),
                        ("lab-check", "isolation preflight only"),
                        ("detonate", "stage 4b/5: run PoC flows under capture and judge"),
                        ("report", "stage 8: render REPORT.md and AI narrative"),
                        ("advance", "run every remaining stage for one CVE")):
        p = sub.add_parser(name, help=help_)
        p.add_argument("cve")
        p.add_argument("--force", action="store_true", help="ignore the status guard")

    r = sub.add_parser("rules", help="stages 6-7").add_subparsers(dest="rcmd", required=True)
    p = r.add_parser("diff", help="vuln-only / fixed-only lines between two captures")
    p.add_argument("vuln")
    p.add_argument("fixed")
    p.add_argument("--lab", help="lab.json for per-case incidentals")
    p = r.add_parser("lint", help="metadata + incidental-token checks")
    p.add_argument("rules")
    p.add_argument("--lab")
    p = r.add_parser("replay", help="Suricata replay matrix from cases.json")
    p.add_argument("cases_json")
    p.add_argument("--out", help="output dir (default: <cases_json dir>/validation)")
    p = r.add_parser("draft", help="AI rule loop for one CVE")
    p.add_argument("cve")
    p.add_argument("--force", action="store_true")
    p = r.add_parser("check", help="lint + replay the existing rules of one CVE; promote to validated on pass")
    p.add_argument("cve")

    p = sub.add_parser("run", help="one scheduled tick: collect -> PoC gate -> advance queued CVEs")
    p.add_argument("--hours", type=float)
    p = sub.add_parser("web", help="local analyst console (HTTP) over the state machine")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p = sub.add_parser("translate", help="translate a CVE summary to Korean (cached in state)")
    p.add_argument("cve")
    p.add_argument("--force", action="store_true")
    sub.add_parser("summarize", help="preprocessing: Korean-summarize all poc_found CVEs not yet done")
    p = sub.add_parser("status", help="state table")
    p.add_argument("cve", nargs="?")
    p.add_argument("--status", nargs="*", choices=STATUSES)
    p.add_argument("--json", action="store_true")

    sub.add_parser("leak-check", help="scan the repo for host paths, secrets and private identifiers")
    return ap


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    cfg = config.load()
    state = State(cfg["paths"]["state_db"])

    if args.cmd == "collect":
        until = datetime.now(timezone.utc)
        res = collect.run(cfg, state, until - timedelta(hours=args.hours or cfg["schedule"]["lookback_hours"]), until)
        emit(res)
        return 1 if len(res["errors"]) == len(cfg["collect"]["sources"]) else 0
    if args.cmd == "poc":
        emit(poc.run(cfg, state, [c.upper() for c in args.cves] or None))
        return 0
    if args.cmd == "lab-check":
        problems = lab.check(cfg, config.case_dir(cfg, args.cve))
        emit({"cve": args.cve, "ok": not problems, "problems": problems})
        return 1 if problems else 0
    if args.cmd in ("lab", "detonate", "report"):
        skip = guarded(state, args.cmd, args.cve, args.force)
        if skip:
            emit(skip)
            return 0
        emit({"lab": lab.build, "detonate": detonate.run, "report": report.run}[args.cmd](cfg, state, args.cve))
        return 0
    if args.cmd == "advance":
        emit({"cve": args.cve, "status": pipeline.advance(cfg, state, args.cve)})
        return 0
    if args.cmd == "rules":
        if args.rcmd == "diff":
            emit(pcap_diff.diff(Path(args.vuln), Path(args.fixed), rule_lint.incidentals_for(cfg, lab_json(args.lab))))
            return 0
        if args.rcmd == "lint":
            issues = rule_lint.lint(Path(args.rules), cfg["rules"]["prefix"], rule_lint.incidentals_for(cfg, lab_json(args.lab)))
            emit({"rules": args.rules, "issues": issues})
            return 1 if any(i["level"] == "error" for i in issues) else 0
        if args.rcmd == "replay":
            cases = Path(args.cases_json)
            res = replay.run(cfg, cases, Path(args.out) if args.out else cases.parent / "validation")
            emit(res)
            return 0 if res["passed"] == res["total"] else 1
        if args.rcmd == "check":
            cve = args.cve.upper()
            cdir = config.case_dir(cfg, cve)
            lab_path = cdir / "lab" / "lab.json"
            res = rules.check(cfg, cdir, lab.load_lab(cdir) if lab_path.exists() else None)
            if res["ok"]:
                state.set_status(cve, "validated", note="rules check (manual)", data={"validation": res.get("replay")})
            emit({"cve": cve, "status": state.get(cve)["status"], **res})
            return 0 if res["ok"] else 1
        skip = guarded(state, "rules-draft", args.cve, args.force)
        emit(skip or rules.draft(cfg, state, args.cve))
        return 0
    if args.cmd == "run":
        emit(pipeline.tick(cfg, state, args.hours))
        return 0
    if args.cmd == "status":
        if args.cve:
            row = state.get(args.cve.upper())
            emit({**row, "events": state.events(args.cve.upper())} if row else {"cve": args.cve, "status": None})
            return 0
        rows = state.by_status(*(args.status or ()))
        if args.json:
            emit([{k: r[k] for k in ("cve", "status", "cvss", "kev", "epss", "updated")} for r in rows])
        else:
            order = {s: i for i, s in enumerate(FLOW)}
            for r in sorted(rows, key=lambda r: (order.get(r["status"], 99), r["cve"])):
                print(f"{r['cve']:<20} {r['status']:<12} CVSS {r['cvss'] or '-':<5} KEV {'Y' if r['kev'] else '-'}  {r['updated']}")
        return 0
    if args.cmd == "leak-check":
        hits = leak.leak_scan()
        emit(hits)
        return 1 if hits else 0
    if args.cmd == "translate":
        emit(translate.summary_ko(cfg, state, args.cve.upper(), args.force))
        return 0
    if args.cmd == "summarize":
        emit(translate.summarize_pending(cfg, state))
        return 0
    if args.cmd == "web":
        web.serve(args.host, args.port)
        return 0
    return 2
