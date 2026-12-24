"""Replay matrix: Suricata (container, --network none) reads each pcap; alert-flow counts per SID must match exactly.

cases.json (9100001 = request rule, 9100002 = response rule):
  {"rules": "cve-xxxx.rules",
   "cases": [{"name": "vuln_attack", "pcap": "vuln_attack.pcap.gz", "expect": {"9100001": 1, "9100002": 1}},
             {"name": "fixed_attack", "pcap": "fixed_attack.pcap.gz", "expect": {"9100001": 1}}]}
The request rule fires on BOTH pcaps - the same attack request is sent to vuln and fixed, so detecting
the attempt on fixed_attack is correct, not a false positive. Only the response rule (vuln-only response
signature) must stay silent on fixed_attack. A SID absent from "expect" must raise 0 alerts on that pcap.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
from pathlib import Path

from ..util import plain_pcap, sh, sha256


def suricata(cfg: dict, rules: Path, pcap: Path, log_dir: Path) -> dict[str, int]:
    log_dir.mkdir(parents=True, exist_ok=True)
    # Suricata appends to these, so a reused folder (e.g. the draft loop re-validating) would
    # double-count alerts. Clear them first so each run's result is authoritative.
    for stale in ("eve.json", "fast.log", "stats.log", "suricata.log", "suricata.stderr.txt"):
        (log_dir / stale).unlink(missing_ok=True)
    cli = cfg["lab"]["container_cli"]
    ids = ["-e", f"PUID={os.getuid()}", "-e", f"PGID={os.getgid()}"] if hasattr(os, "getuid") else []
    cmd = [cli, "run", "--rm", "--network", "none", *ids,
           "-v", f"{rules.parent.resolve()}:/rules:ro", "-v", f"{pcap.parent.resolve()}:/pcap:ro",
           "-v", f"{log_dir.resolve()}:/out",
           cfg["rules"]["suricata_image"],
           "-r", f"/pcap/{pcap.name}", "-S", f"/rules/{rules.name}", "-k", "none", "-l", "/out",
           "--set", "vars.address-groups.HOME_NET=any", "--set", "vars.address-groups.EXTERNAL_NET=any"]
    r = sh(cmd, timeout=900)
    (log_dir / "suricata.stderr.txt").write_text(r.stdout + r.stderr, encoding="utf-8")
    if r.returncode:
        raise RuntimeError(f"suricata failed on {pcap.name}: {r.stderr.strip()[-800:]}")
    flows: dict[str, set] = defaultdict(set)
    eve = log_dir / "eve.json"
    for line in eve.read_text(encoding="utf-8").splitlines() if eve.exists() else []:
        ev = json.loads(line)
        if ev.get("event_type") == "alert":
            flows[str(ev["alert"]["signature_id"])].add(ev.get("flow_id"))
    return {sid: len(f) for sid, f in flows.items()}


def run(cfg: dict, cases_file: Path, out_dir: Path) -> dict:
    spec = json.loads(cases_file.read_text(encoding="utf-8"))
    base = cases_file.parent
    rules = (base / spec["rules"]).resolve()
    results = []
    for i, case in enumerate(spec["cases"]):
        name = case.get("name") or Path(case["pcap"]).name
        with plain_pcap((base / case["pcap"]).resolve()) as p:
            got = suricata(cfg, rules, p, out_dir / f"{i:02d}-{name}")
        expect = {str(k): v for k, v in case.get("expect", {}).items()}
        ok = all(got.get(s, 0) == expect.get(s, 0) for s in set(expect) | set(got))
        results.append({"name": name, "pcap": case["pcap"], "expect": expect, "got": got, "pass": ok})
    summary = {"rules": rules.name, "rules_sha256": sha256(rules), "engine": cfg["rules"]["suricata_image"],
               "passed": sum(r["pass"] for r in results), "total": len(results), "cases": results}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "result.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary
