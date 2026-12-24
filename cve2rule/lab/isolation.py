"""Isolation checks (internal network, no published ports, no host networking, no egress).

Detonation refuses to start unless every check returns an empty list: every PoC is treated as hostile code.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..util import sh

EGRESS_PROBE = (
    "import socket\n"
    "try:\n"
    "    socket.create_connection(('1.1.1.1', 443), 3); print('EGRESS_OPEN')\n"
    "except OSError:\n"
    "    print('EGRESS_BLOCKED')\n"
)


def check_compose(cli: str, compose: Path) -> list[str]:
    r = sh([cli, "compose", "-f", str(compose), "config", "--format", "json"])
    if r.returncode:
        return [f"compose config failed: {r.stderr.strip()[:300]}"]
    spec = json.loads(r.stdout)
    problems = [f"network '{n}' is not internal" for n, net in (spec.get("networks") or {}).items()
                if not (net or {}).get("internal")]
    for name, svc in spec.get("services", {}).items():
        if svc.get("ports"):
            problems.append(f"service '{name}' publishes ports")
        if svc.get("network_mode"):
            problems.append(f"service '{name}' uses network_mode={svc['network_mode']}")
        if svc.get("privileged"):
            problems.append(f"service '{name}' is privileged")
        if "host" in (svc.get("networks") or {}):
            problems.append(f"service '{name}' joins the host network")
    return problems


def check_runtime(cli: str, containers: dict[str, str]) -> list[str]:
    problems = []
    for role, name in containers.items():
        r = sh([cli, "inspect", name, "--format", "{{.State.Running}}|{{json .HostConfig.PortBindings}}"])
        running, _, ports = r.stdout.strip().partition("|")
        if r.returncode or running != "true":
            problems.append(f"{role} container '{name}' is not running")
        elif ports not in ("{}", "null", ""):
            problems.append(f"{role} container '{name}' has host port bindings {ports}")
    return problems


def check_egress(cli: str, attacker: str) -> list[str]:
    r = sh([cli, "exec", attacker, "python3", "-c", EGRESS_PROBE], timeout=30)
    if "EGRESS_BLOCKED" in r.stdout:
        return []
    return [f"egress probe from '{attacker}': {(r.stdout or r.stderr).strip()[:200] or 'no output'}"]
