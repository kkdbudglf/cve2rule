#!/usr/bin/env python3
"""PoC contract for `cve2rule detonate` (the lab agent replaces the request builders per CVE).

    python3 /poc/poc.py --target <container> --mode attack

Runs only inside the attacker container on the internal lab network. Prints the HTTP status line and
body so the pipeline can look for lab.json `indicators.vuln_only`. No shells, callbacks or second stages.
"""
import argparse
import http.client
import sys


def request(mode: str) -> tuple[str, str, dict, bytes]:
    # single flow: the PoC attack request (the lab agent replaces this builder per CVE)
    return "POST", "/index.php", {"Content-Type": "application/x-www-form-urlencoded"}, b"a=TRIGGER"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--mode", choices=("attack",), default="attack")
    ap.add_argument("--port", type=int, default=80)
    a = ap.parse_args()
    method, path, headers, body = request(a.mode)
    c = http.client.HTTPConnection(a.target, a.port, timeout=60)
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    print(f"HTTP {r.status} {r.reason}")
    print(r.read().decode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
