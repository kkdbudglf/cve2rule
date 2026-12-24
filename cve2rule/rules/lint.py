"""Static rule checks: identity metadata, and no lab incidentals inside match conditions (docs/rule-quality.md).

The detection *name* carries the project prefix (msg); the *match* must only carry vulnerability invariants.
"""
from __future__ import annotations

from pathlib import Path

MATCH_KEYS = ("content", "pcre")


def options(rule: str) -> list[tuple[str, str]]:
    """Split a rule body into (keyword, value) pairs, honouring quotes and backslash escapes."""
    body = rule[rule.index("(") + 1: rule.rindex(")")]
    opts, cur, quoted, esc = [], "", False, False
    for ch in body:
        if esc:
            cur, esc = cur + ch, False
            continue
        if ch == "\\":
            cur, esc = cur + ch, True
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            opts.append(cur.strip())
            cur = ""
            continue
        cur += ch
    pairs = []
    for o in filter(None, opts):
        k, _, v = o.partition(":")
        pairs.append((k.strip(), v.strip()))
    return pairs


def decode_content(value: str) -> str:
    """content:"a|0d 0a|b\\"" -> 'a\\r\\nb"' (latin-1), so incidental tokens can be matched literally."""
    v = value.strip()
    if v.startswith("!"):
        v = v[1:].strip()
    v = v[1:-1] if v.startswith('"') and v.endswith('"') else v
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v):
            out.append(v[i + 1]); i += 2
        elif v[i] == "|":
            j = v.index("|", i + 1)
            out.append(bytes.fromhex(v[i + 1:j].replace(" ", "")).decode("latin-1")); i = j + 1
        else:
            out.append(v[i]); i += 1
    return "".join(out)


def parse(path: Path) -> list[dict]:
    rules = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or "(" not in s:
            continue
        opts = options(s)
        get = lambda k: next((v for key, v in opts if key == k), None)  # noqa: E731
        rules.append({"line": n, "header": s[: s.index("(")].strip(), "opts": opts,
                      "msg": (get("msg") or "").strip('"'), "sid": get("sid"), "rev": get("rev"),
                      "classtype": get("classtype"),
                      "references": [v for k, v in opts if k == "reference"],
                      "match": [(k, decode_content(v) if k == "content" else v) for k, v in opts if k in MATCH_KEYS]})
    return rules


def lint(path: Path, prefix: str, incidentals: list[str]) -> list[dict]:
    issues, sids = [], {}
    tokens = sorted({t.lower() for t in incidentals if t})
    for r in parse(path):
        where = {"line": r["line"], "sid": r["sid"]}
        def err(msg: str, level: str = "error") -> None:
            issues.append({**where, "level": level, "msg": msg})
        if not r["msg"].startswith(prefix + "_"):
            err(f"msg must start with '{prefix}_' (got '{r['msg']}')")
        if not r["sid"]:
            err("missing sid")
        elif r["sid"] in sids:
            err(f"duplicate sid (also line {sids[r['sid']]})")
        else:
            sids[r["sid"]] = r["line"]
        if not r["rev"]:
            err("missing rev")
        if not r["classtype"]:
            err("missing classtype", "warn")
        if not any(ref.replace(" ", "").startswith("cve,") for ref in r["references"]):
            err("missing reference:cve,...")
        if not any(k == "content" for k, _ in r["match"]):
            err("no content: anchor (pcre-only rules are slow)", "warn")
        for key, value in r["match"]:
            low = value.lower()
            for t in tokens:
                if t in low:
                    err(f"{key} contains lab incidental '{t}'")
    return issues


def incidentals_for(cfg: dict, lab: dict | None) -> list[str]:
    """Global tokens from config plus per-case ones from lab.json (container names, hosts, boundaries...)."""
    tokens = list(cfg["rules"]["incidental_tokens"])
    if lab:
        tokens += list(lab.get("containers", {}).values()) + list(lab.get("incidentals", []))
    return tokens
