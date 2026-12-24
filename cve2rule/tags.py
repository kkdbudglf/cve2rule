"""List-card tags derived from collected metadata.

- attack_tags: MITRE CWE id -> short attack-type label (CWE-89 -> "SQL Injection").
- tech_tags:   affected tech stack, from the GHSA package ecosystem when present, else a
               best-effort keyword scan of the description (CPE/ecosystem are often empty for
               freshly-disclosed CVEs, so the text heuristic is the fallback, not the source of truth).
- has_lab:     a vulhub environment exists for the CVE.
"""
from __future__ import annotations

# MITRE CWE -> concise attack-type label (common web/application weaknesses).
CWE_LABELS = {
    "CWE-79": "XSS", "CWE-80": "XSS", "CWE-89": "SQL Injection", "CWE-564": "SQL Injection",
    "CWE-78": "OS Command Injection", "CWE-77": "Command Injection", "CWE-94": "Code Injection",
    "CWE-95": "Code Injection", "CWE-22": "Path Traversal", "CWE-23": "Path Traversal",
    "CWE-98": "PHP File Inclusion", "CWE-73": "File Path Control", "CWE-352": "CSRF",
    "CWE-918": "SSRF", "CWE-611": "XXE", "CWE-91": "XML Injection", "CWE-502": "Deserialization",
    "CWE-434": "Unrestricted Upload", "CWE-306": "Missing Auth", "CWE-287": "Improper Auth",
    "CWE-288": "Auth Bypass", "CWE-862": "Missing Authorization", "CWE-863": "Incorrect Authorization",
    "CWE-284": "Improper Access Control", "CWE-285": "Improper Authorization", "CWE-639": "IDOR",
    "CWE-269": "Privilege Mgmt", "CWE-732": "Permission Issue", "CWE-798": "Hardcoded Credentials",
    "CWE-200": "Info Exposure", "CWE-201": "Info Exposure", "CWE-209": "Info Exposure",
    "CWE-416": "Use After Free", "CWE-415": "Double Free", "CWE-476": "NULL Deref",
    "CWE-787": "OOB Write", "CWE-125": "OOB Read", "CWE-119": "Memory Corruption",
    "CWE-120": "Buffer Overflow", "CWE-121": "Stack Overflow", "CWE-122": "Heap Overflow",
    "CWE-190": "Integer Overflow", "CWE-674": "Uncontrolled Recursion", "CWE-400": "Resource Exhaustion",
    "CWE-770": "Resource Exhaustion", "CWE-327": "Weak Crypto", "CWE-326": "Weak Crypto",
    "CWE-295": "Cert Validation", "CWE-20": "Improper Input Validation", "CWE-74": "Injection",
    "CWE-384": "Session Fixation", "CWE-601": "Open Redirect", "CWE-1236": "CSV Injection",
    "CWE-917": "Expression Injection", "CWE-444": "Request Smuggling",
}


def attack_tags(cwes) -> list[str]:
    """Mapped MITRE CWE labels only. Unmapped raw CWE ids are dropped (noise on the card)."""
    out: list[str] = []
    for c in (cwes or []):
        lab = CWE_LABELS.get((c or "").upper().strip())
        if lab and lab not in out:
            out.append(lab)
    return out[:3]


def has_lab(poc: dict | None) -> bool:
    """A vulhub environment exists: PoC and lab are ready-made, so reproduction rarely fails."""
    return any((h.get("source") or "") == "vulhub" for h in ((poc or {}).get("hits") or []))


def tech_tags(vendors=None, products=None) -> list[str]:
    """Affected tech as NVD/GHSA vendor + product tokens (e.g. laravel, framework).

    Deliberately NOT a keyword guess off the description: an empty tag is better than a wrong one.
    Often empty for freshly-disclosed CVEs (NVD CPE lags, GHSA package data is sparse)."""
    out: list[str] = []
    for x in list(vendors or []) + list(products or []):
        x = (x or "").strip()
        if x and x not in ("*", "-", "n/a") and x not in out:
            out.append(x)
    return out[:3]
