"""FIRST EPSS - probability of exploitation in the next 30 days."""
from ..http import get_json

URL = "https://api.first.org/data/v1/epss"


def lookup(cves: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in range(0, len(cves), 100):
        data = get_json(f"{URL}?cve={','.join(cves[i:i + 100])}") or {}
        out.update({d["cve"]: float(d["epss"]) for d in data.get("data", [])})
    return out
