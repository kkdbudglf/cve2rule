"""CISA Known Exploited Vulnerabilities catalog."""
from ..http import get_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def catalog() -> set[str]:
    return {v["cveID"] for v in get_json(URL)["vulnerabilities"]}
