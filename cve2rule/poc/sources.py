"""PoC/exploit lookup per CVE. Only references are collected here: nothing is downloaded into, or run on, the host."""
from __future__ import annotations

import csv
import io
import json
import re
import time
from pathlib import Path
from urllib.parse import quote

from ..http import fetch, get_json, get_text, github_headers

RAW = "https://raw.githubusercontent.com"
EXPLOITDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
NUCLEI_INDEX = f"{RAW}/projectdiscovery/nuclei-templates/main/cves.json"
VULHUB_TREE = "https://api.github.com/repos/vulhub/vulhub/git/trees/master?recursive=1"


class Cache:
    """Bulk indexes (Exploit-DB CSV, nuclei cves.json, vulhub tree) re-downloaded at most every `hours`."""

    def __init__(self, root: Path, hours: float):
        self.root, self.max_age = root, hours * 3600
        root.mkdir(parents=True, exist_ok=True)

    def text(self, name: str, url: str, headers: dict | None = None) -> str:
        p = self.root / name
        if not p.exists() or time.time() - p.stat().st_mtime > self.max_age:
            body, _ = fetch(url, headers, timeout=300)
            p.write_bytes(body or b"")
        return p.read_text(encoding="utf-8", errors="replace")


class Finder:
    def __init__(self, cache_dir: Path, hours: float):
        self.cache = Cache(cache_dir, hours)
        self._exploitdb: dict[str, list[dict]] | None = None
        self._nuclei: dict[str, dict] | None = None
        self._vulhub: list[str] | None = None

    def find(self, cve: str, sources: list[str]) -> tuple[list[dict], dict]:
        """All hits, de-duplicated by URL, in `sources` order (then by GitHub stars)."""
        hits, errors, seen = [], {}, set()
        for rank, name in enumerate(sources):
            try:
                found = getattr(self, name)(cve.upper())
            except Exception as e:
                errors[name] = repr(e)
                continue
            for h in sorted(found, key=lambda h: -h.get("stars", 0)):
                if h["url"] not in seen:
                    seen.add(h["url"])
                    hits.append({**h, "rank": rank})
        return hits, errors

    # -- per-CVE lookups ------------------------------------------------------------------
    def poc_in_github(self, cve: str) -> list[dict]:
        data = get_json(f"{RAW}/nomi-sec/PoC-in-GitHub/master/{cve.split('-')[1]}/{cve}.json") or []
        return [{"source": "poc_in_github", "url": r["html_url"], "title": r.get("description") or r["full_name"],
                 "stars": r.get("stargazers_count", 0)} for r in data]

    def trickest(self, cve: str) -> list[dict]:
        md = get_text(f"{RAW}/trickest/cve/main/{cve.split('-')[1]}/{cve}.md") or ""
        poc = md.split("### POC", 1)[1] if "### POC" in md else ""
        return [{"source": "trickest", "url": u, "title": u}
                for u in dict.fromkeys(re.findall(r"^- (https?://\S+)", poc, re.M))]

    def github_search(self, cve: str) -> list[dict]:
        data = get_json(f"https://api.github.com/search/repositories?q={quote(cve)}&sort=stars&per_page=10",
                        github_headers()) or {}
        return [{"source": "github_search", "url": r["html_url"], "title": r.get("description") or r["full_name"],
                 "stars": r["stargazers_count"]}
                for r in data.get("items", [])
                if cve.lower() in f"{r['full_name']} {r.get('description') or ''}".lower()]

    # -- bulk indexes ---------------------------------------------------------------------
    def exploitdb(self, cve: str) -> list[dict]:
        if self._exploitdb is None:
            self._exploitdb = {}
            for row in csv.DictReader(io.StringIO(self.cache.text("exploitdb.csv", EXPLOITDB_CSV))):
                for code in (row.get("codes") or "").split(";"):
                    if code.startswith("CVE-"):
                        self._exploitdb.setdefault(code.upper(), []).append(row)
        return [{"source": "exploitdb", "url": f"https://www.exploit-db.com/exploits/{r['id']}",
                 "title": r["description"], "verified": r.get("verified") == "1"}
                for r in self._exploitdb.get(cve, [])]

    def nuclei(self, cve: str) -> list[dict]:
        if self._nuclei is None:
            self._nuclei = {}
            for line in self.cache.text("nuclei-cves.jsonl", NUCLEI_INDEX).splitlines():
                if line.strip():
                    t = json.loads(line)
                    self._nuclei[t["ID"].upper()] = t
        t = self._nuclei.get(cve)
        return [{"source": "nuclei", "title": t["Info"]["Name"],
                 "url": f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{t['file_path']}"}] if t else []

    def vulhub(self, cve: str) -> list[dict]:
        """A vulhub directory is both a PoC and a ready-made lab: the lab agent is told to start from it."""
        if self._vulhub is None:
            tree = json.loads(self.cache.text("vulhub-tree.json", VULHUB_TREE, github_headers()) or "{}")
            self._vulhub = [e["path"] for e in tree.get("tree", []) if e["type"] == "tree"]
        return [{"source": "vulhub", "url": f"https://github.com/vulhub/vulhub/tree/master/{p}", "title": p, "lab_hint": p}
                for p in self._vulhub if p.rsplit("/", 1)[-1].upper() == cve]
