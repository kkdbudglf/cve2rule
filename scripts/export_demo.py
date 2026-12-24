"""Export a read-only snapshot of the analyst console for GitHub Pages (docs/demo/).

    python scripts/export_demo.py [--limit 20]

The console's API responses are frozen into docs/demo/data/*.json and served by a fetch shim injected into
a copy of webui/index.html, so the page runs without the Python server, Docker or Claude Code.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cve2rule import config, web  # noqa: E402

OUT = ROOT / "docs" / "demo"
GROUPS = ("waiting", "in_progress", "done", "needs_human")

SHIM = """<script>
/* Read-only demo: answer the console's /api/* calls from a frozen snapshot (docs/demo/data). */
(function(){
  const base = new URL("data/", document.baseURI);
  const realFetch = window.fetch.bind(window);
  const key = (p) => p.replace(/^.*?\\/api\\//, "").replace(/[^A-Za-z0-9-]+/g, "_");
  const json = (o, s) => new Response(JSON.stringify(o), {status: s || 200, headers: {"Content-Type": "application/json"}});
  window.fetch = async (u, opt) => {
    const url = new URL(u, location.href);
    if (!/\\/api\\//.test(url.pathname)) return realFetch(u, opt);
    if (opt && opt.method === "POST") return json({error: "데모 페이지는 읽기 전용입니다. 실제 실행은 GitHub 저장소의 빠른 시작을 참고하세요."});
    const r = await realFetch(new URL(key(url.pathname) + (url.pathname.endsWith("/report") ? ".md" : ".json"), base));
    return r.ok ? r : json({error: "데모 스냅샷에 없는 항목입니다"}, 404);
  };
  window.EventSource = function(){ return {close(){}, addEventListener(){}, set onmessage(_){}, set onerror(_){}}; };
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest('a[href*="/api/"]');
    if (!a) return;
    e.preventDefault();
    window.open("https://github.com/kkdbudglf/cve2rule/tree/main/examples", "_blank", "noopener");
  }, true);
})();
</script>
<div style="position:fixed;left:50%;bottom:14px;transform:translateX(-50%);z-index:99;background:#1b1f24;color:#fff;
  font:600 12.5px/1.4 Pretendard,system-ui,sans-serif;padding:8px 14px;border-radius:999px;box-shadow:0 6px 20px rgba(0,0,0,.2)">
  읽기 전용 데모 · {stamp} 스냅샷 · <a href="https://github.com/kkdbudglf/cve2rule" style="color:#9ecbff">GitHub</a></div>
"""


def dump(name: str, obj) -> None:
    p = OUT / "data" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, default=str), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=20, help="CVEs to keep besides finished cases")
    args = ap.parse_args()
    cfg = config.load()

    board = web._board(cfg)
    for g in GROUPS:
        for item in board[g]:
            item["running"] = False
    done = board["done"]
    rest = sorted(board["waiting"] + board["in_progress"],
                  key=lambda c: (c["kev"], c["epss"] or 0, c["cvss"] or 0), reverse=True)[: args.limit]
    board = {"waiting": rest, "in_progress": [], "done": done, "needs_human": [], "stats": board["stats"]}
    dump("board.json", board)

    for item in done + rest:
        cve = item["cve"]
        detail = web._detail(cfg, cve) or {}
        detail["running"] = False
        detail["can_validate"] = detail["can_retry"] = False
        dump(f"cve_{cve}.json", detail)
        dump(f"cve_{cve}_rules.json", web._rule_files(cfg, cve))
        rp = config.case_dir(cfg, cve) / "REPORT.md"
        if rp.exists():
            (OUT / "data" / f"cve_{cve}_report.md").write_text(rp.read_text(encoding="utf-8"), encoding="utf-8")

    dump("autocollect.json", {"enabled": True, "interval_hours": 24, "at_time": "09:00", "last_run": None,
                              "next_run": None, "running": False})
    dump("refresh.json", {"running": False, "stage": None})
    dump("settings.json", {"env": {"docker": True, "tshark": True, "claude": True},
                           "keys": {"nvd_api_key": True, "github_token": True, "anthropic_api_key": False},
                           "cvss_versions": ["v3", "v4"]})

    stamp = board["done"][0]["updated"][:10] if board["done"] else ""
    html = (ROOT / "cve2rule" / "webui" / "index.html").read_text(encoding="utf-8")
    html = re.sub(r"<head>", "<head>\n<base href=\"./\">", html, count=1)
    html = html.replace("<script>", SHIM.replace("{stamp}", stamp) + "<script>", 1)
    (OUT / "index.html").write_text(html, encoding="utf-8")
    print(json.dumps({"out": str(OUT.relative_to(ROOT)), "cves": len(done) + len(rest), "stamp": stamp}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
