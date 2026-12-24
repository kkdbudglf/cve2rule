"""Local analyst console: a stdlib HTTP server over the SQLite state machine.

    python -m cve2rule web [--host 127.0.0.1] [--port 8787]

The scheduler runs unattended up to the PoC gate, so CVEs park at `poc_found` ("검토 대기"). An analyst
opens this console, reviews the waiting queue (CVE id, summary, CVSS, whether a public PoC
exists and how many references), and clicks "검증" to launch the on-demand pipeline
(`advance`: fetch the PoC -> build the isolated lab -> detonate + capture -> draft/validate
rules -> report). Nothing heavy runs until that click. The report (reported) is the final state —
"검증 완료".

Read endpoints open a fresh State per request so they always reflect what the background
`advance` subprocess has committed. No external dependencies (stdlib only).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import config, tags
from .state import NEEDS_HUMAN, State

ROOT = Path(__file__).resolve().parent.parent
UI = Path(__file__).resolve().parent / "webui" / "index.html"
CVE_PATH = r"(CVE-\d{4}-\d{4,})"

_jobs: dict[str, dict] = {}       # cve -> {"proc", "action", "started"}
_lock = threading.Lock()

# Manual intake ("최신화"): collect (fixed 24h window) -> PoC gate, run in one background thread.
_refresh: dict = {"running": False, "started": None, "finished": None,
                  "stage": None, "result": None, "error": None}
_refresh_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _state(cfg) -> State:
    return State(cfg["paths"]["state_db"])


def _scan_jobs() -> list[tuple[int, str, str]]:
    """(pid, cve, action) for every live `cve2rule advance <cve>` OS process.

    `_jobs` is in-memory, so a web-server restart loses track of a pipeline that is still running in
    a detached child. Scanning /proc recovers it, keeps the board/detail accurate, blocks a duplicate
    launch after a restart, and gives `_stop` the pid to signal.
    """
    jobs: list[tuple[int, str, str]] = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return jobs
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                args = [p.decode("utf-8", "replace") for p in f.read().split(b"\0") if p]
        except OSError:
            continue
        if "cve2rule" not in args:
            continue
        action = "advance" if "advance" in args else None
        if not action:
            continue
        for a in args:
            if re.fullmatch(CVE_PATH, a, re.I):
                jobs.append((int(pid), a.upper(), action))
                break
    return jobs


def _scan_running() -> dict:
    """CVE -> action for every live pipeline process (collapsed from `_scan_jobs`)."""
    return {cve: action for _, cve, action in _scan_jobs()}


def _alive(cve: str, live: dict | None = None) -> bool:
    j = _jobs.get(cve)
    if j and j["proc"].poll() is None:
        return True
    return cve in (live if live is not None else _scan_running())


def _launch(cfg, cve: str, action: str) -> dict:
    """Start `cve2rule <action> <cve>` in the background, logging to work/<cve>-<action>.out."""
    with _lock:
        if _alive(cve):
            return {"cve": cve, "started": False, "reason": "already running"}
        log = cfg["paths"]["work"] / f"{cve}-{action}.out"
        log.parent.mkdir(parents=True, exist_ok=True)
        fh = open(log, "w", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, "-m", "cve2rule", action, cve],
                                cwd=str(ROOT), stdout=fh, stderr=subprocess.STDOUT,
                                env=os.environ.copy(), start_new_session=True)  # own pgid -> killable as a group
        fh.close()  # the child keeps its own dup'd fd
        _jobs[cve] = {"proc": proc, "action": action, "started": _now(), "log": str(log)}
    return {"cve": cve, "started": True, "action": action}


def _kill(pid: int, sig: int) -> None:
    """Signal the process group (advance runs with start_new_session, so it leads its own group
    and the whole claude -p subtree goes with them) — never the web server's own group."""
    try:
        pgid = os.getpgid(pid)
        if pgid != os.getpgid(0):
            os.killpg(pgid, sig)
            return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _pids(cve: str) -> set[int]:
    live = {pid for pid, c, _ in _scan_jobs() if c == cve}
    j = _jobs.get(cve)
    if j and j["proc"].poll() is None:
        live.add(j["proc"].pid)
    return live


def _stop(cve: str) -> dict:
    """Cancel a running pipeline: SIGTERM the group, then SIGKILL survivors. A docker build already
    handed to the daemon keeps running server-side (use 완전 제거 to clean any leftover lab)."""
    pids = _pids(cve)
    if not pids:
        return {"cve": cve, "stopped": False, "reason": "no running job"}
    for pid in pids:
        _kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 6.0
    while time.monotonic() < deadline and _pids(cve):
        time.sleep(0.3)
    for pid in _pids(cve):
        _kill(pid, signal.SIGKILL)
    _jobs.pop(cve, None)
    return {"cve": cve, "stopped": True, "pids": sorted(pids)}


def _docker(cli: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([cli, *args], capture_output=True, text=True, timeout=timeout)
    except Exception as e:  # missing CLI / timeout: report, keep purging the rest
        return subprocess.CompletedProcess(list(args), 1, "", repr(e))


def _purge(cfg, cve: str) -> dict:
    """Full removal, back to never-seen: Docker (containers + built images + network), work/<cve>/,
    launch logs, and the DB row + event log. Leaves the shared work/cache/."""
    if _alive(cve):
        return {"cve": cve, "error": "실행 중 — 먼저 ‘검증 중지’를 누르세요"}
    cli = cfg["lab"]["container_cli"]
    cdir = config.case_dir(cfg, cve)
    compose = cdir / "lab" / "compose.yaml"
    removed = {"containers": 0, "images": 0, "networks": 0, "work": False, "logs": 0, "db": None}
    log: list[str] = []

    # graceful compose teardown (containers + project network), and the exact built-image names
    img_names: set[str] = set()
    if compose.exists():
        r = _docker(cli, "compose", "-f", str(compose), "down", "--volumes", "--remove-orphans", timeout=180)
        log.append("compose down: " + ((r.stderr or r.stdout).strip()[-160:] or "ok"))
        r = _docker(cli, "compose", "-f", str(compose), "config", "--format", "json")
        try:
            for svc in (json.loads(r.stdout or "{}").get("services") or {}).values():
                if svc.get("build") and svc.get("image"):
                    img_names.add(svc["image"])
        except json.JSONDecodeError:
            pass

    # containers by case label + name (catches a parked/partial build that never wrote compose)
    cids: set[str] = set()
    for filt in (f"label=cve2rule.case={cve}", f"name={cve}"):
        cids.update(_docker(cli, "ps", "-aq", "--filter", filt).stdout.split())
    for cid in cids:
        _docker(cli, "rm", "-f", cid)
    removed["containers"] = len(cids)

    # built images: exact names from the spec + a reference-pattern sweep; shared bases (python:*) stay
    img_ids = set(_docker(cli, "images", "-q", "--filter", f"reference={cve.lower()}-*").stdout.split())
    for ref in img_names:
        _docker(cli, "rmi", "-f", ref)
    for iid in img_ids:
        _docker(cli, "rmi", "-f", iid)
    removed["images"] = len(img_names | img_ids)

    # project network (<cve-lower>_lab), if compose down did not already drop it
    nids = set(_docker(cli, "network", "ls", "-q", "--filter", f"name={cve.lower()}").stdout.split())
    for nid in nids:
        _docker(cli, "network", "rm", nid)
    removed["networks"] = len(nids)

    # filesystem: work/<cve>/ + launch logs
    if cdir.exists():
        shutil.rmtree(cdir, ignore_errors=True)
        removed["work"] = not cdir.exists()
    for lg in cfg["paths"]["work"].glob(f"{cve}-*.out"):
        try:
            lg.unlink()
            removed["logs"] += 1
        except OSError:
            pass

    removed["db"] = _state(cfg).delete(cve)
    return {"cve": cve, "removed": removed, "log": log}


def _refresh_worker(cfg) -> None:
    """Collect recent CVEs over the configured look-back window, then run the PoC gate."""
    from datetime import timedelta
    from . import collect, poc, translate
    try:
        st = _state(cfg)
        until = datetime.now(timezone.utc)
        hours = cfg["schedule"]["lookback_hours"]   # fixed 24h intake window
        _refresh["stage"] = "collect"
        cres = collect.run(cfg, st, until - timedelta(hours=hours), until)
        _refresh["stage"] = "poc"
        pres = poc.run(cfg, st, None)
        found = sum(1 for p in pres if p.get("status") == "poc_found")
        # preprocessing: register the analyst queue already Korean-summarized (summary -> tags are derived)
        _refresh["stage"] = "summary"
        sres = translate.summarize_pending(cfg, st)
        _refresh["result"] = {"hours": hours, "seen": cres.get("seen"), "critical": cres.get("critical"),
                              "new": cres.get("new"), "poc_checked": len(pres), "poc_found": found,
                              "summarized": sres.get("translated"), "errors": cres.get("errors") or {}}
    except Exception as e:  # surface the reason instead of a silent dead thread
        _refresh["error"] = repr(e)
    finally:
        _refresh["stage"] = None
        _refresh["running"] = False
        _refresh["finished"] = _now()


def _start_refresh(cfg) -> dict:
    with _refresh_lock:
        if _refresh["running"]:
            return {"started": False, "reason": "already running", "stage": _refresh["stage"]}
        _refresh.update(running=True, started=_now(), finished=None, stage="collect", result=None, error=None)
    threading.Thread(target=_refresh_worker, args=(cfg,), daemon=True).start()
    return {"started": True, "hours": cfg["schedule"]["lookback_hours"]}


# ---- 자동 수집 (auto-collect): when ON, re-run the 24h intake (collect -> PoC gate) on a user-set
# schedule — every `interval_hours`, optionally anchored to a KST time of day (`at_time`, "HH:MM").
# State persists in work/autocollect.json so the toggle and schedule survive a web-server restart.
_KST = timezone(timedelta(hours=9))
_autocollect: dict = {"enabled": False, "interval_hours": 24, "at_time": None,
                      "last_run": None, "next_run": None}
_autocollect_lock = threading.Lock()


def _autocollect_path(cfg) -> Path:
    return cfg["paths"]["work"] / "autocollect.json"


def _autocollect_load(cfg) -> None:
    try:
        d = json.loads(_autocollect_path(cfg).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    _autocollect["enabled"] = bool(d.get("enabled"))
    try:
        _autocollect["interval_hours"] = max(1, int(d.get("interval_hours") or 24))
    except (TypeError, ValueError):
        _autocollect["interval_hours"] = 24
    at = d.get("at_time")
    _autocollect["at_time"] = at if isinstance(at, str) and re.fullmatch(r"\d{1,2}:\d{2}", at) else None
    _autocollect["last_run"] = d.get("last_run")
    if _autocollect["enabled"]:
        _autocollect["next_run"] = _autocollect_slot(datetime.now(timezone.utc)).isoformat(timespec="seconds")


def _autocollect_save(cfg) -> None:
    try:
        p = _autocollect_path(cfg)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({k: _autocollect[k] for k in ("enabled", "interval_hours", "at_time", "last_run")},
                                ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def _autocollect_slot(now: datetime) -> datetime:
    """The earliest scheduled run strictly after `now`, honouring interval and the optional KST anchor."""
    iv = timedelta(hours=max(1, int(_autocollect["interval_hours"])))
    at = _autocollect["at_time"]
    if not at:
        return now + iv
    try:
        hh, mm = (int(x) for x in at.split(":"))
    except ValueError:
        return now + iv
    base = now.astimezone(_KST).replace(hour=hh % 24, minute=mm % 60, second=0, microsecond=0).astimezone(timezone.utc)
    while base <= now:
        base += iv
    while base - iv > now:
        base -= iv
    return base


def _autocollect_status() -> dict:
    return {**{k: _autocollect[k] for k in ("enabled", "interval_hours", "at_time", "last_run", "next_run")},
            "running": _refresh["running"]}


def _autocollect_reschedule(enabled: bool) -> None:
    _autocollect["next_run"] = (_autocollect_slot(datetime.now(timezone.utc)).isoformat(timespec="seconds")
                                if enabled else None)


def _autocollect_loop(cfg) -> None:
    """Fire the intake when a scheduled slot comes due, then advance to the next slot. Checks every 30s."""
    while True:
        try:
            now = datetime.now(timezone.utc)
            nr = _autocollect.get("next_run")
            due = False
            if _autocollect["enabled"] and not _refresh["running"] and nr:
                try:
                    due = now >= datetime.fromisoformat(nr)
                except ValueError:
                    due = True
            if due:
                r = _start_refresh(cfg)
                if r.get("started"):
                    _autocollect["last_run"] = _now()
                    _autocollect["next_run"] = _autocollect_slot(datetime.now(timezone.utc)).isoformat(timespec="seconds")
                    _autocollect_save(cfg)
        except Exception:
            pass
        time.sleep(30)


def _collect_one(cfg, cve: str) -> dict:
    """Manual intake of a single CVE by id (ignores the 24h window), then the PoC gate on just that CVE."""
    from . import collect, poc
    st = _state(cfg)
    cres = collect.collect_cve(cfg, st, cve)
    if cres.get("error"):
        return {"cve": cve, "error": cres["error"]}
    pres = poc.run(cfg, st, [cve])
    p = pres[0] if pres else {}
    return {"cve": cve, "new": bool(cres.get("new")), "cvss": cres.get("cvss"),
            "status": p.get("status"), "hits": p.get("hits", 0)}


def _slim(r: dict, live: dict) -> dict:
    data = r.get("data") or {}
    coll = data.get("collect") or {}
    poc = data.get("poc") or {}
    return {"cve": r["cve"], "status": r["status"], "cvss": r["cvss"], "kev": bool(r["kev"]),
            "epss": r["epss"], "summary": r.get("summary"), "summary_ko": data.get("summary_ko"),
            "ko_skip": bool(data.get("summary_ko_failed")),
            "poc_total": poc.get("total"), "updated": r["updated"], "first_seen": r.get("first_seen"),
            "published": r.get("published"), "running": _alive(r["cve"], live),
            "sources": coll.get("sources") or [],
            "lab_ready": tags.has_lab(poc),
            "attack": tags.attack_tags(coll.get("cwes")),
            "tech": tags.tech_tags(coll.get("vendors"), coll.get("products"))}


def _count_sigs(txt: str) -> int:
    """One logical rule per non-comment line; '\\'-continued lines don't recount."""
    sigs, cont = 0, False
    for ln in txt.splitlines():
        s = ln.strip()
        if cont:
            cont = s.endswith("\\")
            continue
        if not s or s.startswith("#"):
            continue
        sigs += 1
        cont = s.endswith("\\")
    return sigs


def _stats(cfg, st: State) -> dict:
    """Header tiles: today's intake (KST), CVEs with a public PoC, finished cases, rules they produced."""
    today = datetime.now(_KST).date()
    rows = st.by_status()
    def seen_today(r) -> bool:
        try:
            return datetime.fromisoformat(r["first_seen"]).astimezone(_KST).date() == today
        except (TypeError, ValueError):
            return False
    done = [r for r in rows if r["status"] == "reported"]
    rules = 0
    for r in done:
        for f in (config.case_dir(cfg, r["cve"]) / "rules").glob("*.rules"):
            rules += _count_sigs(f.read_text(encoding="utf-8", errors="replace"))
    return {"today": sum(1 for r in rows if seen_today(r)),
            "poc": sum(1 for r in rows if r["status"] not in ("collected", "no_poc")),
            "done": len(done), "rules": rules}


def _bundle(cfg, cve: str) -> bytes | None:
    """One zip with what a detection engineer needs to deploy or review the case."""
    import io
    import zipfile
    cdir = config.case_dir(cfg, cve)
    if not any((cdir / "rules").glob("*.rules")):
        return None
    picks =["REPORT.md", "README.md", "lab/compose.yaml", "lab/lab.json", "lab/POC_PROVENANCE.md",
             "detection/pcap-diff.json", "rules/cases.json", "rules/validation/result.json"]
    files = [cdir / p for p in picks] + sorted((cdir / "rules").glob("*.rules")) + sorted(cdir.glob("runs/*/captures/*.pcap"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            if f.is_file():
                z.write(f, f"{cve}/{f.relative_to(cdir).as_posix()}")
    return buf.getvalue()


def _board(cfg) -> dict:
    st = _state(cfg)
    live = _scan_running()
    # A poc_found CVE with a live `advance` job is already being verified (lab build is the first
    # verification stage), so it belongs under 검증 진행 중, not the 검토 대기 queue.
    waiting_all = st.by_status("poc_found")
    running_wait = [r for r in waiting_all if _alive(r["cve"], live)]
    idle_wait = [r for r in waiting_all if not _alive(r["cve"], live)]
    groups = {
        "waiting": idle_wait,
        "in_progress": running_wait + st.by_status("lab_ready", "reproduced", "rule_draft", "validated"),
        "done": st.by_status("reported"),
        "needs_human": st.by_status("needs_human"),
    }
    return {**{k: [_slim(r, live) for r in v] for k, v in groups.items()}, "stats": _stats(cfg, st)}


def _rule_files(cfg, cve: str) -> dict:
    """Generated detection rules for the detail view: full text + signature count + validation alert counts."""
    cdir = config.case_dir(cfg, cve)
    rd = cdir / "rules"
    files = []
    for f in (sorted(rd.glob("*.rules")) if rd.exists() else []):
        txt = f.read_text(encoding="utf-8", errors="replace")
        files.append({"name": f.name, "text": txt, "sigs": _count_sigs(txt)})
    validation = []
    vdir = rd / "validation"
    if vdir.exists():
        for d in sorted(p for p in vdir.iterdir() if p.is_dir()):
            eve = d / "eve.json"
            alerts = 0
            if eve.exists():
                for ln in eve.read_text(encoding="utf-8", errors="replace").splitlines():
                    if '"event_type"' in ln and '"alert"' in ln:
                        alerts += 1
            validation.append({"name": d.name, "alerts": alerts})
    row = _state(cfg).get(cve) or {}
    data = row.get("data") or {}
    pocs = data.get("chosen_pocs") or [h.get("url") or h.get("link")
                                       for h in ((data.get("poc") or {}).get("hits") or [])[:3]]
    captures = sorted(p.name for p in cdir.glob("runs/**/*.pcap"))
    provenance = {"pocs": [p for p in pocs if p], "captures": captures}
    return {"cve": cve, "files": files, "validation": validation, "provenance": provenance}


def _stream(handler, cve: str) -> None:
    """SSE: push status/timeline changes and new log lines while a pipeline runs, until it ends.
    AI stages (claude -p) flush their result per stage, so this pushes stage transitions (<1s) and
    the tail of the active work/<cve>/logs/*.log — the real-time view for this data cadence."""
    try:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("X-Accel-Buffering", "no")
        handler.end_headers()
    except OSError:
        return
    cfg = handler.cfg
    w = handler.wfile

    def emit(event, obj):
        w.write((f"event: {event}\ndata: {json.dumps(obj, ensure_ascii=False, default=str)}\n\n").encode("utf-8"))
        w.flush()

    logdir = config.case_dir(cfg, cve) / "logs"
    last_status, last_nev, tails, hb = None, -1, {}, time.monotonic()
    deadline = time.monotonic() + 1800
    try:
        while time.monotonic() < deadline:
            row = _state(cfg).get(cve)
            if not row:
                emit("done", {"reason": "gone"}); return
            alive = _alive(cve)
            evs = _state(cfg).events(cve)
            if row["status"] != last_status or len(evs) != last_nev:
                emit("status", {"status": row["status"], "running": alive, "events": evs})
                last_status, last_nev = row["status"], len(evs)
            if logdir.exists():
                newest = max(logdir.glob("*.log"), key=lambda p: p.stat().st_mtime, default=None)
                if newest:
                    key = str(newest)
                    try:
                        sz = newest.stat().st_size
                        off = tails.get(key, max(0, sz - 6000))   # first touch: only the recent tail
                        if sz > off:
                            with open(newest, "r", encoding="utf-8", errors="replace") as f:
                                f.seek(off)
                                chunk = f.read()
                            tails[key] = sz
                            emit("log", {"file": newest.name, "text": chunk[-8000:]})
                    except OSError:
                        pass
            if not alive and row["status"] in ("reported", "needs_human", "no_poc"):
                emit("done", {"status": row["status"]}); return
            if time.monotonic() - hb > 15:
                w.write(b": hb\n\n"); w.flush(); hb = time.monotonic()
            time.sleep(1.0)
        emit("done", {"reason": "timeout"})
    except (BrokenPipeError, ConnectionResetError, OSError):
        return


def _artifacts(cdir: Path) -> dict:
    if not cdir.exists():
        return {"lab": [], "pcaps": [], "rules": [], "report": False}
    rel = lambda p: str(p.relative_to(cdir))
    return {
        "lab": sorted(rel(p) for p in cdir.glob("lab/*") if p.is_file()),
        "pcaps": sorted(rel(p) for p in cdir.glob("runs/**/*.pcap")),
        "rules": sorted(rel(p) for p in cdir.glob("rules/*.rules")),
        "report": (cdir / "REPORT.md").exists(),
    }


def _classify_issue(cfg, cve: str) -> dict:
    """Turn a parked (needs_human) CVE into an actionable diagnosis: category + reason + recommended action."""
    st = _state(cfg)
    note = ""
    for ev in reversed(st.events(cve)):
        if ev["dst"] == NEEDS_HUMAN:
            note = ev.get("note") or ""
            break
    cdir = config.case_dir(cfg, cve)
    esc = cdir / "lab" / "ESCALATION.md"
    esc_txt = esc.read_text(encoding="utf-8", errors="replace")[:2000] if esc.exists() else ""
    logtxt = ""
    ld = cdir / "logs"
    if ld.exists():
        newest = max(ld.glob("*.log"), key=lambda p: p.stat().st_mtime, default=None)
        if newest:
            try:
                logtxt = newest.read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                pass
    blob = (note + " " + esc_txt + " " + logtxt).lower()

    def r(cat, title, detail, action):
        return {"category": cat, "title": title, "detail": detail, "action": action, "note": note[:300]}

    if "[cyber]" in blob or "safeguard" in blob:
        return r("safeguard", "AI 세이프가드 오탐",
                 "방어용 격리 랩 구축이 Claude의 실시간 사이버 세이프가드에 오탐으로 걸렸습니다 — 정상적인 방어 작업인데도 비결정적으로 발생합니다. 자동 재시도도 모두 걸려 멈췄습니다. 다시 시도하면 통과할 가능성이 높습니다.", "retry")
    if any(k in blob for k in ("commercial", "license", "trial", "상용", "라이선스")):
        return r("commercial", "상용 소프트웨어",
                 "라이선스·트라이얼이 필요한 상용 제품이라 랩을 자동으로 받지 않고 중단했습니다. 수동으로 환경을 준비해야 합니다.", "manual")
    if any(k in blob for k in ("egress", "isolation", "no-egress", "격리")):
        return r("isolation", "격리 검증 실패",
                 "랩의 no-egress(외부 차단) 격리 검증을 통과하지 못했습니다. compose·network 설정을 확인한 뒤 재시도하세요.", "retry")
    if "compose.yaml" in blob or "lab.json" in blob:
        return r("lab", "랩 구성 미완성",
                 "에이전트가 compose.yaml·lab.json을 완성하지 못했습니다(세이프가드·대상 이미지 부재·네트워크 등). 재시도하거나 로그를 확인하세요.", "retry")
    if any(k in blob for k in ("usable flow", "reproduce", "capture", "재현")):
        return r("repro", "재현 실패",
                 "취약·패치 양쪽에서 PoC 트래픽을 확보하지 못해 룰을 뽑을 캡처가 없습니다. 재시도하거나 다른 PoC로 검증해 보세요.", "retry")
    if any(k in blob for k in ("traceback", "exception", "error")):
        return r("exception", "파이프라인 예외", note[:300] or "실행 중 예외가 발생했습니다.", "retry")
    return r("other", "확인 필요", note[:300] or "자동 흐름 밖에서 멈췄습니다. 아래 진행 이력을 확인하세요.", "retry")


def _detail(cfg, cve: str) -> dict | None:
    st = _state(cfg)
    row = st.get(cve)
    if not row:
        return None
    data = row.get("data") or {}
    poc = data.get("poc") or {}
    coll = data.get("collect") or {}
    cdir = config.case_dir(cfg, cve)
    return {
        "cve": cve, "status": row["status"], "cvss": row["cvss"], "cvss_version": row["cvss_version"],
        "vector": row["vector"], "kev": bool(row["kev"]), "epss": row["epss"],
        "summary": row.get("summary"), "summary_ko": data.get("summary_ko"),
        "published": row.get("published"), "updated": row["updated"],
        "affected": coll.get("affected") or [],
        "attack": tags.attack_tags(coll.get("cwes")), "tech": tags.tech_tags(coll.get("vendors"), coll.get("products")),
        "poc": {"total": poc.get("total"), "hits": (poc.get("hits") or [])[:10]},
        "events": st.events(cve), "artifacts": _artifacts(cdir), "running": _alive(cve),
        "job_started": (_jobs.get(cve) or {}).get("started"),
        "job_action": (_jobs.get(cve) or {}).get("action"),
        "can_validate": row["status"] == "poc_found",
        "can_retry": row["status"] == NEEDS_HUMAN,
        "issue": _classify_issue(cfg, cve) if row["status"] == NEEDS_HUMAN else None,
    }


# Flow statuses a parked (needs_human) CVE can resume from on 재시도 — mirrors pipeline.STAGES keys.
_RESUMABLE = ("poc_found", "lab_ready", "reproduced", "rule_draft", "validated")


def _prepark(st, cve: str) -> str:
    """The flow status a needs_human CVE last diverted from — where a retry resumes.
    Falls back to poc_found (rebuild from the lab stage) when no resumable origin is on record."""
    for ev in reversed(st.events(cve)):
        if ev["dst"] == NEEDS_HUMAN and ev["src"] in _RESUMABLE:
            return ev["src"]
    return "poc_found"


def _safe_file(cdir: Path, relpath: str) -> Path | None:
    try:
        p = (cdir / relpath).resolve()
        p.relative_to(cdir.resolve())
        return p if p.is_file() else None
    except (ValueError, OSError):
        return None


ENV_PATH = ROOT / ".env"
_SECRET_KEYS = {"nvd_api_key": "NVD_API_KEY", "github_token": "GITHUB_TOKEN", "anthropic_api_key": "ANTHROPIC_API_KEY"}


def _env_set(updates: dict) -> None:
    """Upsert KEY=value lines in .env and update the live process env (running collects read os.environ)."""
    lines = ENV_PATH.read_text(encoding="utf-8").splitlines() if ENV_PATH.exists() else []
    for key, val in updates.items():
        for i, ln in enumerate(lines):
            if ln.strip().startswith(f"{key}="):
                lines[i] = f"{key}={val}"
                break
        else:
            lines.append(f"{key}={val}")
        if val:
            os.environ[key] = val
        else:
            os.environ.pop(key, None)
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _settings_get(cfg) -> dict:
    """Current settings for the console. Secrets are reported as set/unset only, never echoed back."""
    return {
        "keys": {name: bool(os.environ.get(env)) for name, env in _SECRET_KEYS.items()},
        "cvss_versions": cfg["collect"].get("cvss_versions") or ["v3", "v4"],
        "min_cvss": cfg["collect"].get("min_cvss"),
        "env": {"docker": bool(shutil.which(cfg["lab"]["container_cli"])),
                "tshark": bool(shutil.which("tshark") or os.environ.get("TSHARK")),
                "claude": bool(shutil.which("claude"))},
    }


def _settings_set(body: dict) -> None:
    """Write provided secrets to .env and non-secret overrides to config/settings.local.json."""
    env_updates = {env: body[name].strip() for name, env in _SECRET_KEYS.items()
                   if isinstance(body.get(name), str) and body[name].strip()}
    if env_updates:
        _env_set(env_updates)
    if "cvss_versions" in body:
        vers = [v for v in (body.get("cvss_versions") or []) if v in ("v3", "v4")]
        cur = {}
        if config.SETTINGS_LOCAL.exists():
            try:
                cur = json.loads(config.SETTINGS_LOCAL.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                cur = {}
        cur.setdefault("collect", {})["cvss_versions"] = vers
        config.SETTINGS_LOCAL.write_text(json.dumps(cur, indent=2), encoding="utf-8")


class Handler(BaseHTTPRequestHandler):
    cfg = None

    def log_message(self, *a):  # keep the console quiet
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", download=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        self.wfile.write(data)

    def _json_body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or "{}") if n else {}
        except (ValueError, json.JSONDecodeError):
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path in ("/", "/index.html"):
            self._send(200, UI.read_bytes() if UI.exists() else b"UI missing",
                       "text/html; charset=utf-8")
            return
        if path == "/api/board":
            self._send(200, json.dumps(_board(self.cfg), ensure_ascii=False, default=str))
            return
        if path == "/api/autocollect":
            self._send(200, json.dumps(_autocollect_status(), ensure_ascii=False, default=str))
            return
        if path == "/api/refresh":
            self._send(200, json.dumps(_refresh, ensure_ascii=False, default=str))
            return
        if path == "/api/settings":
            self._send(200, json.dumps(_settings_get(self.cfg), ensure_ascii=False, default=str))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}", path, re.I)
        if m:
            d = _detail(self.cfg, m.group(1).upper())
            self._send(200 if d else 404, json.dumps(d or {"error": "not found"}, ensure_ascii=False, default=str))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/rules", path, re.I)
        if m:
            self._send(200, json.dumps(_rule_files(self.cfg, m.group(1).upper()), ensure_ascii=False, default=str))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/stream", path, re.I)
        if m:
            _stream(self, m.group(1).upper())
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/report", path, re.I)
        if m:
            rp = config.case_dir(self.cfg, m.group(1).upper()) / "REPORT.md"
            self._send(200 if rp.exists() else 404,
                       rp.read_text(encoding="utf-8") if rp.exists() else "(아직 보고서 없음)",
                       "text/plain; charset=utf-8")
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/bundle", path, re.I)
        if m:
            cve = m.group(1).upper()
            z = _bundle(self.cfg, cve)
            if z:
                self._send(200, z, "application/zip", download=f"{cve}.zip")
            else:
                self._send(404, json.dumps({"error": "no artefacts"}))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/file", path, re.I)
        if m:
            cdir = config.case_dir(self.cfg, m.group(1).upper())
            rel = (parse_qs(u.query).get("path") or [""])[0]
            fp = _safe_file(cdir, rel)
            if fp:
                self._send(200, fp.read_bytes(), "application/octet-stream", download=fp.name)
            else:
                self._send(400, json.dumps({"error": "bad path"}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path == "/api/refresh":
            self._send(200, json.dumps(_start_refresh(self.cfg), ensure_ascii=False))
            return
        if self.path == "/api/autocollect":
            body = self._json_body()
            with _autocollect_lock:
                if "enabled" in body:
                    _autocollect["enabled"] = bool(body["enabled"])
                if "interval_hours" in body:
                    try:
                        _autocollect["interval_hours"] = max(1, min(8760, int(float(body["interval_hours"]))))
                    except (TypeError, ValueError):
                        pass
                if "at_time" in body:
                    at = (body.get("at_time") or "").strip()
                    _autocollect["at_time"] = at if re.fullmatch(r"\d{1,2}:\d{2}", at) else None
                _autocollect_reschedule(_autocollect["enabled"])
                _autocollect_save(self.cfg)
            self._send(200, json.dumps(_autocollect_status(), ensure_ascii=False, default=str))
            return
        if self.path == "/api/collect":
            cve = (self._json_body().get("cve") or "").strip().upper()
            if not re.fullmatch(CVE_PATH, cve, re.I):
                self._send(400, json.dumps({"error": "CVE 번호 형식이 올바르지 않습니다 (예: CVE-2026-12345)"}, ensure_ascii=False))
                return
            res = _collect_one(self.cfg, cve)
            self._send(502 if res.get("error") else 200, json.dumps(res, ensure_ascii=False, default=str))
            return
        if self.path == "/api/settings":
            _settings_set(self._json_body())
            Handler.cfg = config.load()
            self._send(200, json.dumps(_settings_get(Handler.cfg), ensure_ascii=False, default=str))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/translate", self.path, re.I)
        if m:
            from . import translate
            res = translate.summary_ko(self.cfg, _state(self.cfg), m.group(1).upper())
            self._send(200, json.dumps(res, ensure_ascii=False))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/stop", self.path, re.I)
        if m:
            self._send(200, json.dumps(_stop(m.group(1).upper()), ensure_ascii=False))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/purge", self.path, re.I)
        if m:
            res = _purge(self.cfg, m.group(1).upper())
            self._send(409 if res.get("error") else 200, json.dumps(res, ensure_ascii=False))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/retry", self.path, re.I)
        if m:
            cve = m.group(1).upper()
            st = _state(self.cfg)
            row = st.get(cve)
            if not row:
                self._send(404, json.dumps({"error": "unknown cve"}))
                return
            if row["status"] != NEEDS_HUMAN:
                self._send(409, json.dumps({"error": f"status is {row['status']}, needs {NEEDS_HUMAN}"}))
                return
            if _alive(cve):
                self._send(409, json.dumps({"error": "already running"}))
                return
            resume = _prepark(st, cve)
            st.set_status(cve, resume, note=f"재시도 → {resume}")
            res = _launch(self.cfg, cve, "advance")
            res["resumed_from"] = resume
            self._send(200, json.dumps(res, ensure_ascii=False))
            return
        m = re.fullmatch(rf"/api/cve/{CVE_PATH}/validate", self.path, re.I)
        if not m:
            self._send(404, json.dumps({"error": "not found"}))
            return
        cve = m.group(1).upper()
        st = _state(self.cfg)
        row = st.get(cve)
        if not row:
            self._send(404, json.dumps({"error": "unknown cve"}))
            return
        if row["status"] != "poc_found":
            self._send(409, json.dumps({"error": f"status is {row['status']}, needs poc_found"}))
            return
        # record the analyst's PoC selection so the lab stage builds a flow per chosen PoC
        pocs = [p for p in (self._json_body().get("pocs") or []) if isinstance(p, str)]
        st.set_status(cve, row["status"], data={"chosen_pocs": pocs})
        res = _launch(self.cfg, cve, "advance")
        self._send(200, json.dumps(res, ensure_ascii=False))


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    cfg = config.load()
    Handler.cfg = cfg
    _autocollect_load(cfg)
    threading.Thread(target=_autocollect_loop, args=(cfg,), daemon=True).start()
    # CVEs gated from the CLI or cron skip the console's 최신화 preprocessing; summarize them in the background
    from . import translate
    threading.Thread(target=lambda: translate.summarize_pending(cfg, _state(cfg)), daemon=True).start()
    srv = ThreadingHTTPServer((host, port), Handler)
    print(json.dumps({"web": f"http://{host}:{port}", "state_db": str(cfg["paths"]["state_db"])},
                     ensure_ascii=False))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
