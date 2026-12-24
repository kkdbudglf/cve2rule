"""Capture differential: lines the vulnerable build's traffic carries that the fixed build's (same input) does not.

This is the raw material for invariants. Lines that differ only because of lab naming (container hosts,
session ids, boundaries) are flagged as incidentals so they never reach a rule.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from ..util import plain_pcap, sh

CAP = 256 * 1024  # bytes kept per direction per stream: headers, error pages and request framing fit
# Per-response noise and build banners: they differ between any two captures, so they are not evidence.
VOLATILE = re.compile(r"^(date|content-length|last-modified|etag|expires|age|keep-alive|set-cookie|server|x-powered-by):", re.I)


def tshark() -> str:
    candidates = [os.environ.get("TSHARK"), shutil.which("tshark"),
                  str(Path(os.environ.get("ProgramFiles", "/nonexistent")) / "Wireshark" / "tshark.exe")]
    exe = next((c for c in candidates if c and Path(c).exists()), None)
    if not exe:
        raise RuntimeError("tshark not found (install Wireshark/tshark or set TSHARK)")
    return exe


def streams(pcap: Path) -> list[tuple[bytes, bytes]]:
    """[(client->server, server->client)] per TCP stream with payload, each direction capped at CAP bytes.

    ONE tshark pass over the whole pcap (stream id + ports + raw payload per packet), reassembled per
    stream/direction in Python — the first payload-bearing packet of a stream is client->server. This
    replaces an older `follow,tcp,raw` call PER stream, which re-parsed the entire pcap once per stream
    (O(streams) full passes) and took ~25 min on a ~300-stream capture. lines() is set-based,
    so capture-order concatenation, retransmits and duplicates yield the same signatures as full stream
    reassembly — verified byte-identical against the old path on a real lab capture.
    """
    exe = tshark()
    smap: dict[int, dict] = {}
    with plain_pcap(pcap) as p:
        out = sh([exe, "-r", str(p), "-Y", "tcp.len > 0", "-T", "fields",
                  "-e", "tcp.stream", "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "tcp.payload"],
                 timeout=600).stdout
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        sid_s, sport, dport, payload = parts[0], parts[1], parts[2], parts[3]
        if not sid_s or not payload:
            continue
        try:
            sid = int(sid_s)
        except ValueError:
            continue
        raw = bytes.fromhex(payload.replace(":", ""))
        st = smap.setdefault(sid, {"first": None, "c2s": bytearray(), "s2c": bytearray()})
        key = (sport, dport)
        if st["first"] is None:
            st["first"] = key                              # first payload packet = client -> server
        buf = st["c2s"] if key == st["first"] else st["s2c"]
        if len(buf) < CAP:
            buf += raw[: CAP - len(buf)]
    return [(bytes(v["c2s"]), bytes(v["s2c"])) for _, v in sorted(smap.items())]


def lines(data: bytes) -> set[str]:
    """Mostly-printable lines of 4..400 chars (bulk filler and binary blobs drop out)."""
    out = set()
    for ln in re.split(r"\r?\n", data.decode("latin-1")):
        ln = ln.strip()
        if 4 <= len(ln) <= 400 and sum(ch.isprintable() for ch in ln) >= 0.9 * len(ln):
            out.add(ln)
    return out


def diff(vuln: Path, fixed: Path, incidentals: list[str] = (), limit: int = 100) -> dict:
    sides = {}
    for name, pcap in (("vuln", vuln), ("fixed", fixed)):
        c2s, s2c = set(), set()
        for a, b in streams(pcap):
            c2s |= lines(a)
            s2c |= lines(b)
        sides[name] = {"to_server": c2s, "to_client": s2c}

    tokens = [t.lower() for t in incidentals if t]
    def split(only: set[str]) -> dict:
        volatile = {ln for ln in only if VOLATILE.match(ln)}
        inc = {ln for ln in only - volatile if any(t in ln.lower() for t in tokens)}
        return {"candidates": sorted(only - volatile - inc)[:limit], "incidental": sorted(inc)[:limit],
                "volatile": sorted(volatile)[:limit]}

    out = {d: {"vuln_only": split(sides["vuln"][d] - sides["fixed"][d]),
               "fixed_only": split(sides["fixed"][d] - sides["vuln"][d])}
           for d in ("to_server", "to_client")}
    # The attack request is sent identically to vuln and fixed, so it never lands in to_server.vuln_only.
    # Surface the vulnerable run's request verbatim as the source for the request-side ("Attempt") rule;
    # the response rule still comes from to_client.vuln_only (the fixed-diffed, reliable signature).
    out["attack_request"] = split(sides["vuln"]["to_server"])
    return out
