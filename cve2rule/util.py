"""Shared helpers: subprocess, hashing, gzip-transparent pcap access."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path


def sh(cmd: list[str], timeout: int = 120, input: str | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, input=input, cwd=cwd)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def file_meta(path: Path, rel_to: Path | None = None) -> dict:
    if not path.exists():
        return {"file": path.name, "exists": False}
    name = path.relative_to(rel_to).as_posix() if rel_to else path.name
    return {"file": name, "exists": True, "size": path.stat().st_size, "sha256": sha256(path)}


@contextlib.contextmanager
def plain_pcap(path: Path):
    """Yield a readable .pcap path; `*.pcap.gz` (how examples/ stores captures) is inflated to a temp dir."""
    if path.suffix != ".gz":
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="c2r-pcap-") as tmp:
        out = Path(tmp) / path.stem
        with gzip.open(path, "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        yield out
