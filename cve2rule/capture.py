"""Stage 5 - tcpdump sidecar joined to the target container's network namespace (no host or bridge sniffing)."""
from __future__ import annotations

import time
from pathlib import Path

from .util import file_meta, sh


class Sniffer:
    def __init__(self, cli: str, image: str, iface: str = "any", label: str = "cve2rule=sniffer"):
        self.cli, self.image, self.iface, self.label = cli, image, iface, label
        self.name: str | None = None

    def start(self, target: str) -> None:
        self.name = f"{target}-sniffer"
        sh([self.cli, "rm", "-f", self.name])
        r = sh([self.cli, "run", "-d", "--name", self.name, "--label", self.label,
                "--network", f"container:{target}", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN",
                self.image, "-i", self.iface, "-U", "-s", "0", "-w", "/tmp/c.pcap"])
        if r.returncode:
            raise RuntimeError(f"sniffer for {target} failed: {r.stderr.strip()[:300]}")
        time.sleep(2)  # let tcpdump open the interface before the first SYN

    def save(self, dest: Path) -> dict:
        assert self.name, "start() first"
        time.sleep(1)  # trailing FIN/ACKs
        dest.parent.mkdir(parents=True, exist_ok=True)
        sh([self.cli, "stop", "-t", "3", self.name])
        sh([self.cli, "cp", f"{self.name}:/tmp/c.pcap", str(dest)])
        sh([self.cli, "rm", "-f", self.name])
        self.name = None
        return file_meta(dest)
