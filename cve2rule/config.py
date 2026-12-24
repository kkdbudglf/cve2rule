"""Load config/pipeline.toml and .env (stdlib only)."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_env(path: Path = ROOT / ".env") -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if value.strip():
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


SETTINGS_LOCAL = ROOT / "config" / "settings.local.json"


def load(path: Path | None = None) -> dict:
    load_env()
    cfg = tomllib.loads((path or ROOT / "config" / "pipeline.toml").read_text(encoding="utf-8"))
    if SETTINGS_LOCAL.exists():  # web-editable overrides (gitignored); e.g. {"collect": {"cvss_versions": ["v3"]}}
        import json
        try:
            for sect, vals in json.loads(SETTINGS_LOCAL.read_text(encoding="utf-8")).items():
                if isinstance(vals, dict) and isinstance(cfg.get(sect), dict):
                    cfg[sect].update(vals)
                else:
                    cfg[sect] = vals
        except (json.JSONDecodeError, OSError):
            pass
    cfg["paths"] = {k: (ROOT / v).resolve() for k, v in cfg["paths"].items()}
    return cfg


def case_dir(cfg: dict, cve: str) -> Path:
    return cfg["paths"]["work"] / cve
