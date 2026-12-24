#!/usr/bin/env bash
# CVE2Rule — one-shot environment setup for a fresh machine.
# Does every NON-interactive step and prints exactly what a human must still do.
# Safe to re-run. Does NOT use sudo and does NOT touch secrets.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
ok(){ printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn(){ printf '  \033[33m!\033[0m %s\n' "$*"; }
miss(){ printf '  \033[31m✗\033[0m %s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

NEED_HUMAN=()

echo "=== CVE2Rule setup @ $ROOT ==="

echo "[1/5] system tools (install needs sudo — this script won't)"
for t in docker tshark python3; do
  if have "$t"; then ok "$t ($($t --version 2>&1 | head -1))"
  else miss "$t missing"; NEED_HUMAN+=("install $t  ->  sudo apt-get install -y docker.io tshark python3 python3-venv python3-pip"); fi
done
if have docker; then
  if docker info >/dev/null 2>&1; then ok "docker daemon up"
  else warn "docker installed but daemon not reachable"; NEED_HUMAN+=("start docker  ->  sudo service docker start   (and add yourself: sudo usermod -aG docker \$USER, then re-login)"); fi
fi

echo "[2/5] Claude Code CLI (runs the AI lab/rule/report stages)"
if have claude; then ok "claude ($(claude --version 2>&1 | head -1))"
else miss "claude missing"; NEED_HUMAN+=("install Claude Code  ->  curl -fsSL https://claude.ai/install.sh | bash   (then: claude   to log in once)"); fi

echo "[3/5] python venv + package"
if [ ! -d .venv ]; then python3 -m venv .venv 2>/dev/null && ok "created .venv" || warn "could not create .venv (python3-venv installed?)"; else ok ".venv exists"; fi
if [ -d .venv ]; then
  # shellcheck disable=SC1091
  . .venv/bin/activate
  pip install -q -e . 2>/dev/null && ok "pip install -e . done (cve2rule CLI ready)" || warn "pip install -e . failed — check Python/deps"
fi

echo "[4/5] .env scaffold"
if [ ! -f .env ]; then cp .env.example .env && ok "created .env from template"; else ok ".env exists"; fi
# report which keys are empty (do NOT print values)
while IFS= read -r line; do
  case "$line" in \#*|'') continue;; esac
  k="${line%%=*}"; v="${line#*=}"
  if [ -z "$v" ]; then warn "$k is empty"; fi
done < .env
[ -z "$(grep -E '^ANTHROPIC_API_KEY=.+' .env 2>/dev/null)" ] && NEED_HUMAN+=("either run 'claude' to log in, OR put ANTHROPIC_API_KEY=... in .env")

echo "[5/5] smoke check (non-network)"
if [ -d .venv ]; then
  python3 -m cve2rule --help >/dev/null 2>&1 && ok "cve2rule CLI responds" || warn "cve2rule CLI not importable yet"
  python3 -m unittest discover -s tests >/dev/null 2>&1 && ok "unit tests pass" || warn "unit tests not passing yet"
fi

echo
if [ ${#NEED_HUMAN[@]} -eq 0 ]; then
  echo "=== READY. Next: python -m cve2rule collect --hours 24 && python -m cve2rule web ==="
else
  echo "=== HUMAN ACTIONS NEEDED (do these, then re-run ./setup.sh): ==="
  i=1; for a in "${NEED_HUMAN[@]}"; do echo "  $i) $a"; i=$((i+1)); done
fi
