#!/usr/bin/env bash
# Scan-only exercises: no imports, execution or installation of the fixtures.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p ci-evidence
rc=0
case "${1:-}" in
  bandit)
    cat > "$tmp/fixture.py" <<'PY'
import pickle
def decode(data):
    return pickle.loads(data)
PY
    bandit -r "$tmp" -ll -ii -f json -o ci-evidence/negative-bandit.json || rc=$?
    ;;
  pip-audit)
    printf 'urllib3==1.26.5\n' > "$tmp/requirements.txt"
    pip-audit --strict --no-deps --disable-pip -r "$tmp/requirements.txt" -f json -o ci-evidence/negative-pip-audit.json || rc=$?
    ;;
  *) echo "Usage: $0 bandit|pip-audit" >&2; exit 2 ;;
esac
python scripts/verify_rejection.py "$1" "$rc" "ci-evidence/negative-$1.json"
