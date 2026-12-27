#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SCRIPTS=()
while IFS= read -r -d '' script; do
  SCRIPTS+=("$script")
done < <(git ls-files -z -- 'scripts/*.sh')

if [ "${#SCRIPTS[@]}" -eq 0 ]; then
  echo "No tracked shell scripts found under scripts/." >&2
  exit 1
fi

if ! command -v shellcheck >/dev/null 2>&1; then
  echo "shellcheck is required but was not found on PATH." >&2
  echo "Install shellcheck (e.g. 'sudo apt-get install shellcheck', 'brew install shellcheck', or 'winget install --id koalaman.shellcheck') and retry." >&2
  exit 1
fi

for script in "${SCRIPTS[@]}"; do
  bash -n "$script"
done

shellcheck "${SCRIPTS[@]}"
