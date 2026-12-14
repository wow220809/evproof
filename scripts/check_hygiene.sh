#!/usr/bin/env bash
# Fail-closed hygiene check for the public evproof repository.
# - Scans corpus/ for RFC1918 private IPs (use RFC 5737 198.51.100.x / 203.0.113.x instead).
# - Scans the repository (excluding synthetic unit tests) for live cloud token prefixes & PEM private keys.
# - Optionally loads local out-of-repo deny regexes from EVPROOF_HYGIENE_PATTERNS_FILE (one ERE per line).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

FAIL=0

run_grep_check() {
  local label="$1"
  local flags="$2"
  local pattern="$3"
  shift 3
  local targets=("$@")

  local output=""
  local rc=0
  # shellcheck disable=SC2086
  output="$(grep -rnE $flags --exclude-dir=.git --exclude="check_hygiene.sh" -- "$pattern" "${targets[@]}" 2>&1)" || rc=$?

  if [ "$rc" -eq 0 ]; then
    echo "[HYGIENE FAIL] $label:"
    printf '%s\n' "$output"
    FAIL=1
  elif [ "$rc" -eq 1 ]; then
    return 0
  else
    # Fail-closed on grep syntax/IO errors (exit code >= 2)
    echo "[HYGIENE ERROR] grep failed (rc=$rc) while checking '$label':"
    printf '%s\n' "$output"
    FAIL=1
  fi
}

# 1. RFC1918 private IPs inside corpus/ (must use RFC 5737 documentation ranges or loopback)
if [ -d "corpus" ]; then
  run_grep_check \
    "RFC1918 IP in corpus/ (use 198.51.100.x / 203.0.113.x instead)" \
    "" \
    '\b(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})\b' \
    "corpus"
fi

# 2. Live cloud/provider token prefixes and PEM private key headers across repo (excluding *_test.go synthetic fixtures)
run_grep_check \
  "Possible live token prefix or PEM private key header" \
  "--exclude=*_test.go" \
  '(LTAI[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{32,}|-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)' \
  "."

# 3. Optional local out-of-repo deny-pattern file (never committed to git)
DENY_FILE="${EVPROOF_HYGIENE_PATTERNS_FILE:-}"
if [ -n "$DENY_FILE" ]; then
  if [ ! -r "$DENY_FILE" ]; then
    echo "[HYGIENE ERROR] EVPROOF_HYGIENE_PATTERNS_FILE is set but unreadable: $DENY_FILE"
    exit 1
  fi
  while IFS= read -r pat || [ -n "$pat" ]; do
    case "$pat" in
      ""|\#*) continue ;;
    esac
    run_grep_check "Local deny pattern matched" "-i" "$pat" "."
  done < "$DENY_FILE"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Hygiene check FAILED. Sanitize files before committing."
  exit 1
fi

echo "HYGIENE_OK: zero RFC1918 corpus IPs, live secret prefixes, PEM private keys, or local deny matches detected."
