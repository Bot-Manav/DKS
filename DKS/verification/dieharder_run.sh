#!/usr/bin/env bash
# Usage: verification/dieharder_run.sh <binary-file> <log-file>
# Runs a selected set of Dieharder tests ("Good" reliability ones) on a binary file.
# Dieharder rewinds the file when it runs out of data and reports the number of rewinds.
# Each test is limited to DH_TIMEOUT seconds (default 600). A test that hits the limit is logged
# as TIMEOUT and is NOT counted as a pass.
# Test 200 (rgb_bitdist) requires a positive ntuple (-n), configured via DH_NTUPLE (default 1).
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <binary-file> <log-file>" >&2
  exit 2
fi

FILE="$1"
LOG="$2"
TO="${DH_TIMEOUT:-600}"
NTUPLE="${DH_NTUPLE:-1}"

if [ ! -f "$FILE" ] || [ ! -r "$FILE" ]; then
  echo "Error: input file '$FILE' does not exist or is not readable" >&2
  exit 2
fi

for cmd in dieharder timeout; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' not found in PATH" >&2
    exit 127
  fi
done

: > "$LOG"
overall_rc=0

for t in 0 1 2 3 4 8 9 10 11 12 13 15 16 17 100 101 102 200 201 202 203 204 205; do
  echo "### test $t" >> "$LOG"
  extra=()
  if [ "$t" -eq 200 ]; then
    extra=(-n "$NTUPLE")
  fi
  if timeout "$TO" dieharder -g 201 -f "$FILE" -d "$t" "${extra[@]}" >> "$LOG" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  if [ "$rc" -eq 124 ]; then
    echo "### TIMEOUT test $t after ${TO}s" >> "$LOG"
    overall_rc=1
  elif [ "$rc" -ne 0 ]; then
    echo "### ERROR test $t exited with code $rc" >> "$LOG"
    overall_rc=1
  fi
done

echo "### finished" >> "$LOG"
exit "$overall_rc"
