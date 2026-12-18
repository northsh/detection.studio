#!/usr/bin/env bash
# Every rule must match every event in tests/attacks/<rule file name>.jsonl.
set -euo pipefail
status=0
for events in tests/attacks/*.jsonl; do
  rule="rules/$(basename "$events" .jsonl).yml"
  want=$(grep -c . "$events")
  got=$(sigma match -q --filter filters/ --product windows --category process_creation \
        -F jsonl -e "$events" "$rule" | grep -c . || true)
  if [ "$got" -ne "$want" ]; then
    echo "FAIL $rule matched $got of $want attack events"; status=1
  else
    echo "ok   $rule matched $got of $want"
  fi
done
exit $status
