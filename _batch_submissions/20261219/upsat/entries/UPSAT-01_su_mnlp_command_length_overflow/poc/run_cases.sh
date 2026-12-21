#!/usr/bin/env bash
# Replay the boundary and value-control sequences in fresh processes.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE" || exit 2
for name in len255_tu len255_deadbeef len254_a5 len253_control len255_second_cmd; do
  timeout 15s ./replay_su_next_cmd "inputs/${name}.seq.bin" >"evidence/run_${name}.log" 2>&1
  rc=$?
  echo "CASE=$name RC=$rc"
  grep -E '^UART_WRAP|^STATE after_sch' "evidence/run_${name}.log" | tail -3
done
python3 verify_uart.py evidence
