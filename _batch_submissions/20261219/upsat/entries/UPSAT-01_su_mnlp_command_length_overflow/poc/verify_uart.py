#!/usr/bin/env python3
"""Compare full observed UART payloads with the uploaded script bytes."""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
INPUTS = HERE / "inputs"
LOGS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "evidence"

expected = {
    "len255_tu": (257, 255, bytes.fromhex("5455")),
    "len255_deadbeef": (257, 255, bytes.fromhex("dead")),
    "len254_a5": (256, 254, bytes.fromhex("54a5")),
    "len253_control": (255, 253, None),
    "len255_second_cmd": (257, 255, bytes.fromhex("5455")),
}

failures = []
for name, (uart_size, length, tail) in expected.items():
    script = (INPUTS / f"{name}.script").read_bytes()
    log_path = LOGS / f"run_{name}.log"
    text = log_path.read_text(encoding="utf-8", errors="replace")
    matches = re.findall(r"^UART_FULL size=(\d+) hex=([0-9A-F]*)$", text, re.M)
    if not matches:
        failures.append(f"{name}: no UART_FULL in {log_path}")
        continue
    size_s, hex_data = matches[0]
    data = bytes.fromhex(hex_data)
    if int(size_s) != uart_size or len(data) != uart_size:
        failures.append(f"{name}: bad UART size {size_s}/{len(data)}")
    # su_next_cmd emits cmd_id, len, then the length parameter bytes.
    expected_first = bytes((script[22], length)) + script[24:24 + length]
    if data != expected_first:
        mismatch = next((i for i, (a, b) in enumerate(zip(data, expected_first)) if a != b), None)
        failures.append(f"{name}: UART differs from script at {mismatch}")
    if tail is not None and data[-2:] != tail:
        failures.append(f"{name}: tail {data[-2:].hex()} != {tail.hex()}")
    state = re.search(r"^STATE after_sch .*file0_1=([0-9A-F]{4})", text, re.M)
    file0 = int(state.group(1)[:2], 16)
    file1 = int(state.group(1)[2:], 16)
    expected_file0 = script[277] if length >= 254 else script[0]
    expected_file1 = script[278] if length >= 255 else script[1]
    if file0 != expected_file0:
        failures.append(f"{name}: file_load_buf[0]={file0:02x}, expected {expected_file0:02x}")
    if file1 != expected_file1:
        failures.append(f"{name}: file_load_buf[1]={file1:02x}, expected {expected_file1:02x}")
    print(f"{name}: PASS uart={len(data)} expected={len(expected_first)} "
          f"last2={data[-2:].hex()} file0_1={file0:02x}{file1:02x}")

second_log = (LOGS / "run_len255_second_cmd.log").read_text(encoding="utf-8", errors="replace")
if second_log.count("UART_FULL size=2 hex=0600") != 1:
    failures.append("second command 0600 not observed exactly once")
else:
    print("len255_second_cmd: PASS second UART=0600")

if failures:
    print("FAILURES:")
    print("\n".join(failures))
    raise SystemExit(1)
print("ALL_UART_BYTE_CHECKS_PASS")
