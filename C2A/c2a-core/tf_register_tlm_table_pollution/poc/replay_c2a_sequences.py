#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : replay_c2a_sequences.py
# @Author       : zqy
# @Version      : python3.12 及以上（仅用标准库）
# @Time         : 2026/12/16 21:38
# @Software     : VSCode
# @Description  : 对 C2A 命令服务的 UDP 进程重放命令帧序列，记录每帧回执与进程的退出或存活状态。
# @Details      :
#   【用法】python3 poc/replay_c2a_sequences.py --sequences <序列目录或单个 json>
#     --service <服务程序> --workdir <服务工作目录> --out-dir <输出目录> --start-port 23300
#     --ack-timeout 1.0 --observe-seconds 5      # 在报告根目录运行
#   【输入】actions[].frames 或顶层 frames；每帧是完整 UDP 载荷 hex。
#   【输出】<输出目录>/replay_results.json，以及每个序列一份 <run_id>.service.log；
#     每个序列各起一个服务进程，端口 = --start-port + 序列序号。
#   【边界】只管理本脚本启动的 PID；超时不直接判崩溃，必须记录 returncode。
#     本脚本不做栈采样；可在存活时由外部 gdb 追加证据。
# ------------------------------------------------------------------
import argparse
import json
import socket
import subprocess
import time
from pathlib import Path


def load_sequences(path):
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        if "sequences" in data and "actions" not in data:
            return load_sequences(path.parent)
        return [data]
    result = []
    for item in sorted(path.glob("*.json")):
        if item.name == "index.json":
            continue
        data = json.loads(item.read_text(encoding="utf-8"))
        if isinstance(data, dict) and ("actions" in data or "frames" in data):
            result.append(data)
    return result


def frames_of(record):
    frames = list(record.get("frames") or [])
    if frames:
        return frames
    for action in record.get("actions", []):
        frames.extend(action.get("frames") or [])
    return frames


def wait_ready(log_path, proc, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if log_path.exists() and "listening on" in log_path.read_text(
                encoding="utf-8", errors="replace"):
            return True
        time.sleep(0.02)
    return False


def replay(record, service, workdir, port, out_dir, ack_timeout, observe_seconds):
    run_id = record.get("run_id") or record.get("sequence_id") or "sequence"
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in run_id)
    log_path = out_dir / (safe + ".service.log")
    started = time.monotonic()
    result = {"run_id": run_id, "port": port, "frames_sent": 0,
              "acks": [], "status": "not_started"}
    with log_path.open("wb") as log:
        proc = subprocess.Popen([service, str(port)], cwd=str(workdir),
                                stdout=log, stderr=subprocess.STDOUT)
        result["pid"] = proc.pid
        try:
            if not wait_ready(log_path, proc):
                result.update(status="start_failed", returncode=proc.poll())
                return result
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(ack_timeout)
            for index, frame_hex in enumerate(frames_of(record)):
                if proc.poll() is not None:
                    result.update(status="exited_before_send", failed_index=index,
                                  returncode=proc.returncode)
                    break
                frame = bytes.fromhex(frame_hex)
                sock.sendto(frame, ("127.0.0.1", port))
                result["frames_sent"] += 1
                item = {"index": index, "frame": frame_hex}
                try:
                    data, _ = sock.recvfrom(64)
                    item.update(ack_hex=data.hex(),
                                response_status=int.from_bytes(data[:2], "little")
                                if len(data) >= 2 else None)
                except socket.timeout:
                    item["ack"] = "timeout"
                    # 给进程一个短窗口记录信号退出，再继续发送或停止。
                    time.sleep(0.2)
                    if proc.poll() is not None:
                        item["returncode_after_timeout"] = proc.returncode
                        result["acks"].append(item)
                        result.update(status="crashed", failed_index=index,
                                      returncode=proc.returncode)
                        break
                result["acks"].append(item)
            else:
                # 全部帧已发送；末帧也可能超时，观察期从发送结束开始。
                pass
            if result["status"] == "not_started":
                deadline = time.monotonic() + observe_seconds
                while time.monotonic() < deadline and proc.poll() is None:
                    time.sleep(0.05)
                code = proc.poll()
                if code is None:
                    result.update(status="alive_after_observe", returncode=None,
                                  observe_seconds=observe_seconds)
                elif code < 0:
                    result.update(status="crashed", returncode=code, signal=-code)
                else:
                    result.update(status="exited", returncode=code)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                result["cleanup_returncode"] = proc.returncode
            else:
                result["returncode"] = proc.returncode
            result["wall_ms"] = (time.monotonic() - started) * 1000
            result["log_path"] = str(log_path)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sequences", required=True, type=Path)
    parser.add_argument("--service", required=True)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--start-port", type=int, default=23300)
    parser.add_argument("--ack-timeout", type=float, default=1.0)
    parser.add_argument("--observe-seconds", type=float, default=5.0)
    args = parser.parse_args()
    records = load_sequences(args.sequences)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    results = []
    for index, record in enumerate(records):
        result = replay(record, args.service, workdir, args.start_port + index,
                        args.out_dir, args.ack_timeout, args.observe_seconds)
        results.append(result)
        print(json.dumps({key: result.get(key) for key in
                          ("run_id", "status", "frames_sent", "returncode",
                           "failed_index")}, ensure_ascii=False), flush=True)
    (args.out_dir / "replay_results.json").write_text(
        json.dumps({"results": results}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")


if __name__ == "__main__":
    main()
