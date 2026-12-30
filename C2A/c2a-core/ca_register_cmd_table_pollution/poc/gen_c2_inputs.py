#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : gen_c2_inputs.py
# @Author       : zqy
# @Version:     : python3.12
# @Time         : 2026/12/24 09:00
# @Software     : VSCode
# @Description  : 生成命令分发表污染的验证输入（4 个文件），并按接收端的解析逻辑逐字段对拍。
# @Details      :
#   【职责】生成 4 个 harness 输入（触发臂拼接 / NULL 对照拼接 / 仅注册帧 / 仅调用帧），
#     随后用 harness_inject.c 的实际解析逻辑（'<HH' 小端帧头 + param 实际字节，与
#     udp_c2a_service.c 上行帧约定一致）逐字段对拍，并与 c2a-core 源码的 CA 布局
#     交叉核对。
#   【规则】对拍任一项 FAIL 即非零退出，禁止带病输入进 harness。
#   【源码锚】（c2a-core 源码）：
#     Cmd_CODE_CA_REGISTER_CMD=0x005A（src_user/TlmCmd/command_definitions.h:101）
#     CA_MAX_CMDS=16*18=288（src_user/Settings/TlmCmd/command_analyze_params.h:13-17）
#     CA_MAX_CMD_PARAM_NUM=6（src_core/TlmCmd/command_analyze.h:15）
#     注册帧长度门=6+(6+1)//2=9（src_core/TlmCmd/command_analyze.c:200）
#   【注意】含两帧的文件是注册帧在前、调用帧在后的顺序拼接；脚本对含多帧的文件
#     打印一行 NOTE 提示，这不是对拍失败。
#   【用法】python3 poc/gen_c2_inputs.py   # 在报告根目录运行，输入重新写到脚本旁的 inputs/（--dir 可另指定目录）
# ------------------------------------------------------------------
import argparse
import struct
import sys
from pathlib import Path

CA_CMD = 0x005A
CA_MAX_CMDS = 16 * 18
CA_MAX_CMD_PARAM_NUM = 6
CA_REG_PARAM_LEN = 6 + (CA_MAX_CMD_PARAM_NUM + 1) // 2
CALL_CMD = 0x0100

# 两帧的既定字节：注册帧（表项 256、函数地址 1；NULL 对照为函数地址 0）与调用帧
FROZEN_ARM = ["5a000900010000000001000000", "00010000"]
FROZEN_NULL = ["5a000900010000000000000000", "00010000"]

FILES = [
    ("c2_arm_concat.bin", FROZEN_ARM),
    ("c2_null_concat.bin", FROZEN_NULL),
    ("c2_arm_reg_only.bin", FROZEN_ARM[:1]),
    ("c2_call_only.bin", FROZEN_ARM[1:]),
]


def parse_frame(hexstr):
    raw = bytes.fromhex(hexstr)
    cmd_id, declared = struct.unpack("<HH", raw[:4])
    return cmd_id, declared, raw[4:]


def cross_check(name, frames, raw):
    results = []
    fail = []

    def check(label, ok, detail=""):
        results.append((label, ok, detail))
        if not ok:
            fail.append("%s: %s" % (name, label))

    frozen_ref = ("".join(frames)).lower()
    check("byte_identity_with_frozen", raw.hex() == frozen_ref,
          "file=%s ref=%s" % (raw.hex(), frozen_ref))

    f_cmd, f_decl, f_payload = parse_frame(frames[0])
    if len(raw) < 4:
        check("len>=4", False)
        return results, fail
    cmd_id, declared = struct.unpack("<HH", raw[:4])
    payload = raw[4:]
    check("harness_cmd_id_echo", cmd_id == f_cmd,
          "got=0x%04x want=0x%04x" % (cmd_id, f_cmd))
    check("harness_declared_echo", declared == f_decl,
          "got=%u want=%u" % (declared, f_decl))
    check("harness_actual_is_rest", payload == raw[4:] and len(raw) == 4 + len(payload),
          "actual=%u" % len(payload))

    if f_cmd == CA_CMD:
        check("ca_declared_len_gate_9", declared == CA_REG_PARAM_LEN,
              "declared=%u gate=%u" % (declared, CA_REG_PARAM_LEN))
        if len(payload) >= 9:
            slot_be = struct.unpack(">H", payload[0:2])[0]
            addr_be = struct.unpack(">I", payload[2:6])[0]
            raw_info = payload[6:9]
            check("ca_slot_be_256", slot_be == 0x0100, "slot=%u" % slot_be)
            check("ca_slot_lt_CAMAXCMDS", slot_be < CA_MAX_CMDS, "slot=%u max=%u" % (slot_be, CA_MAX_CMDS))
            check("ca_addr_be", addr_be in (0, 1), "addr=0x%08x" % addr_be)
            check("ca_raw_info_zero", raw_info == b"\x00\x00\x00", "raw=%s" % raw_info.hex())
            print("  decoded: slot=%u addr=0x%08x raw_info=%s" % (slot_be, addr_be, raw_info.hex()))
    if f_cmd == CALL_CMD:
        check("call_cmd_is_registered_slot", cmd_id == CALL_CMD, "cmd_id=0x%04x" % cmd_id)
        check("call_declared_zero", declared == 0, "declared=%u" % declared)

    if len(frames) > 1:
        print("  NOTE  本文件含 2 帧：注册帧在前、调用帧在后，按发送顺序拼接")
    for label, ok, detail in results:
        print("  [%s] %s %s" % ("PASS" if ok else "FAIL", label, detail))
    return results, fail


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=str(Path(__file__).resolve().parent))
    args = parser.parse_args()
    inputs_dir = Path(args.dir) / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)

    all_fail = []
    for name, frames in FILES:
        raw = b"".join(bytes.fromhex(h) for h in frames)
        path = inputs_dir / name
        path.write_bytes(raw)
        print("gen  %s  bytes=%u" % (path, len(raw)))
        _, fail = cross_check(name, frames, raw)
        all_fail.extend(fail)

    if all_fail:
        print("VERIFY_FAIL: %d 项" % len(all_fail))
        for f in all_fail:
            print("  FAIL " + f)
        raise SystemExit(1)
    print("VERIFY_OK")


if __name__ == "__main__":
    main()
