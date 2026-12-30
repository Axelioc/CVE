#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : gen_c1_frames.py
# @Author       : zqy
# @Version      : python3.13
# @Time         : 2026/12/24 10:05
# @Software     : VSCode
# @Description  : 生成自指递归三个触发序列与两个对照序列的 C2A 命令帧（UDP 回放用 JSON + 标准输入 harness 用 bin），并做逐字段对拍。
# @Details      :
#   【用法】python poc/gen_c1_frames.py   # 在报告根目录运行；输出写到脚本所在目录（poc/）：c1_*.json 与 harness_*.bin
#   【职责】用显式字段构造帧字节；产出 UDP 回放用的 c1_*.json 与 ASan harness 用的
#     harness_*.bin（同一字节流，帧界按帧头 declared 切分），都写到脚本所在目录。
#   【对拍】两层门，任一不过即抛错退出、不落任何产物：
#     (1) 生成后用 harness/udp 服务同款解析逻辑（<HH LE 头 + declared 参数长）解码，
#         逐字段与构造意图比对；
#     (2) 与脚本内既定的字面 hex 串逐字节比对。
#   【边界】块号/格号/ti/内层参数全部显式传参；OTW 参数布局 = 内层cmd u16 BE +
#     ti u32 BE + 目标块 u16 BE + 目标格 u8 + 内层参数原字节。
#   【命令码】取自 c2a-core 源码（src_user/TlmCmd/command_definitions.h:36-46）。
# ------------------------------------------------------------------
import hashlib
import json
import struct
import sys
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent  # 默认输出目录＝脚本所在目录（poc/）

HARNESS_MAX_STDIN = 5120  # harness_inject.c MAX_STDIN_BYTES = 4096 + 1024


class FrameCheckError(RuntimeError):
    pass


# ---- 命令码（c2a-core 源码 src_user/TlmCmd/command_definitions.h:36-46）----
CMD_CLEAR = 0x0019
CMD_SET_POS = 0x001A
CMD_OTW = 0x001C
CMD_FILL_NOP = 0x001D
CMD_ACTIVATE = 0x001F
CMD_ROTATE = 0x0021
CMD_COMBINE = 0x0022
CMD_TIMELIMIT = 0x0023


def _frame(cmd_id, params):
    if not (0 <= cmd_id <= 0xFFFF):
        raise FrameCheckError("cmd_id out of u16 range: %r" % (cmd_id,))
    params = bytes(params)
    if len(params) > 0xFFFF:
        raise FrameCheckError("param_len out of u16 range")
    return struct.pack("<HH", cmd_id, len(params)) + params


def be_u16(v):
    return list(struct.pack(">H", v))


def be_u32(v):
    return list(struct.pack(">I", v))


def u8(v):
    if not (0 <= v <= 0xFF):
        raise FrameCheckError("u8 out of range: %r" % (v,))
    return [v]


def f_clear(block):
    return _frame(CMD_CLEAR, be_u16(block))


def f_fillnop(num):
    return _frame(CMD_FILL_NOP, u8(num))


def f_activate(block):
    return _frame(CMD_ACTIVATE, be_u16(block))


def f_rotate(block):
    return _frame(CMD_ROTATE, be_u16(block))


def f_combine(block):
    return _frame(CMD_COMBINE, be_u16(block))


def f_timelimit(block, limit):
    return _frame(CMD_TIMELIMIT, be_u16(block) + u8(limit))


def f_otw(inner_cmd, ti, block, cell, inner_params):
    return _frame(CMD_OTW, be_u16(inner_cmd) + be_u32(ti) + be_u16(block)
                  + u8(cell) + list(inner_params))


def otw_cell(inner_cmd, cell, inner_block):
    """OTW：块 0 的 cell 格写入 inner_cmd(inner_block)，ti=0。"""
    return f_otw(inner_cmd, 0, 0, cell, be_u16(inner_block))


def decode_frame(frame):
    """按 harness/udp 服务同款解析逻辑解码（<HH LE 头 + declared）。"""
    if len(frame) < 4:
        raise FrameCheckError("frame shorter than header: %s" % frame.hex())
    cmd_id, declared = struct.unpack("<HH", frame[:4])
    body = frame[4:]
    if declared != len(body):
        raise FrameCheckError(
            "declared param_len %d != actual %d for frame %s"
            % (declared, len(body), frame.hex()))
    if cmd_id == CMD_OTW:
        if len(body) < 9:
            raise FrameCheckError("OTW body < 9 bytes: %s" % frame.hex())
        return {
            "cmd": cmd_id,
            "inner": struct.unpack(">H", body[0:2])[0],
            "ti": struct.unpack(">I", body[2:6])[0],
            "block": struct.unpack(">H", body[6:8])[0],
            "cell": body[8],
            "inner_params": body[9:].hex(),
        }
    if cmd_id in (CMD_CLEAR, CMD_ACTIVATE, CMD_ROTATE, CMD_COMBINE):
        if len(body) != 2:
            raise FrameCheckError("block-cmd body != 2 bytes: %s" % frame.hex())
        return {"cmd": cmd_id, "block": struct.unpack(">H", body)[0]}
    if cmd_id == CMD_FILL_NOP:
        if len(body) != 1:
            raise FrameCheckError("FILL_NOP body != 1 byte: %s" % frame.hex())
        return {"cmd": cmd_id, "num": body[0]}
    if cmd_id == CMD_TIMELIMIT:
        if len(body) != 3:
            raise FrameCheckError("TIMELIMIT body != 3 bytes: %s" % frame.hex())
        return {"cmd": cmd_id,
                "block": struct.unpack(">H", body[0:2])[0], "limit": body[2]}
    raise FrameCheckError("unknown cmd 0x%04x" % cmd_id)


def check_sequence(name, frames, expect_decodes, outline_literals):
    """两道对拍门：解码意图比对 + 既定字面串逐字节比对。"""
    if len(frames) != len(outline_literals):
        raise FrameCheckError(
            "%s: frame count %d != expected %d"
            % (name, len(frames), len(outline_literals)))
    for i, (fr, dec, lit) in enumerate(
            zip(frames, expect_decodes, outline_literals)):
        got = decode_frame(fr)
        if got != dec:
            raise FrameCheckError(
                "%s frame[%d] decode mismatch\n  got:    %r\n  expect: %r"
                % (name, i, got, dec))
        if fr.hex() != lit:
            raise FrameCheckError(
                "%s frame[%d] bytes != expected literal\n"
                "  built:    %s\n  expected: %s" % (name, i, fr.hex(), lit))


NOP10 = "1d0001000a"
CLEAR0 = "190002000000"
ACT0 = "1f0002000000"
COMB0 = "220002000000"
ROT0 = "210002000000"

# ---- 各序列的既定帧（字面串，逐字节对拍基准）----
OUTLINE_COMBINE_ARM = [CLEAR0, NOP10,
                       "1c000b000022000000000000000000", ACT0, COMB0]
OUTLINE_ROTATE_ARM = [CLEAR0, NOP10,
                      "1c000b000021000000000000000000",
                      "1c000b000021000000000000010000",
                      "1c000b000021000000000000020000",
                      "1c000b000021000000000000030000",
                      "1c000b000021000000000000040000",
                      "1c000b000021000000000000050000",
                      "1c000b000021000000000000060000",
                      "1c000b000021000000000000070000",
                      "1c000b000021000000000000080000",
                      "1c000b000021000000000000090000",
                      ACT0, ROT0]
OUTLINE_TIMELIMIT_ARM = [CLEAR0, NOP10,
                         "1c000c000023000000000000000000ff", ACT0,
                         "230003000000ff"]
OUTLINE_CTRL_A = [CLEAR0, NOP10, ACT0, COMB0]
OUTLINE_CTRL_B1EQ = ["190002000002", NOP10,
                     "1c000b000021000000000002000050",
                     "1f0002000002", "220002000002"]

# ---- 语义构造 ----
COMBINE_ARM = [f_clear(0), f_fillnop(10),
               otw_cell(CMD_COMBINE, 0, 0), f_activate(0), f_combine(0)]
ROTATE_ARM = ([f_clear(0), f_fillnop(10)]
              + [otw_cell(CMD_ROTATE, c, 0) for c in range(10)]
              + [f_activate(0), f_rotate(0)])
TIMELIMIT_ARM = [f_clear(0), f_fillnop(10),
                 f_otw(CMD_TIMELIMIT, 0, 0, 0, be_u16(0) + u8(255)),
                 f_activate(0), f_timelimit(0, 255)]
CTRL_A = [f_clear(0), f_fillnop(10), f_activate(0), f_combine(0)]
CTRL_B1EQ = [f_clear(2), f_fillnop(10),
             f_otw(CMD_ROTATE, 0, 2, 0, be_u16(80)),
             f_activate(2), f_combine(2)]


def expect_block(frame, cmd, block):
    return {"cmd": cmd, "block": block} == decode_frame(frame)


def build_expect():
    exp = []
    exp.append({"cmd": CMD_CLEAR, "block": 0})
    exp.append({"cmd": CMD_FILL_NOP, "num": 10})
    exp.append({"cmd": CMD_OTW, "inner": CMD_COMBINE, "ti": 0,
                "block": 0, "cell": 0, "inner_params": "0000"})
    exp.append({"cmd": CMD_ACTIVATE, "block": 0})
    exp.append({"cmd": CMD_COMBINE, "block": 0})
    return exp


def expect_rotate():
    exp = [{"cmd": CMD_CLEAR, "block": 0}, {"cmd": CMD_FILL_NOP, "num": 10}]
    for c in range(10):
        exp.append({"cmd": CMD_OTW, "inner": CMD_ROTATE, "ti": 0,
                    "block": 0, "cell": c, "inner_params": "0000"})
    exp.append({"cmd": CMD_ACTIVATE, "block": 0})
    exp.append({"cmd": CMD_ROTATE, "block": 0})
    return exp


def expect_timelimit():
    return [{"cmd": CMD_CLEAR, "block": 0}, {"cmd": CMD_FILL_NOP, "num": 10},
            {"cmd": CMD_OTW, "inner": CMD_TIMELIMIT, "ti": 0, "block": 0,
             "cell": 0, "inner_params": "0000ff"},
            {"cmd": CMD_ACTIVATE, "block": 0},
            {"cmd": CMD_TIMELIMIT, "block": 0, "limit": 255}]


def expect_ctrl_a():
    return [{"cmd": CMD_CLEAR, "block": 0}, {"cmd": CMD_FILL_NOP, "num": 10},
            {"cmd": CMD_ACTIVATE, "block": 0}, {"cmd": CMD_COMBINE, "block": 0}]


def expect_ctrl_b1eq():
    return [{"cmd": CMD_CLEAR, "block": 2}, {"cmd": CMD_FILL_NOP, "num": 10},
            {"cmd": CMD_OTW, "inner": CMD_ROTATE, "ti": 0, "block": 2,
             "cell": 0, "inner_params": "0050"},
            {"cmd": CMD_ACTIVATE, "block": 2},
            {"cmd": CMD_COMBINE, "block": 2}]


SEQUENCES = [
    ("c1_ctrl_nop_r1", CTRL_A, expect_ctrl_a(), OUTLINE_CTRL_A),
    ("c1_ctrl_b1eq_r1", CTRL_B1EQ, expect_ctrl_b1eq(), OUTLINE_CTRL_B1EQ),
    ("c1_combine_r1", COMBINE_ARM, build_expect(), OUTLINE_COMBINE_ARM),
    ("c1_combine_r2", COMBINE_ARM, build_expect(), OUTLINE_COMBINE_ARM),
    ("c1_combine_r3", COMBINE_ARM, build_expect(), OUTLINE_COMBINE_ARM),
    ("c1_rotate_r1", ROTATE_ARM, expect_rotate(), OUTLINE_ROTATE_ARM),
    ("c1_rotate_r2", ROTATE_ARM, expect_rotate(), OUTLINE_ROTATE_ARM),
    ("c1_rotate_r3", ROTATE_ARM, expect_rotate(), OUTLINE_ROTATE_ARM),
    ("c1_timelimit_r1", TIMELIMIT_ARM, expect_timelimit(),
     OUTLINE_TIMELIMIT_ARM),
    ("c1_timelimit_r2", TIMELIMIT_ARM, expect_timelimit(),
     OUTLINE_TIMELIMIT_ARM),
    ("c1_timelimit_r3", TIMELIMIT_ARM, expect_timelimit(),
     OUTLINE_TIMELIMIT_ARM),
]

BINS = [
    ("harness_ctrl_nop.bin", CTRL_A),
    ("harness_ctrl_b1eq.bin", CTRL_B1EQ),
    ("harness_combine.bin", COMBINE_ARM),
    ("harness_rotate.bin", ROTATE_ARM),
    ("harness_timelimit.bin", TIMELIMIT_ARM),
]


def _self_test():
    assert f_clear(0).hex() == "190002000000"
    assert f_fillnop(10).hex() == "1d0001000a"
    assert f_timelimit(0, 255).hex() == "230003000000ff"
    assert otw_cell(CMD_COMBINE, 0, 0).hex() == \
        "1c000b000022000000000000000000"
    assert decode_frame(bytes.fromhex("1c000b000021000000000002000050")) == \
        {"cmd": CMD_OTW, "inner": CMD_ROTATE, "ti": 0, "block": 2,
         "cell": 0, "inner_params": "0050"}


def main():
    _self_test()
    for name, frames, exp, literals in SEQUENCES:
        check_sequence(name, frames, exp, literals)
    total_frames = sum(len(f) for _, f, _, _ in SEQUENCES)
    print("[gen] all %d seq records passed decode+literal byte checks "
          "(%d frames total)" % (len(SEQUENCES), total_frames))

    written = []
    for run_id, frames, _, _ in SEQUENCES:
        path = OUT_DIR / (run_id + ".json")
        payload = {"run_id": run_id,
                   "frames": [fr.hex() for fr in frames]}
        # JSON 固定按 CRLF 落盘，各平台产出同一字节流。
        path.write_bytes((json.dumps(payload, indent=1) + "\n").replace(
            "\n", "\r\n").encode("utf-8"))
        written.append(path)
    for bin_name, frames in BINS:
        blob = b"".join(frames)
        if len(blob) >= HARNESS_MAX_STDIN:
            raise FrameCheckError(
                "%s size %d >= harness MAX_STDIN %d"
                % (bin_name, len(blob), HARNESS_MAX_STDIN))
        path = OUT_DIR / bin_name
        path.write_bytes(blob)
        written.append(path)
    for path in written:
        data = path.read_bytes()
        print("%s  sha256=%s  md5=%s  bytes=%d"
              % (path.name, hashlib.sha256(data).hexdigest(),
                 hashlib.md5(data).hexdigest(), len(data)))
    print("[gen] outputs under %s" % OUT_DIR)


if __name__ == "__main__":
    sys.exit(main())
