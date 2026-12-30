#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : gen_c6_frames.py
# @Author       : zqy
# @Version:     : python3.12
# @Time         : 2026/12/24 19:05
# @Software     : VSCode
# @Description  : 生成两处源码站点（登记失败返回、FILL_NOP 无条件成功返回）的动态验证帧，生成即逐字段对拍，未过不落盘。
# @Details      :
#   【用法】python3 poc/gen_c6_frames.py --out-dir <输出目录>   # 在报告根目录运行
#   【职责】生成 c6_chain.bin（13 帧组合链：从停驻单元填充两次、从单元 0 填充一次
#     作对照，每段后接一次激活，末尾一条 AM 帧）与 c6_am.bin（AM 单帧），以及
#     UDP 重放用 seq/c6_chain_r{1..3}.json、seq/c6_am_r{1..3}.json。
#   【接口】帧 = [cmd_id u16 LE][param_len u16 LE][param...]，与 harness/udp 对端
#     帧格式一致（harness_inject.c / udp_c2a_service.c）。
#   【规则】参数多字节字段按大端编码：命令参数经 ENDIAN_memcpy 读入，而
#     endian.c:11-21 在 IS_LITTLE_ENDIAN 构建下做字节反转（即大端解释）；
#     帧头 cmd_id/param_len 则是 harness 代码里的显式 LE 组装。
#   【规则】命令码与参数布局（c2a-core 源码）：
#     BCT_CLEAR_BLOCK 0x0019 参数 block u16 BE；
#     BCT_SET_BLOCK_POSITION 0x001A 参数 block u16 BE + cmd u8；
#     BCT_FILL_NOP 0x001D 参数 num_nop u8（预检 pos.cmd+num_nop==10）；
#     BCE_ACTIVATE_BLOCK 0x001E 无参数（用当前 pos，判 length==pos.cmd）；
#     AM_INITIALIZE_APP 0x0003 参数 id u32 BE（ENDIAN_memcpy 4 字节）。
#   【规则】三个块号取 40/41/42，都在表上限之内并避开开机初始化触碰的低位块；
#     链内顺序 CLEAR→SET_POS→FILL_NOP→ACTIVATE，三场景互不串块。
#   【流程】构造帧字节 → 内存中逐字段回解析对拍（对端=harness <HH LE 帧头+命令参
#     数布局）→ 全部通过才写盘 → 写盘后重读再对拍一遍 → 输出逐帧十六进制与解码表。
#   【边界】任何对拍不符立即 raise，不落盘不继续；生成物只进 --out-dir。
# ------------------------------------------------------------------
import argparse
import json
import struct
from pathlib import Path


CMD_CLEAR = 0x0019
CMD_SET_POS = 0x001A
CMD_FILL_NOP = 0x001D
CMD_ACTIVATE = 0x001E
CMD_AM_INIT = 0x0003


def f_clear(block):
    return (CMD_CLEAR, [("block", "u16", block)])


def f_set_pos(block, cmd):
    return (CMD_SET_POS, [("block", "u16", block), ("cmd", "u8", cmd)])


def f_fill_nop(num_nop):
    return (CMD_FILL_NOP, [("num_nop", "u8", num_nop)])


def f_activate():
    return (CMD_ACTIVATE, [])


def f_am_init(app_id):
    return (CMD_AM_INIT, [("id", "u32", app_id)])


def build_frame(fields_spec):
    cmd_id, fields = fields_spec
    param = b""
    for _name, kind, value in fields:
        if kind == "u16":
            param += struct.pack(">H", value)
        elif kind == "u8":
            param += struct.pack("<B", value)
        elif kind == "u32":
            param += struct.pack(">I", value)
        else:
            raise ValueError("unknown param kind: %s" % kind)
    return struct.pack("<HH", cmd_id, len(param)) + param


CHAIN_SPEC = [
    ("clear40", f_clear(40)),
    ("setpos40_5", f_set_pos(40, 5)),
    ("fillnop5", f_fill_nop(5)),
    ("activate_empty_a1", f_activate()),
    ("clear41", f_clear(41)),
    ("setpos41_3", f_set_pos(41, 3)),
    ("fillnop7", f_fill_nop(7)),
    ("activate_empty_a2", f_activate()),
    ("clear42", f_clear(42)),
    ("setpos42_0", f_set_pos(42, 0)),
    ("fillnop10", f_fill_nop(10)),
    ("activate_filled_a0", f_activate()),
    ("am_init0", f_am_init(0)),
]

AM_SPEC = [("am_init0", f_am_init(0))]


def decode_frame(raw):
    """按对端（harness/udp）解析逻辑逐字段回解析，返回字段解码表；不符即 raise。"""
    if len(raw) < 4:
        raise ValueError("frame shorter than 4-byte header: %s" % raw.hex())
    cmd_id, declared = struct.unpack("<HH", raw[:4])
    param = raw[4:]
    if len(param) != declared:
        raise ValueError("param_len mismatch: declared=%d actual=%d (frame=%s)"
                         % (declared, len(param), raw.hex()))
    layout = {
        CMD_CLEAR: [("block", "u16")],
        CMD_SET_POS: [("block", "u16"), ("cmd", "u8")],
        CMD_FILL_NOP: [("num_nop", "u8")],
        CMD_ACTIVATE: [],
        CMD_AM_INIT: [("id", "u32")],
    }
    if cmd_id not in layout:
        raise ValueError("unexpected cmd_id 0x%04x" % cmd_id)
    fields = layout[cmd_id]
    total = sum(2 if k == "u16" else (4 if k == "u32" else 1) for _n, k in fields)
    if total != declared:
        raise ValueError("layout mismatch for cmd 0x%04x: expect %d bytes, got %d"
                         % (cmd_id, total, declared))
    decoded = {"cmd_id": "0x%04x" % cmd_id, "param_len": declared}
    offset = 0
    for name, kind in fields:
        size = 2 if kind == "u16" else (4 if kind == "u32" else 1)
        chunk = param[offset:offset + size]
        if kind == "u16":
            decoded[name] = struct.unpack(">H", chunk)[0]
        elif kind == "u32":
            decoded[name] = struct.unpack(">I", chunk)[0]
        else:
            decoded[name] = chunk[0]
        offset += size
    return decoded


def verify_chain(spec, frames, tag):
    if len(spec) != len(frames):
        raise ValueError("%s frame count mismatch" % tag)
    for (name, fields_spec), raw in zip(spec, frames):
        cmd_id, fields = fields_spec
        want = struct.pack("<HH", cmd_id, sum(
            2 if k == "u16" else (4 if k == "u32" else 1) for _n, k, _v in fields))
        want += b"".join(
            struct.pack(">H" if k == "u16" else (">I" if k == "u32" else "<B"), v)
            for _n, k, v in fields)
        if raw != want:
            raise ValueError("%s frame %s bytes mismatch: built=%s want=%s"
                             % (tag, name, raw.hex(), want.hex()))
        decoded = decode_frame(raw)
        print("[%s] %-20s %s %s" % (tag, name, raw.hex(), decoded))


def write_bin(path, frames):
    blob = b"".join(frames)
    path.write_bytes(blob)
    back = path.read_bytes()
    if back != blob:
        raise ValueError("write/readback mismatch for %s" % path)
    offset = 0
    idx = 0
    while offset < len(back):
        if len(back) - offset < 4:
            raise ValueError("truncated frame header at %d in %s" % (offset, path))
        _cmd, declared = struct.unpack("<HH", back[offset:offset + 4])
        frame = back[offset:offset + 4 + declared]
        if len(frame) < 4 + declared:
            raise ValueError("truncated frame body in %s" % path)
        decode_frame(frame)
        idx += 1
        offset += 4 + declared
    print("[disk] %s frames=%d bytes=%d 对拍通过" % (path, idx, len(back)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    out = args.out_dir
    (out / "in").mkdir(parents=True, exist_ok=True)
    (out / "seq").mkdir(parents=True, exist_ok=True)

    chain_frames = [build_frame(spec) for _n, spec in CHAIN_SPEC]
    am_frames = [build_frame(spec) for _n, spec in AM_SPEC]
    verify_chain(CHAIN_SPEC, chain_frames, "mem-chain")
    verify_chain(AM_SPEC, am_frames, "mem-am")

    write_bin(out / "in" / "c6_chain.bin", chain_frames)
    write_bin(out / "in" / "c6_am.bin", am_frames)

    for name, frames in (("c6_chain", chain_frames), ("c6_am", am_frames)):
        for rep in (1, 2, 3):
            record = {"run_id": "%s_r%d" % (name, rep),
                      "frames": [f.hex() for f in frames]}
            seq_path = out / "seq" / ("%s_r%d.json" % (name, rep))
            seq_path.write_text(json.dumps(record, indent=1) + "\n",
                                encoding="utf-8")
            back = json.loads(seq_path.read_text(encoding="utf-8"))
            rebuilt = [bytes.fromhex(h) for h in back["frames"]]
            if rebuilt != frames:
                raise ValueError("seq round-trip mismatch: %s" % seq_path)
    print("[disk] seq json x6 对拍通过")


def _self_test():
    assert build_frame(f_clear(40)) == bytes.fromhex("190002000028"), \
        build_frame(f_clear(40)).hex()
    assert build_frame(f_set_pos(40, 5)) == bytes.fromhex("1a000300002805"), \
        build_frame(f_set_pos(40, 5)).hex()
    assert build_frame(f_fill_nop(5)) == bytes.fromhex("1d00010005"), \
        build_frame(f_fill_nop(5)).hex()
    assert build_frame(f_activate()) == bytes.fromhex("1e000000"), \
        build_frame(f_activate()).hex()
    assert build_frame(f_am_init(0)) == bytes.fromhex("0300040000000000"), \
        build_frame(f_am_init(0)).hex()
    assert decode_frame(bytes.fromhex("190002000028"))["block"] == 40
    assert decode_frame(bytes.fromhex("1a000300002805"))["cmd"] == 5
    assert decode_frame(bytes.fromhex("0300040000000000"))["id"] == 0
    try:
        decode_frame(bytes.fromhex("1900010028"))
        raise SystemExit("self_test: short-param frame must raise")
    except ValueError:
        pass
    print("self_test ok")


if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        _self_test()
    else:
        main()
