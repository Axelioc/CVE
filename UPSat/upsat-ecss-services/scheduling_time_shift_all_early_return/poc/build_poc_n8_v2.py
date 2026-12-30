#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : build_poc_n8_v2.py
# @Author       : zqy
# @Version:     : python3.13
# @Time         : 2026/12/24
# @Software     : VSCode
# @Description  : 生成 N8（time_shift_all_tcs 早返回）三帧 PoC bin 正反两组，并按固件解析逻辑逐字段对拍字节
# @Details      :
#   【职责】生成 INSERT 槽0 + INSERT 槽1 + TIME_SHIFT_ALL 三帧输入文件（正 shift=+60 与负 shift=-60 两组），
#     并在同一进程内按上游固件（UPSat ecss-services commit 616003e）的 unpack_pkt / parse_sch_packet /
#     cnv8_32 / checkSum 语义逐字段重算对拍，任何字段不符立即抛错退出，不产出 bin。
#   【流程】ECSS 帧封装: buf[0]=0x18(ver0/type TC/dfield1) buf[1]=app_id buf[2]=0xC0 buf[3]=0x00
#     buf[4..5]=len_raw 大端(cnv8_16 BE) buf[6]=0x10 buf[7]=ser_type buf[8]=ser_subtype buf[9]=dest_id
#     data=buf[10..10+len-1]，尾随 1 字节 gap + 1 字节 XOR 校验(checkSum: crc=XOR(buf[0..size-2]))。
#   【规则-字节序】release/timeout 固件组装: v = d[MSB端]...  release = p9<<24|p8<<16|p7<<8|p6,
#     timeout = p13<<24|p12<<16|p11<<8|p10（即载荷原位写 to_bytes(4,'little')）；
#     TIME_SHIFT shift 由 cnv8_32 小端 union 组装，同样原位 to_bytes(4,'little')。
#   【注意】本脚本只生成与对拍，不做网络/系统写入；生成物仅落当前 poc 目录。
#   【用法】python build_poc_n8_v2.py   （生成 n8_pos_shift60.bin / n8_neg_shift60.bin 并打印对拍表）
# ------------------------------------------------------------------
import os
import sys

QB_TIME_Q = 504921600          # 静态 RTC stub(year=16,mon=1,day=1) 下 return_time_QB50 常量值, 已对照 UTC_QB50_YM[16][1]
MAX_QB_SECS = 662774400        # time_management_service.h:24
MIN_SCH_REP_INTRVL = 60        # scheduling_service.h:27
MIN_VALID_QB50_SECS = 2678400  # scheduling_service.h:15

REL_SLOT0 = QB_TIME_Q + 100000
REL_SLOT1 = QB_TIME_Q + 200000
TIMEOUT = 60

ECSS_HEADER_SIZE = 6
ECSS_DATA_HEADER_SIZE = 4
ECSS_CRC_SIZE = 2
TC_MIN_PKT_SIZE = 11
MAX_PKT_SIZE = 210
LAST_APP_ID_LIMIT = 8          # parse_sch_packet 对内层 app_id 的 <LAST_APP_ID 门, 上游 _LAST_APP_ID_ 事实值

OUT_DIR = os.path.dirname(os.path.abspath(__file__))


def xor_checksum(frame_body):
    """固件 checkSum(data=buf, size=len(buf)): res = XOR(buf[0..size-1])（含端点闭区间，即全 body 字节异或）"""
    crc = 0
    for b in frame_body:
        crc ^= b
    return crc


def build_frame(app_id, dest_id, ser_type, ser_subtype, data, gap=0x00):
    """按 unpack_pkt 断言语义组一帧: len_raw = data 长度 + 5; 总长 = len_raw + 7"""
    len_raw = len(data) + ECSS_DATA_HEADER_SIZE + ECSS_CRC_SIZE - 1
    hdr = bytes([
        0x18, app_id & 0xFF, 0xC0, 0x00,
        (len_raw >> 8) & 0xFF, len_raw & 0xFF,
        0x10, ser_type & 0xFF, ser_subtype & 0xFF, dest_id & 0xFF,
    ])
    body = hdr + bytes(data) + bytes([gap])
    return body + bytes([xor_checksum(body)])


def build_insert_data(release, timeout, seq_inner):
    """INSERT(ser_subtype=4) 载荷 29 字节: p0..p5 gate + release/timeout 小端原位 + 内层 TC 尾段(照抄可用样本结构)"""
    payload = bytearray()
    payload += bytes([0x01, 0x01, 0x00, 0x00, 0x01, 0x04])          # p0..p5 固件 gate 值
    payload += release.to_bytes(4, 'little')                         # p6..p9  -> 固件按 p9<<24|..|p6 读出
    payload += timeout.to_bytes(4, 'little')                         # p10..p13 -> 固件按 p13<<24|..|p10 读出
    payload += bytes([0x18, 0x01, 0xC0, seq_inner & 0xFF])           # p14 未解析 + 内层 app_id=1 + 内层 seq_count 高段
    payload += bytes([0x00, 0x08, 0x10, 0x0F, 0x0E, 0x06,
                      0x91, 0x92, 0x93, 0x00, 0x66 + (seq_inner - 0x30)])  # 内层 TC 余部(仅槽间区分 seq)
    if len(payload) != 29:
        raise ValueError('INSERT payload must be 29 bytes, got %d' % len(payload))
    return bytes(payload)


def build_time_shift_data(shift):
    """TIME_SHIFT_ALL(ser_subtype=15) 载荷 4 字节: cnv8_32 小端原位"""
    return (shift & 0xFFFFFFFF).to_bytes(4, 'little')


def build_bin(shift):
    frames = [
        build_frame(0x01, 0x06, 11, 4, build_insert_data(REL_SLOT0, TIMEOUT, 0x30)),
        build_frame(0x01, 0x06, 11, 4, build_insert_data(REL_SLOT1, TIMEOUT, 0x31)),
        build_frame(0x01, 0x06, 11, 15, build_time_shift_data(shift)),
    ]
    return b''.join(frames)


# ---------------- 以下为固件侧视角对拍（以固件源码公式为准，非生成侧回读） ----------------

class VerifyError(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise VerifyError(msg)


def unpack_side_verify(frame, idx):
    """按 unpack_pkt 断言链重算: 长度自洽 / CRC / app-dest 门 / 类型字段"""
    size = len(frame)
    check(TC_MIN_PKT_SIZE < size < MAX_PKT_SIZE, 'frame %d size %d 出界' % (idx, size))
    len_raw = (frame[4] << 8) | frame[5]                    # cnv8_16 大端
    check(len_raw == size - ECSS_HEADER_SIZE - 1,
          'frame %d len_raw=%d != size-7=%d' % (idx, len_raw, size - 7))
    crc_wire = frame[size - 1]
    crc_calc = xor_checksum(frame[:size - 1])
    check(crc_wire == crc_calc, 'frame %d CRC 0x%02X != 计算 0x%02X' % (idx, crc_wire, crc_calc))
    app_id, dest_id = frame[1], frame[9]
    check(app_id < LAST_APP_ID_LIMIT and dest_id < LAST_APP_ID_LIMIT and app_id != dest_id,
          'frame %d app/dest 门失败 app=%d dest=%d' % (idx, app_id, dest_id))
    ver = frame[0] >> 5
    tc_type = (frame[0] >> 4) & 0x01
    dfield = (frame[0] >> 3) & 0x01
    ccsds = frame[6] >> 7
    pus = (frame[6] >> 4) & 0x07
    ack = frame[6] & 0x07
    check(ver == 0 and tc_type == 1 and dfield == 1 and ccsds == 0 and pus == 1 and ack == 0,
          'frame %d 类型字段失败 ver=%d type=%d dfield=%d ccsds=%d pus=%d ack=%d' % (idx, ver, tc_type, dfield, ccsds, pus, ack))
    ser_type, ser_subtype = frame[7], frame[8]
    check(ser_type < 20 and ser_subtype < 26, 'frame %d ser 越界 %d/%d' % (idx, ser_type, ser_subtype))
    return len_raw, app_id, dest_id, ser_type, ser_subtype


def parse_sch_side_verify(data, expect_release, expect_timeout, tag):
    """按 parse_sch_packet 公式重算逐字段并打印 读出值 vs 期望值"""
    gates = [(0, 1), (1, 1), (2, 0), (3, 0), (4, 1)]
    for off, want in gates:
        check(data[off] == want, '%s p%d=%d != gate %d' % (tag, off, data[off], want))
    check(data[5] == 4, '%s p5=%d != REPETITIVE(4)' % (tag, data[5]))
    release = (data[9] << 24) | (data[8] << 16) | (data[7] << 8) | data[6]
    timeout = (data[13] << 24) | (data[12] << 16) | (data[11] << 8) | data[10]
    inner_app = data[15]
    seq_count = (data[16] >> 2) | data[17]
    print('  [%s] p0..p5 gate 读出=%s 期望=[1,1,0,0,1,4]' % (tag, list(data[0:6])))
    print('  [%s] release 固件读出=%d (0x%08X) 期望=%d  %s' % (tag, release, release, expect_release,
          'MATCH' if release == expect_release else 'MISMATCH'))
    print('  [%s] timeout 固件读出=%d (0x%08X) 期望=%d  %s' % (tag, timeout, timeout, expect_timeout,
          'MATCH' if timeout == expect_timeout else 'MISMATCH'))
    print('  [%s] inner app_id 读出=%d (<%d) seq_count 读出=%d' % (tag, inner_app, LAST_APP_ID_LIMIT, seq_count))
    check(release == expect_release, '%s release 对拍失败' % tag)
    check(timeout == expect_timeout, '%s timeout 对拍失败' % tag)
    check(timeout >= MIN_SCH_REP_INTRVL, '%s timeout < MIN_SCH_REP_INTRVL' % tag)
    check(inner_app < LAST_APP_ID_LIMIT, '%s inner app_id 门失败' % tag)
    return release, seq_count


def shift_side_verify(data, expect_shift):
    """按 cnv8_32 小端 union 公式重算 shift"""
    ushift = data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)
    signed = ushift - (1 << 32) if (ushift >> 31) & 0x1 else ushift
    print('  [SHIFT] cnv8_32 读出=0x%08X (%d) 期望=%d  %s' % (ushift, signed, expect_shift,
          'MATCH' if signed == expect_shift else 'MISMATCH'))
    check(signed == expect_shift, 'shift 对拍失败')
    neg = (ushift >> 31) & 0x1
    shift_val = ((~ushift) + 1) & 0xFFFFFFFF if neg else ushift
    print('  [SHIFT] neg=%d shift_val=%d  (固件 time_shift_all_tcs 语义)' % (neg, shift_val))
    return neg, shift_val


def harness_split_verify(bin_bytes):
    """按 harness 主循环 pos+=fsize 语义走帧，确认整文件恰好切成 3 帧无残料"""
    pos, idx = 0, 0
    bounds = []
    while pos + TC_MIN_PKT_SIZE <= len(bin_bytes):
        declared = (bin_bytes[pos + 4] << 8) | bin_bytes[pos + 5]
        fsize = declared + ECSS_HEADER_SIZE + 1
        if fsize > len(bin_bytes) - pos:
            raise VerifyError('frame %d fsize=%d 超出剩余字节 %d' % (idx, fsize, len(bin_bytes) - pos))
        bounds.append((idx, pos, fsize, bin_bytes[pos + 7], bin_bytes[pos + 8]))
        pos += fsize
        idx += 1
    check(pos == len(bin_bytes), '帧切分后残留 %d 字节' % (len(bin_bytes) - pos))
    check(idx == 3, '帧数 %d != 3' % idx)
    for idx, start, fsize, st, ss in bounds:
        print('  [FRAME %d] start=%d fsize=%d ser_type=%d ser_subtype=%d' % (idx, start, fsize, st, ss))
    return bounds


def verify_bin(bin_bytes, expect_shift, tag):
    print('=== 对拍 %s (%d 字节) ===' % (tag, len(bin_bytes)))
    bounds = harness_split_verify(bin_bytes)
    seq_seen = []
    rels = []
    for idx, start, fsize, st, ss in bounds:
        frame = bin_bytes[start:start + fsize]
        len_raw, app_id, dest_id, ser_type, ser_subtype = unpack_side_verify(frame, idx)
        data = frame[10:10 + (len_raw - 5)]
        if ss == 4:
            expect_rel = REL_SLOT0 if not seq_seen else REL_SLOT1
            rel, seq = parse_sch_side_verify(data, expect_rel, TIMEOUT, 'INSERT slot%d' % len(seq_seen))
            check(seq not in seq_seen, '内层 seq_count=%d 与先前重复, check_existing 会拒收' % seq)
            seq_seen.append(seq)
            rels.append(rel)
        elif ss == 15:
            check(len(data) == 4, 'TIME_SHIFT data 长度 %d != 4' % len(data))
            shift_side_verify(data, expect_shift)
        else:
            raise VerifyError('frame %d 非预期 subtype %d' % (idx, ss))
    print('  [汇总] Q(qb_time)=%d  rel0=%d rel1=%d  MAX_QB_SECS=%d' % (QB_TIME_Q, rels[0], rels[1], MAX_QB_SECS))
    print('  [预期-正shift] rel0+shift=%d <= MAX? %s ; rel1 不动=%d' % (rels[0] + expect_shift,
          '是' if rels[0] + expect_shift <= MAX_QB_SECS else '否', rels[1]))
    if expect_shift < 0:
        print('  [预期-负shift] rel0-|shift|=%d >= Q? %s ; rel1-|shift|=%d >= Q? %s'
              % (rels[0] + expect_shift, '是' if rels[0] + expect_shift >= QB_TIME_Q else '否',
                 rels[1] + expect_shift, '是' if rels[1] + expect_shift >= QB_TIME_Q else '否'))
    print('  对拍通过')


def _self_test():
    xor_cases = [([0x00], 0x00), ([0xFF], 0xFF), ([0x18, 0x01], 0x19)]
    for body, want in xor_cases:
        got = xor_checksum(body)
        assert got == want, 'xor_checksum(%s)=%d != %d' % (body, got, want)
    f = build_frame(0x01, 0x06, 11, 15, bytes([0x3C, 0x00, 0x00, 0x00]))
    assert len(f) == 16, 'TIME_SHIFT 帧长 %d != 16' % len(f)
    assert f[5] == 9 and f[15] == xor_checksum(f[:15]), 'TIME_SHIFT 帧自检失败'
    fi = build_frame(0x01, 0x06, 11, 4, build_insert_data(REL_SLOT0, 60, 0x30))
    assert len(fi) == 41 and fi[5] == 34, 'INSERT 帧自检失败 len=%d' % len(fi)
    print('self-test OK')


if __name__ == '__main__':
    _self_test()
    bin_pos = build_bin(60)
    bin_neg = build_bin(-60)
    verify_bin(bin_pos, 60, 'n8_pos_shift60.bin (+60)')
    verify_bin(bin_neg, -60, 'n8_neg_shift60.bin (-60)')
    for name, blob in (('n8_pos_shift60.bin', bin_pos), ('n8_neg_shift60.bin', bin_neg)):
        path = os.path.join(OUT_DIR, name)
        with open(path, 'wb') as fh:
            fh.write(blob)
        print('写出 %s (%d 字节)' % (path, len(blob)))
    print('md5 n8_pos_shift60.bin:', __import__('hashlib').md5(bin_pos).hexdigest())
    print('md5 n8_neg_shift60.bin:', __import__('hashlib').md5(bin_neg).hexdigest())
