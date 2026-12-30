#!/usr/bin/env python3
"""Patch only a copy of the cFS SBN configuration table for audit.

Layout measured from the unstripped sbn.so in the existing pc-linux build:
  CFE_TBL file header = 116 bytes
  SBN_Module_Entry_t = 102 bytes
  SBN_ConfTbl_t = 4968 bytes
  ProtocolModules offset 0, ProtocolCnt offset 816
  FilterModules offset 818, FilterCnt offset 1634
  Peers offset 1636, PeerCnt offset 4964
"""
import argparse
import hashlib
import json
import struct

HDR = 116
ENTRY = 102
PROTO_CNT = 816
FILTER_BASE = 818
FILTER_CNT = 1634
PEER_CNT = 4964
PROTO_SYMBOL = 80
PROTO_BASE_EID = 100


def cstr(buf, value):
    raw = value.encode("ascii") + b"\0"
    if len(raw) > len(buf):
        raise ValueError("string too long: %r" % value)
    return raw + b"\0" * (len(buf) - len(raw))


def patch(src, dst, mode):
    original = open(src, "rb").read()
    raw = bytearray(original)
    if len(raw) != HDR + 4968:
        raise ValueError("unexpected table size %d" % len(raw))

    if mode == "remote2":
        # Keep the default filter and three peers, but add a second protocol
        # entry with a distinct Name visible in EVS. Same valid UDP ops.
        struct.pack_into("<B", raw, HDR + PROTO_CNT, 2)
        off = HDR + ENTRY
        raw[off:off + ENTRY] = bytes(raw[HDR:HDR + ENTRY])
        raw[off:off + 16] = cstr(raw[off:off + 16], "REMOTE2")
        struct.pack_into("<H", raw, off + PROTO_BASE_EID, 0x1200)
    elif mode.startswith("proto"):
        count = int(mode[5:])
        struct.pack_into("<B", raw, HDR + FILTER_CNT, 0)
        struct.pack_into("<H", raw, HDR + PEER_CNT, 0)
        template = bytes(raw[HDR:HDR + ENTRY])
        for i in range(1, min(count, 8)):
            off = HDR + i * ENTRY
            raw[off:off + ENTRY] = template
            raw[off:off + 16] = cstr(raw[off:off + 16], "P%d" % i)
            raw[off + 16:off + 80] = b"\0" * 64
            raw[off + 80:off + 100] = cstr(raw[off + 80:off + 100], "SBN_UDP_Ops")
            struct.pack_into("<H", raw, off + PROTO_BASE_EID, 0x1100 + i)
        if count >= 9:
            # Entry 8 starts exactly at ProtocolCnt. Its LibSymbol field at
            # table offset 896 overlaps filter module entry 0. Write the raw
            # bytes directly instead of constructing a nonexistent tenth slot.
            struct.pack_into("<20s", raw, HDR + 8 * ENTRY + PROTO_SYMBOL,
                             b"SBN_UDP_Ops\0")
            struct.pack_into("<H", raw, HDR + 8 * ENTRY + PROTO_BASE_EID, 0x1108)
        struct.pack_into("<B", raw, HDR + PROTO_CNT, count)
    elif mode.startswith("filter"):
        count = int(mode[6:])
        struct.pack_into("<B", raw, HDR + PROTO_CNT, 1)
        # Keep original protocol entry 0 and reuse the remap symbol for all
        # requested filter entries. Later Init calls exercise its Deinit path.
        template = bytes(raw[HDR + FILTER_BASE:HDR + FILTER_BASE + ENTRY])
        for i in range(1, min(count, 8)):
            off = HDR + FILTER_BASE + i * ENTRY
            raw[off:off + ENTRY] = template
            raw[off:off + 16] = cstr(raw[off:off + 16], "F%d" % i)
            raw[off + 16:off + 80] = b"\0" * 64
            raw[off + 80:off + 100] = cstr(raw[off + 80:off + 100], "SBN_F_Remap")
            struct.pack_into("<H", raw, off + PROTO_BASE_EID, 0x2100 + i)
        if count >= 9:
            # Filter entry 8 starts at FilterCnt (1634), and its LibSymbol
            # overlaps peer entry 0 at table offset 1714.
            struct.pack_into("<20s", raw, HDR + FILTER_BASE + 8 * ENTRY + PROTO_SYMBOL,
                             b"SBN_F_Remap\0")
            struct.pack_into("<H", raw, HDR + FILTER_BASE + 8 * ENTRY + PROTO_BASE_EID, 0x2108)
        struct.pack_into("<B", raw, HDR + FILTER_CNT, count)
        struct.pack_into("<H", raw, HDR + PEER_CNT, 0)
    else:
        raise ValueError(mode)

    open(dst, "wb").write(raw)
    info = {
        "mode": mode,
        "source_sha256": hashlib.sha256(original).hexdigest(),
        "output_sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "protocol_cnt": raw[HDR + PROTO_CNT],
        "filter_cnt": raw[HDR + FILTER_CNT],
        "peer_cnt": struct.unpack_from("<H", raw, HDR + PEER_CNT)[0],
        "protocol_cnt_file_offset": HDR + PROTO_CNT,
        "filter_cnt_file_offset": HDR + FILTER_CNT,
        "proto8_symbol_file_offset": HDR + 8 * ENTRY + PROTO_SYMBOL,
        "filter8_symbol_file_offset": HDR + FILTER_BASE + 8 * ENTRY + PROTO_SYMBOL,
    }
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("dest")
    ap.add_argument("mode", choices=["remote2", "proto8", "proto9", "filter1", "filter8", "filter9"])
    args = ap.parse_args()
    patch(args.source, args.dest, args.mode)
