#!/usr/bin/env python3
"""Generate independent F08 replay sequences for the narrow review."""
from pathlib import Path
import hashlib
import struct

HERE = Path(__file__).resolve().parent
OUT = HERE / "inputs"
OUT.mkdir(exist_ok=True)


def fletcher_fix(script: bytearray) -> None:
    script[-2:] = b"\x00\x00"
    s1 = s2 = 0
    for value in script[:-2]:
        s1 = (s1 + value) % 255
        s2 = (s2 + s1) % 255
    c1 = (-s2 - s1) % 255
    c2 = (-s1 - c1) % 255
    script[-2:] = bytes((c1, c2))
    s1 = s2 = 0
    for value in script:
        s1 = (s1 + value) % 255
        s2 = (s2 + s1) % 255
    assert (s1, s2) == (0, 0)


def frame_crc_fix(frame: bytearray) -> None:
    frame[-2:] = b"\x00\x00"
    crc = 0
    for value in frame[:-1]:
        crc ^= value
    frame[-1] = crc


def manage(internal: int, value: int) -> bytes:
    frame = bytearray.fromhex("1801c00000071012120600010000")
    assert len(frame) == 14
    frame[10] = internal
    frame[11] = value
    frame_crc_fix(frame)
    return bytes(frame)


def script_with_command(length: int, second_command: bool = False,
                       tail: bytes | None = None) -> bytes:
    # 12-byte script header, two 4-byte time-table records, command,
    # optional second HC command, EOT command, and Fletcher checksum.
    total = 30 + length + (4 if second_command else 0)
    script = bytearray(total)
    script[0:2] = struct.pack("<H", total)
    # start_time/file_sn/sw_ver/type remain zero.
    script[12:20] = bytes((0, 0, 0, 0x41, 0, 0, 0, 0x55))
    script[20:24] = bytes((0, 0, 0x08, length))
    for i in range(length):
        script[24 + i] = 0x41 + (i % 26)
    if tail is not None:
        assert len(tail) == 2 and length >= 2
        script[22 + length:24 + length] = tail
    pos = 24 + length
    if second_command:
        script[pos:pos + 4] = bytes((0, 0, 0x06, 0))
        pos += 4
    script[pos:pos + 4] = bytes((0, 0, 0xFE, 0))
    pos += 4
    assert pos == total - 2
    fletcher_fix(script)
    return bytes(script)


def upload(script: bytes) -> bytes:
    frame = bytearray.fromhex("1801c0000000100f0e06010000")
    frame[4:6] = struct.pack(">H", len(script) + 8)
    frame.extend(script)
    frame.extend(b"\x00\x00")
    frame_crc_fix(frame)
    return bytes(frame)


service = manage(0, 1)
active = manage(1, 1)
(OUT / "manage_service.bin").write_bytes(service)
(OUT / "manage_active.bin").write_bytes(active)

cases = {
    # name: (length, second command, tail)
    "len255_tu": (255, False, None),
    "len255_deadbeef": (255, False, b"\xde\xad"),
    "len254_a5": (254, False, b"\x54\xa5"),
    "len253_control": (253, False, None),
    "len255_second_cmd": (255, True, None),
}

for name, (length, second, tail) in cases.items():
    script = script_with_command(length, second, tail)
    frame = upload(script)
    seq = service + active + frame
    (OUT / f"{name}.script").write_bytes(script)
    (OUT / f"{name}.upload.bin").write_bytes(frame)
    (OUT / f"{name}.seq.bin").write_bytes(seq)
    print(name, "script", len(script), "frame", len(frame), "seq", len(seq),
          "script_head", script[:2].hex(), "param_tail", script[22 + length:24 + length].hex(),
          "sha256", hashlib.sha256(seq).hexdigest())
print("manage_service", service.hex())
print("manage_active", active.hex())
