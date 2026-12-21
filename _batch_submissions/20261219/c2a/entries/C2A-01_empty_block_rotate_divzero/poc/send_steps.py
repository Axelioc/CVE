#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : send_steps.py
# @Author       : zqy
# @Version:     : python3.13
# @Time         : 2026/12/15 19:36
# @Software     : VSCode
# @Description  : 向同一 C2A UDP 实例按顺序发送三条命令并显示回执。
# @Details      :
#   【流程】依次发送清块、激活和轮转帧；每帧等待一秒回执。
#   【边界】第三个命令可能使目标进程退出，超时是预期观察结果。
# ------------------------------------------------------------------
import socket
import sys
import time

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(1.0)
for path in sys.argv[2:]:
    with open(path, "rb") as stream:
        payload = stream.read()
    sock.sendto(payload, ("127.0.0.1", port))
    try:
        data, _ = sock.recvfrom(4096)
        print(path, data.hex())
    except socket.timeout:
        print(path, "timeout")
    time.sleep(0.15)
