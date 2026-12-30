#!/usr/bin/env python
# encoding: utf-8
# ------------------------------------------------------------------
# @FileName     : send_steps.py
# @Author       : zqy
# @Version:     : python3.13
# @Time         : 2026/12/24 10:12
# @Software     : VSCode
# @Description  : 向同一 C2A UDP 实例按顺序发送命令帧并显示回执。
# @Details      :
#   【用法】python3 poc/send_steps.py <端口> <帧文件> [<帧文件> ...]   # 在报告根目录运行
#   【流程】依次发送参数中的帧文件，每个文件整文件作为一个 UDP 数据报发往
#     127.0.0.1 的指定端口；每帧等待一秒回执。
#   【边界】目标进程可能在中途崩溃退出，超时是预期观察结果。
# ------------------------------------------------------------------
import socket
import sys
import time

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(1.0)
for path in sys.argv[2:]:
    sock.sendto(open(path, "rb").read(), ("127.0.0.1", port))
    try:
        print(path, sock.recv(4096).hex())
    except socket.timeout:
        print(path, "timeout")
    time.sleep(0.15)
