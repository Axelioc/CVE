#!/usr/bin/env python3
"""Send one raw datagram to the generic_radio UDP proxy port."""

import socket
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 4:
        print("usage: python3 send_poc.py <host> <port> <packet.bin>", file=sys.stderr)
        return 2

    host = sys.argv[1]
    port = int(sys.argv[2])
    packet = Path(sys.argv[3]).read_bytes()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, (host, port))
    print("sent {} bytes to {}:{}".format(len(packet), host, port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
