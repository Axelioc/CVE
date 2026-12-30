#!/usr/bin/env python3
"""Send one raw CCSDS command to the local CI_LAB UDP port."""

import socket
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 3:
        print("usage: python3 send_poc.py <port> <packet.bin>", file=sys.stderr)
        return 2

    port = int(sys.argv[1])
    packet = Path(sys.argv[2]).read_bytes()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, ("127.0.0.1", port))
    print("sent {} bytes to 127.0.0.1:{}".format(len(packet), port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
