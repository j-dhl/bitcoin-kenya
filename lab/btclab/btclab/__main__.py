"""btclab command line.

    btclab decode HEX [--network mainnet]   decode one framed message
    btclab handshake HOST [PORT] [--network mainnet] [--timeout 10]
"""
from __future__ import annotations

import argparse
import socket
import sys

from .encoding import DecodeError
from .messages import NetAddr, decode_payload
from .peer import HandshakeError, Peer
from .wire import DEFAULT_PORTS, NETWORKS, unframe


def _decode(args) -> int:
    try:
        f = unframe(NETWORKS[args.network], bytes.fromhex(args.hex))
    except (ValueError, DecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        print(f"{f.command}: {decode_payload(f.command, f.payload)!r}")
    except KeyError:
        print(f"{f.command}: (unknown command) {f.payload.hex()}")
    return 0


def _handshake(args) -> int:
    port = args.port or DEFAULT_PORTS[args.network]
    with socket.create_connection((args.host, port), timeout=args.timeout) as sock:
        ip = sock.getpeername()[0]
        peer = Peer(NETWORKS[args.network], NetAddr(0, ip, port))
        sock.sendall(peer.start())
        while not peer.ready:
            data = sock.recv(65536)
            if not data:
                print("error: connection closed during handshake", file=sys.stderr)
                return 1
            sock.sendall(peer.receive(data))
    v = peer.remote_version
    print(f"connected to {ip}:{port}: version {v.version} {v.user_agent} "
          f"height {v.start_height} services {v.services:#x}")
    for command, _ in peer.received:
        print(f"  <- {command}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="btclab")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decode", help="decode one framed message given as hex")
    d.add_argument("hex")
    h = sub.add_parser("handshake", help="connect to a node and complete the version handshake")
    h.add_argument("host")
    h.add_argument("port", type=int, nargs="?")
    h.add_argument("--timeout", type=float, default=10.0)
    for s in (d, h):
        s.add_argument("--network", choices=sorted(NETWORKS), default="mainnet")
    args = p.parse_args(argv)
    if args.cmd == "decode":
        return _decode(args)
    try:
        return _handshake(args)
    except (OSError, DecodeError, HandshakeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
