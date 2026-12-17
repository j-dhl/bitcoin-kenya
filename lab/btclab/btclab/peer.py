"""A minimal, sans-IO peer: the version handshake and ping/pong.

Peer never touches a socket. Feed it bytes from the network with receive(); it
returns the bytes to send back. That keeps the protocol logic testable without a
node, and lets __main__ (or anything else) supply the transport.

Handshake (BIP-less, as Bitcoin Core does it):
    us -> version
    them -> version      we answer verack (and, if we want, wtxidrelay/sendaddrv2 first)
    them -> verack       handshake complete
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

from .encoding import DecodeError
from .messages import (
    PROTOCOL_VERSION, Empty, NetAddr, Ping, Pong, Version, decode_payload,
)
from .wire import Frame, FrameDecoder, frame

# Peers older than this lack sendheaders/feefilter and are not worth talking to.
MIN_PEER_VERSION = 70015


class HandshakeError(Exception):
    """The remote broke the handshake rules; drop the connection."""


@dataclass
class Peer:
    magic: bytes
    remote: NetAddr
    user_agent: str = "/btclab:0.1/"
    start_height: int = 0
    services: int = 0
    relay: bool = False
    nonce: int = field(default_factory=lambda: secrets.randbits(64))

    remote_version: Version | None = field(default=None, init=False)
    got_verack: bool = field(default=False, init=False)
    received: list[tuple[str, object]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self._decoder = FrameDecoder(self.magic)

    @property
    def ready(self) -> bool:
        return self.remote_version is not None and self.got_verack

    def _send(self, command: str, msg) -> bytes:
        return frame(self.magic, command, msg.encode())

    def start(self, now: int | None = None) -> bytes:
        """Bytes to send first: our version message."""
        us = NetAddr(self.services, "0.0.0.0", 0)
        v = Version(PROTOCOL_VERSION, self.services, int(time.time()) if now is None else now,
                    self.remote, us, self.nonce, self.user_agent, self.start_height, self.relay)
        return self._send("version", v)

    def ping(self, nonce: int | None = None) -> bytes:
        return self._send("ping", Ping(secrets.randbits(64) if nonce is None else nonce))

    def receive(self, data: bytes) -> bytes:
        """Consume bytes from the remote; return bytes to send back (may be empty)."""
        out = b""
        for f in self._decoder.feed(data):
            out += self._handle(f)
        return out

    def _handle(self, f: Frame) -> bytes:
        try:
            msg = decode_payload(f.command, f.payload)
        except KeyError:
            self.received.append((f.command, f.payload))  # unknown: keep raw, ignore
            return b""
        except DecodeError as exc:
            raise HandshakeError(f"bad {f.command!r} payload: {exc}") from exc
        self.received.append((f.command, msg))

        if self.remote_version is None and f.command != "version":
            raise HandshakeError(f"{f.command!r} before version")
        if f.command == "version":
            if self.remote_version is not None:
                raise HandshakeError("duplicate version")
            if msg.nonce == self.nonce:
                raise HandshakeError("connected to self")
            if msg.version < MIN_PEER_VERSION:
                raise HandshakeError(f"peer version {msg.version} too old")
            self.remote_version = msg
            # wtxidrelay must be sent before verack (BIP339).
            return self._send("wtxidrelay", Empty()) + self._send("verack", Empty())
        if f.command == "verack":
            if self.got_verack:
                raise HandshakeError("duplicate verack")
            self.got_verack = True
            return self._send("sendheaders", Empty())
        if f.command == "ping":
            return self._send("pong", Pong(msg.nonce))
        return b""
