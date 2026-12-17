"""Payload codecs for the P2P message types the lab speaks.

Each message type is a dataclass with encode() and a decode() classmethod. Decoders
consume a full payload and call expect_end(), so trailing garbage is an error.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from .encoding import (
    DecodeError, Reader, encode_compact_size, encode_var_str, hash256, pack,
)

PROTOCOL_VERSION = 70016
SERVICES_NODE_NETWORK = 1
SERVICES_NODE_WITNESS = 1 << 3

MAX_ADDR = 1000
MAX_INV = 50_000
MAX_USER_AGENT = 256
MAX_HEADERS = 2000
MAX_LOCATOR = 101

INV_ERROR = 0
INV_TX = 1
INV_BLOCK = 2
INV_WITNESS_TX = 0x40000001
INV_WITNESS_BLOCK = 0x40000002


@dataclass(frozen=True, slots=True)
class NetAddr:
    """Network address as sent in version (no timestamp) and addr (with timestamp)."""

    services: int
    ip: str
    port: int

    def encode(self) -> bytes:
        return pack("u64", self.services) + _ipv6_bytes(self.ip) + struct.pack(">H", self.port)

    @classmethod
    def decode(cls, r: Reader) -> "NetAddr":
        services = r.u64()
        raw = r.read(16)
        port = struct.unpack(">H", r.read(2))[0]
        return cls(services, _ip_from_bytes(raw), port)


def _ipv6_bytes(ip: str) -> bytes:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return b"\x00" * 10 + b"\xff\xff" + addr.packed
    return addr.packed


def _ip_from_bytes(raw: bytes) -> str:
    if raw[:12] == b"\x00" * 10 + b"\xff\xff":
        return str(ipaddress.IPv4Address(raw[12:]))
    return str(ipaddress.IPv6Address(raw))


@dataclass(frozen=True, slots=True)
class Version:
    version: int
    services: int
    timestamp: int
    addr_recv: NetAddr
    addr_from: NetAddr
    nonce: int
    user_agent: str
    start_height: int
    relay: bool = True

    def encode(self) -> bytes:
        return (
            pack("i32", self.version)
            + pack("u64", self.services)
            + pack("i64", self.timestamp)
            + self.addr_recv.encode()
            + self.addr_from.encode()
            + pack("u64", self.nonce)
            + encode_var_str(self.user_agent)
            + pack("i32", self.start_height)
            + bytes([1 if self.relay else 0])
        )

    @classmethod
    def decode(cls, payload: bytes) -> "Version":
        r = Reader(payload)
        version = r.i32()
        services = r.u64()
        timestamp = r.i64()
        addr_recv = NetAddr.decode(r)
        addr_from = NetAddr.decode(r)
        nonce = r.u64()
        user_agent = r.var_str(MAX_USER_AGENT)
        start_height = r.i32()
        # Relay flag is absent in pre-BIP37 versions; treat absence as true.
        relay = True if r.remaining == 0 else r.u8() != 0
        r.expect_end()
        return cls(version, services, timestamp, addr_recv, addr_from, nonce,
                   user_agent, start_height, relay)


@dataclass(frozen=True, slots=True)
class Ping:
    nonce: int

    def encode(self) -> bytes:
        return pack("u64", self.nonce)

    @classmethod
    def decode(cls, payload: bytes) -> "Ping":
        r = Reader(payload)
        nonce = r.u64()
        r.expect_end()
        return cls(nonce)


@dataclass(frozen=True, slots=True)
class Pong(Ping):
    """Same payload as ping: the nonce being answered."""


@dataclass(frozen=True, slots=True)
class Empty:
    """Payload-less messages: verack, getaddr, sendheaders, wtxidrelay, mempool."""

    def encode(self) -> bytes:
        return b""

    @classmethod
    def decode(cls, payload: bytes) -> "Empty":
        Reader(payload).expect_end()
        return cls()


@dataclass(frozen=True, slots=True)
class Inventory:
    kind: int
    hash: bytes

    def encode(self) -> bytes:
        return pack("u32", self.kind) + self.hash


@dataclass(frozen=True, slots=True)
class InvMessage:
    """Used for both inv and getdata."""

    items: tuple[Inventory, ...] = field(default_factory=tuple)

    def encode(self) -> bytes:
        if len(self.items) > MAX_INV:
            raise ValueError("too many inventory items")
        return encode_compact_size(len(self.items)) + b"".join(i.encode() for i in self.items)

    @classmethod
    def decode(cls, payload: bytes) -> "InvMessage":
        r = Reader(payload)
        n = r.count(MAX_INV)
        items = tuple(Inventory(r.u32(), r.read(32)) for _ in range(n))
        r.expect_end()
        return cls(items)


@dataclass(frozen=True, slots=True)
class Addr:
    entries: tuple[tuple[int, NetAddr], ...]  # (unix timestamp, address)

    def encode(self) -> bytes:
        if len(self.entries) > MAX_ADDR:
            raise ValueError("too many addr entries")
        body = b"".join(pack("u32", ts) + a.encode() for ts, a in self.entries)
        return encode_compact_size(len(self.entries)) + body

    @classmethod
    def decode(cls, payload: bytes) -> "Addr":
        r = Reader(payload)
        n = r.count(MAX_ADDR)
        entries = tuple((r.u32(), NetAddr.decode(r)) for _ in range(n))
        r.expect_end()
        return cls(entries)


@dataclass(frozen=True, slots=True)
class SendCmpct:
    announce: bool
    version: int

    def encode(self) -> bytes:
        return bytes([1 if self.announce else 0]) + pack("u64", self.version)

    @classmethod
    def decode(cls, payload: bytes) -> "SendCmpct":
        r = Reader(payload)
        flag = r.u8()
        if flag > 1:
            raise DecodeError("sendcmpct flag must be 0 or 1")
        version = r.u64()
        r.expect_end()
        return cls(flag == 1, version)


@dataclass(frozen=True, slots=True)
class FeeFilter:
    """BIP133: minimum fee rate, in satoshis per 1000 virtual bytes."""

    feerate: int

    def encode(self) -> bytes:
        return pack("i64", self.feerate)

    @classmethod
    def decode(cls, payload: bytes) -> "FeeFilter":
        r = Reader(payload)
        feerate = r.i64()
        r.expect_end()
        if feerate < 0:
            raise DecodeError("negative feefilter")
        return cls(feerate)


@dataclass(frozen=True, slots=True)
class BlockHeader:
    """The 80-byte block header. Hashes are in internal (little-endian) byte order."""

    version: int
    prev_block: bytes
    merkle_root: bytes
    timestamp: int
    bits: int
    nonce: int

    SIZE = 80

    def encode(self) -> bytes:
        if len(self.prev_block) != 32 or len(self.merkle_root) != 32:
            raise ValueError("prev_block and merkle_root must be 32 bytes")
        return (pack("i32", self.version) + self.prev_block + self.merkle_root
                + pack("u32", self.timestamp) + pack("u32", self.bits) + pack("u32", self.nonce))

    @classmethod
    def read(cls, r: Reader) -> "BlockHeader":
        return cls(r.i32(), r.read(32), r.read(32), r.u32(), r.u32(), r.u32())

    @classmethod
    def decode(cls, payload: bytes) -> "BlockHeader":
        r = Reader(payload)
        h = cls.read(r)
        r.expect_end()
        return h

    def hash(self) -> bytes:
        return hash256(self.encode())


@dataclass(frozen=True, slots=True)
class GetHeaders:
    """Used for both getheaders and getblocks. A zero stop hash means "as many as allowed"."""

    version: int
    locator: tuple[bytes, ...]
    stop_hash: bytes = b"\x00" * 32

    def encode(self) -> bytes:
        if len(self.locator) > MAX_LOCATOR:
            raise ValueError("locator too long")
        if any(len(h) != 32 for h in (*self.locator, self.stop_hash)):
            raise ValueError("hashes must be 32 bytes")
        return (pack("u32", self.version) + encode_compact_size(len(self.locator))
                + b"".join(self.locator) + self.stop_hash)

    @classmethod
    def decode(cls, payload: bytes) -> "GetHeaders":
        r = Reader(payload)
        version = r.u32()
        n = r.count(MAX_LOCATOR)
        locator = tuple(r.read(32) for _ in range(n))
        stop = r.read(32)
        r.expect_end()
        return cls(version, locator, stop)


@dataclass(frozen=True, slots=True)
class Headers:
    """Each header is followed by a transaction count, which is always 0 in headers."""

    headers: tuple[BlockHeader, ...] = field(default_factory=tuple)

    def encode(self) -> bytes:
        if len(self.headers) > MAX_HEADERS:
            raise ValueError("too many headers")
        return encode_compact_size(len(self.headers)) + b"".join(
            h.encode() + b"\x00" for h in self.headers)

    @classmethod
    def decode(cls, payload: bytes) -> "Headers":
        r = Reader(payload)
        n = r.count(MAX_HEADERS)
        out = []
        for _ in range(n):
            out.append(BlockHeader.read(r))
            if r.compact_size() != 0:
                raise DecodeError("headers entry has a non-zero transaction count")
        r.expect_end()
        return cls(tuple(out))


# Command name -> payload codec. inv, getdata and notfound share one layout,
# as do getheaders and getblocks.
CODECS: dict[str, type] = {
    "version": Version,
    "verack": Empty,
    "ping": Ping,
    "pong": Pong,
    "inv": InvMessage,
    "getdata": InvMessage,
    "notfound": InvMessage,
    "addr": Addr,
    "getaddr": Empty,
    "sendcmpct": SendCmpct,
    "sendheaders": Empty,
    "wtxidrelay": Empty,
    "mempool": Empty,
    "feefilter": FeeFilter,
    "getheaders": GetHeaders,
    "getblocks": GetHeaders,
    "headers": Headers,
}


def decode_payload(command: str, payload: bytes):
    """Decode a payload by command name. Unknown commands raise KeyError so callers
    can ignore them, as nodes must for forward compatibility."""
    return CODECS[command].decode(payload)
