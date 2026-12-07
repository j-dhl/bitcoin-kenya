"""Primitive Bitcoin serialization: fixed-width integers, CompactSize, hashes.

Everything on the wire is little-endian except the port in a network address,
which is big-endian for historical reasons (see messages.NetAddr).
"""
from __future__ import annotations

import hashlib
import struct


class DecodeError(ValueError):
    """Raised when input bytes cannot be decoded into the requested structure."""


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """Double SHA-256, used for block hashes, txids and message checksums."""
    return sha256(sha256(data))


def hash_to_hex(h: bytes) -> str:
    """Display form of a hash: byte-reversed, as block explorers and RPC show it."""
    return h[::-1].hex()


def hex_to_hash(s: str) -> bytes:
    h = bytes.fromhex(s)[::-1]
    if len(h) != 32:
        raise DecodeError("hash must be 32 bytes")
    return h


_FIXED = {
    "u8": "<B", "u16": "<H", "u32": "<I", "u64": "<Q",
    "i32": "<i", "i64": "<q", "u16be": ">H",
}


def pack(kind: str, value: int) -> bytes:
    try:
        return struct.pack(_FIXED[kind], value)
    except struct.error as exc:
        raise ValueError(f"{value} out of range for {kind}") from exc


def encode_compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("CompactSize cannot be negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    if n <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + struct.pack("<Q", n)
    raise ValueError("CompactSize exceeds 64 bits")


def encode_var_bytes(b: bytes) -> bytes:
    return encode_compact_size(len(b)) + b


def encode_var_str(s: str) -> bytes:
    return encode_var_bytes(s.encode("utf-8"))


class Reader:
    """Cursor over an immutable buffer. Every read is exact or raises DecodeError."""

    __slots__ = ("_buf", "_pos")

    def __init__(self, data: bytes) -> None:
        self._buf = memoryview(data)
        self._pos = 0

    @property
    def remaining(self) -> int:
        return len(self._buf) - self._pos

    def read(self, n: int) -> bytes:
        if n < 0 or n > self.remaining:
            raise DecodeError(f"need {n} bytes, have {self.remaining}")
        out = bytes(self._buf[self._pos:self._pos + n])
        self._pos += n
        return out

    def peek(self, n: int) -> bytes:
        if n > self.remaining:
            raise DecodeError(f"need {n} bytes, have {self.remaining}")
        return bytes(self._buf[self._pos:self._pos + n])

    def fixed(self, kind: str) -> int:
        fmt = _FIXED[kind]
        return struct.unpack(fmt, self.read(struct.calcsize(fmt)))[0]

    def u8(self) -> int:
        return self.fixed("u8")

    def u16(self) -> int:
        return self.fixed("u16")

    def u32(self) -> int:
        return self.fixed("u32")

    def u64(self) -> int:
        return self.fixed("u64")

    def i32(self) -> int:
        return self.fixed("i32")

    def i64(self) -> int:
        return self.fixed("i64")

    def compact_size(self) -> int:
        """Read a CompactSize, rejecting non-canonical encodings as Bitcoin Core does."""
        first = self.u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            n, floor = self.u16(), 0xFD
        elif first == 0xFE:
            n, floor = self.u32(), 0x10000
        else:
            n, floor = self.u64(), 0x100000000
        if n < floor:
            raise DecodeError("non-canonical CompactSize")
        return n

    def var_bytes(self, limit: int | None = None) -> bytes:
        n = self.compact_size()
        if limit is not None and n > limit:
            raise DecodeError(f"length {n} exceeds limit {limit}")
        return self.read(n)

    def var_str(self, limit: int | None = None) -> str:
        try:
            return self.var_bytes(limit).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecodeError("invalid UTF-8 in var_str") from exc

    def count(self, limit: int) -> int:
        """Read a CompactSize element count and bound it before any allocation."""
        n = self.compact_size()
        if n > limit:
            raise DecodeError(f"count {n} exceeds limit {limit}")
        return n

    def expect_end(self) -> None:
        if self.remaining:
            raise DecodeError(f"{self.remaining} trailing bytes")
