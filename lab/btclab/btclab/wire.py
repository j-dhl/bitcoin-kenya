"""Message framing: 24-byte header + payload.

    magic     4  network identifier
    command  12  ASCII, NUL-padded
    length    4  payload length, u32 LE
    checksum  4  first 4 bytes of hash256(payload)
"""
from __future__ import annotations

from dataclasses import dataclass

from .encoding import DecodeError, Reader, hash256, pack

HEADER_SIZE = 24
COMMAND_SIZE = 12
# Bitcoin Core's MAX_PROTOCOL_MESSAGE_LENGTH.
MAX_PAYLOAD = 4_000_000

NETWORKS: dict[str, bytes] = {
    "mainnet": bytes.fromhex("f9beb4d9"),
    "testnet3": bytes.fromhex("0b110907"),
    "testnet4": bytes.fromhex("1c163f28"),
    "signet": bytes.fromhex("0a03cf40"),
    "regtest": bytes.fromhex("fabfb5da"),
}

DEFAULT_PORTS: dict[str, int] = {
    "mainnet": 8333,
    "testnet3": 18333,
    "testnet4": 48333,
    "signet": 38333,
    "regtest": 18444,
}


class FramingError(DecodeError):
    """Header is malformed: wrong magic, bad command, oversize or bad checksum."""


def checksum(payload: bytes) -> bytes:
    return hash256(payload)[:4]


def encode_command(command: str) -> bytes:
    raw = command.encode("ascii")
    if not raw or len(raw) > COMMAND_SIZE:
        raise ValueError(f"command must be 1..{COMMAND_SIZE} ASCII bytes")
    return raw.ljust(COMMAND_SIZE, b"\x00")


def decode_command(raw: bytes) -> str:
    name, _, padding = raw.partition(b"\x00")
    if not name or padding.strip(b"\x00"):
        raise FramingError("command is empty or has data after NUL padding")
    try:
        text = name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FramingError("command is not ASCII") from exc
    if not text.isprintable():
        raise FramingError("command has non-printable characters")
    return text


@dataclass(frozen=True, slots=True)
class Header:
    magic: bytes
    command: str
    length: int
    checksum: bytes

    def encode(self) -> bytes:
        return self.magic + encode_command(self.command) + pack("u32", self.length) + self.checksum

    @classmethod
    def decode(cls, data: bytes, magic: bytes | None = None) -> "Header":
        if len(data) != HEADER_SIZE:
            raise FramingError(f"header must be {HEADER_SIZE} bytes")
        r = Reader(data)
        got_magic = r.read(4)
        if magic is not None and got_magic != magic:
            raise FramingError(f"bad magic {got_magic.hex()}, expected {magic.hex()}")
        command = decode_command(r.read(COMMAND_SIZE))
        length = r.u32()
        if length > MAX_PAYLOAD:
            raise FramingError(f"payload length {length} exceeds {MAX_PAYLOAD}")
        return cls(got_magic, command, length, r.read(4))


@dataclass(frozen=True, slots=True)
class Frame:
    command: str
    payload: bytes


def frame(magic: bytes, command: str, payload: bytes) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload too large")
    return Header(magic, command, len(payload), checksum(payload)).encode() + payload


def unframe(magic: bytes, data: bytes) -> Frame:
    """Decode exactly one complete message."""
    header = Header.decode(data[:HEADER_SIZE], magic)
    payload = data[HEADER_SIZE:]
    if len(payload) != header.length:
        raise FramingError(f"payload is {len(payload)} bytes, header says {header.length}")
    if checksum(payload) != header.checksum:
        raise FramingError("checksum mismatch")
    return Frame(header.command, payload)


class FrameDecoder:
    """Incremental decoder for a TCP byte stream.

    feed() accepts arbitrary chunks and returns every frame now complete. A framing
    error poisons the decoder: the stream offset is lost, so the only safe recovery
    is to drop the connection, which is what Bitcoin Core does.
    """

    def __init__(self, magic: bytes) -> None:
        self._magic = magic
        self._buf = bytearray()
        self._header: Header | None = None
        self._failed = False

    @property
    def buffered(self) -> int:
        return len(self._buf)

    def feed(self, data: bytes) -> list[Frame]:
        if self._failed:
            raise FramingError("decoder failed earlier; stream is unusable")
        self._buf += data
        frames: list[Frame] = []
        try:
            while True:
                if self._header is None:
                    if len(self._buf) < HEADER_SIZE:
                        break
                    self._header = Header.decode(bytes(self._buf[:HEADER_SIZE]), self._magic)
                    del self._buf[:HEADER_SIZE]
                if len(self._buf) < self._header.length:
                    break
                payload = bytes(self._buf[:self._header.length])
                del self._buf[:self._header.length]
                if checksum(payload) != self._header.checksum:
                    raise FramingError(f"checksum mismatch on {self._header.command!r}")
                frames.append(Frame(self._header.command, payload))
                self._header = None
        except FramingError:
            self._failed = True
            raise
        return frames
