import pytest

from btclab.encoding import DecodeError
from btclab.wire import (
    FrameDecoder, FramingError, HEADER_SIZE, NETWORKS, Header, checksum, decode_command,
    encode_command, frame, unframe,
)

MAGIC = NETWORKS["mainnet"]


def test_frame_layout_matches_spec():
    raw = frame(MAGIC, "ping", b"\x01" * 8)
    assert raw[:4] == MAGIC
    assert raw[4:16] == b"ping" + b"\x00" * 8
    assert raw[16:20] == (8).to_bytes(4, "little")
    assert raw[20:24] == checksum(b"\x01" * 8)
    assert len(raw) == HEADER_SIZE + 8


def test_unframe_round_trip():
    msg = unframe(MAGIC, frame(MAGIC, "verack", b""))
    assert msg.command == "verack" and msg.payload == b""


def test_bad_checksum_rejected():
    raw = bytearray(frame(MAGIC, "ping", b"\x01" * 8))
    raw[-1] ^= 0xFF
    with pytest.raises(FramingError):
        unframe(MAGIC, bytes(raw))


def test_wrong_magic_rejected():
    with pytest.raises(FramingError):
        unframe(NETWORKS["regtest"], frame(MAGIC, "ping", b""))


def test_command_must_be_nul_padded():
    with pytest.raises(FramingError):
        decode_command(b"pi\x00ng" + b"\x00" * 7)


def test_command_length_limits():
    with pytest.raises(ValueError):
        encode_command("x" * 13)
    with pytest.raises(ValueError):
        encode_command("")


def test_oversize_length_rejected_from_header_alone():
    header = Header(MAGIC, "block", 4_000_001, b"\x00" * 4).encode()
    with pytest.raises(FramingError):
        Header.decode(header, MAGIC)


def test_stream_decoder_handles_split_and_coalesced_chunks():
    stream = frame(MAGIC, "ping", b"\x01" * 8) + frame(MAGIC, "pong", b"\x02" * 8)
    dec = FrameDecoder(MAGIC)
    out = []
    for i in range(0, len(stream), 7):
        out += dec.feed(stream[i:i + 7])
    assert [f.command for f in out] == ["ping", "pong"]
    assert dec.buffered == 0


def test_stream_decoder_poisons_after_error():
    dec = FrameDecoder(MAGIC)
    bad = bytearray(frame(MAGIC, "ping", b"\x01" * 8))
    bad[-1] ^= 1
    with pytest.raises(FramingError):
        dec.feed(bytes(bad))
    with pytest.raises(FramingError):
        dec.feed(b"")


def test_framing_error_is_decode_error():
    assert issubclass(FramingError, DecodeError)
