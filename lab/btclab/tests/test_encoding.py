import pytest

from btclab.encoding import (
    DecodeError, Reader, encode_compact_size, encode_var_str, hash256, hash_to_hex,
    hex_to_hash, pack,
)


def test_hash256_of_empty_string():
    assert hash256(b"").hex() == "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"


def test_hash_hex_is_byte_reversed():
    raw = bytes(range(32))
    assert hex_to_hash(hash_to_hex(raw)) == raw
    assert hash_to_hex(raw).startswith("1f1e")


@pytest.mark.parametrize("n,expected", [
    (0, "00"), (0xFC, "fc"), (0xFD, "fdfd00"), (0xFFFF, "fdffff"),
    (0x10000, "fe00000100"), (0x100000000, "ff0000000001000000"),
])
def test_compact_size_encoding(n, expected):
    assert encode_compact_size(n).hex() == expected


@pytest.mark.parametrize("raw", ["fd0100", "fe01000000", "ff0100000000000000"])
def test_non_canonical_compact_size_rejected(raw):
    with pytest.raises(DecodeError):
        Reader(bytes.fromhex(raw)).compact_size()


def test_compact_size_round_trip():
    for n in (0, 1, 252, 253, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1):
        r = Reader(encode_compact_size(n))
        assert r.compact_size() == n
        r.expect_end()


def test_compact_size_out_of_range():
    with pytest.raises(ValueError):
        encode_compact_size(2**64)
    with pytest.raises(ValueError):
        encode_compact_size(-1)


def test_reader_bounds_are_enforced():
    r = Reader(b"\x01\x02")
    with pytest.raises(DecodeError):
        r.u32()


def test_var_str_round_trip_and_limit():
    data = encode_var_str("héllo")
    assert Reader(data).var_str() == "héllo"
    with pytest.raises(DecodeError):
        Reader(data).var_str(limit=2)


def test_var_str_rejects_bad_utf8():
    with pytest.raises(DecodeError):
        Reader(b"\x01\xff").var_str()


def test_count_bounds_before_allocation():
    with pytest.raises(DecodeError):
        Reader(b"\xfd\xff\xff").count(100)


def test_expect_end_detects_trailing_bytes():
    r = Reader(b"\x00\x00")
    r.u8()
    with pytest.raises(DecodeError):
        r.expect_end()


def test_pack_range_check():
    assert pack("u16be", 8333) == b"\x20\x8d"
    with pytest.raises(ValueError):
        pack("u8", 256)
