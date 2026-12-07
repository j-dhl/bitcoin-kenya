import pytest

from btclab.compact import MAX_TARGET, bits_to_target, difficulty, meets_target, target_to_bits


def test_genesis_bits_decode_to_max_target():
    assert bits_to_target(0x1d00ffff) == MAX_TARGET


def test_round_trip_known_bits():
    for bits in (0x1d00ffff, 0x1b0404cb, 0x170f4d2c):
        assert target_to_bits(bits_to_target(bits)) == bits


def test_difficulty_one_at_genesis():
    assert difficulty(0x1d00ffff) == pytest.approx(1.0)


def test_negative_flag_rejected():
    with pytest.raises(ValueError):
        bits_to_target(0x04923456 | 0x00800000)


def test_overflow_rejected():
    with pytest.raises(ValueError):
        bits_to_target(0xff123456)


def test_meets_target_compares_little_endian_hash_as_integer():
    bits = 0x1d00ffff
    # Hash bytes are internal (little-endian) order; the integer value is what is compared.
    at_target = MAX_TARGET.to_bytes(32, "little")
    just_above = (MAX_TARGET + 1).to_bytes(32, "little")
    assert meets_target(at_target, bits)
    assert not meets_target(just_above, bits)
    assert meets_target((1).to_bytes(32, "little"), bits)
