"""nBits <-> target conversion (the "compact" difficulty encoding in block headers)."""
from __future__ import annotations

# Difficulty-1 target, mainnet powLimit.
MAX_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000


def bits_to_target(bits: int) -> int:
    """Decode nBits. Rejects the sign bit and overflow, as Bitcoin Core's SetCompact flags them."""
    if not 0 <= bits <= 0xFFFFFFFF:
        raise ValueError("bits must be a 32-bit unsigned value")
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if bits & 0x00800000 and mantissa:
        raise ValueError("negative target")
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    if target.bit_length() > 256:
        raise ValueError("target overflows 256 bits")
    return target


def target_to_bits(target: int) -> int:
    if target < 0 or target.bit_length() > 256:
        raise ValueError("target must be an unsigned 256-bit integer")
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mantissa = target << (8 * (3 - size))
    else:
        mantissa = target >> (8 * (size - 3))
    # The mantissa's top bit is a sign bit; shift into the next byte to keep it positive.
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def difficulty(bits: int) -> float:
    target = bits_to_target(bits)
    if target == 0:
        raise ValueError("zero target has no difficulty")
    return MAX_TARGET / target


def meets_target(block_hash: bytes, bits: int) -> bool:
    """block_hash is the raw (internal byte order) hash256 of the header."""
    return int.from_bytes(block_hash, "little") <= bits_to_target(bits)
