import pytest

from btclab.encoding import DecodeError, Reader
from btclab.messages import (
    INV_BLOCK, INV_WITNESS_TX, Addr, InvMessage, Inventory, NetAddr, Ping, SendCmpct,
    Version,
)


def _addr(ip="127.0.0.1", port=8333):
    return NetAddr(1, ip, port)


def test_ipv4_netaddr_is_mapped_into_ipv6_form():
    raw = _addr("1.2.3.4", 8333).encode()
    assert raw[8:18] == b"\x00" * 10
    assert raw[18:20] == b"\xff\xff"
    assert raw[20:24] == bytes([1, 2, 3, 4])
    assert raw[24:26] == b"\x20\x8d"


def test_netaddr_round_trip_ipv6():
    a = _addr("2001:db8::1", 18333)
    assert NetAddr.decode(Reader(a.encode())) == a


def test_version_round_trip():
    v = Version(70016, 1, 1_700_000_000, _addr("10.0.0.1"), _addr("10.0.0.2"),
                0xDEADBEEF, "/btclab:0.1/", 840000, True)
    assert Version.decode(v.encode()) == v


def test_version_without_relay_flag_defaults_true():
    v = Version(70015, 1, 1, _addr(), _addr(), 1, "/x/", 0)
    raw = v.encode()[:-1]
    assert Version.decode(raw).relay is True


def test_version_rejects_trailing_garbage():
    v = Version(70016, 1, 1, _addr(), _addr(), 1, "/x/", 0, False)
    with pytest.raises(DecodeError):
        Version.decode(v.encode() + b"\x00\x00")


def test_ping_round_trip():
    assert Ping.decode(Ping(42).encode()) == Ping(42)


def test_inv_round_trip_and_limit():
    msg = InvMessage((Inventory(INV_BLOCK, b"\x11" * 32), Inventory(INV_WITNESS_TX, b"\x22" * 32)))
    assert InvMessage.decode(msg.encode()) == msg
    too_many = b"\xfd\x51\xc3"  # 50001 > MAX_INV
    with pytest.raises(DecodeError):
        InvMessage.decode(too_many)


def test_addr_round_trip():
    entries = ((1_700_000_000, _addr("8.8.8.8", 8333)),)
    msg = Addr(entries)
    assert Addr.decode(msg.encode()) == msg


def test_addr_rejects_excess_entries_before_reading_body():
    with pytest.raises(DecodeError):
        Addr.decode(b"\xfd\xe9\x03")  # 1001 > MAX_ADDR


def test_sendcmpct_round_trip_and_flag_check():
    assert SendCmpct.decode(SendCmpct(True, 2).encode()) == SendCmpct(True, 2)
    with pytest.raises(DecodeError):
        SendCmpct.decode(b"\x02" + b"\x00" * 8)


# --- remaining message types -------------------------------------------------

from btclab.compact import meets_target  # noqa: E402
from btclab.encoding import hash_to_hex, hex_to_hash  # noqa: E402
from btclab.messages import (  # noqa: E402
    CODECS, BlockHeader, Empty, FeeFilter, GetHeaders, Headers, Pong, decode_payload,
)

GENESIS = BlockHeader(
    1, b"\x00" * 32,
    hex_to_hash("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"),
    1231006505, 0x1D00FFFF, 2083236893,
)
GENESIS_HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"


def test_genesis_header_hashes_to_known_value():
    raw = GENESIS.encode()
    assert len(raw) == 80
    assert hash_to_hex(GENESIS.hash()) == GENESIS_HASH
    assert BlockHeader.decode(raw) == GENESIS
    assert meets_target(GENESIS.hash(), GENESIS.bits)


def test_block_header_rejects_wrong_length():
    with pytest.raises(DecodeError):
        BlockHeader.decode(GENESIS.encode()[:79])
    with pytest.raises(DecodeError):
        BlockHeader.decode(GENESIS.encode() + b"\x00")


def test_headers_round_trip_with_zero_tx_count():
    msg = Headers((GENESIS, GENESIS))
    raw = msg.encode()
    assert raw[0] == 2 and len(raw) == 1 + 2 * 81
    assert Headers.decode(raw) == msg


def test_headers_rejects_nonzero_tx_count_and_excess_count():
    raw = bytearray(Headers((GENESIS,)).encode())
    raw[-1] = 1
    with pytest.raises(DecodeError):
        Headers.decode(bytes(raw))
    with pytest.raises(DecodeError):
        Headers.decode(b"\xfd\xd1\x07")  # 2001 headers, rejected before reading any


def test_getheaders_round_trip_and_limits():
    msg = GetHeaders(70016, (GENESIS.hash(), b"\x11" * 32))
    raw = msg.encode()
    assert len(raw) == 4 + 1 + 64 + 32
    assert raw[-32:] == b"\x00" * 32
    assert GetHeaders.decode(raw) == msg
    with pytest.raises(ValueError):
        GetHeaders(70016, (b"\x00" * 32,) * 102).encode()
    with pytest.raises(DecodeError):
        GetHeaders.decode(raw[:-1])


def test_pong_and_empty_messages():
    assert Pong.decode(Pong(7).encode()) == Pong(7)
    assert Empty().encode() == b""
    assert Empty.decode(b"") == Empty()
    with pytest.raises(DecodeError):
        Empty.decode(b"\x00")


def test_feefilter_round_trip_and_sign():
    assert FeeFilter.decode(FeeFilter(1000).encode()) == FeeFilter(1000)
    with pytest.raises(DecodeError):
        FeeFilter.decode((-1).to_bytes(8, "little", signed=True))


def test_decode_payload_dispatches_by_command():
    assert decode_payload("pong", Pong(9).encode()) == Pong(9)
    assert decode_payload("verack", b"") == Empty()
    assert isinstance(decode_payload("notfound", b"\x00"), InvMessage)
    with pytest.raises(KeyError):
        decode_payload("nosuchcmd", b"")
    assert all(len(c) <= 12 for c in CODECS)
