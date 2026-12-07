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
