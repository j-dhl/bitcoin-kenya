import pytest

from btclab.messages import NetAddr, Ping, Pong, Version
from btclab.peer import HandshakeError, Peer
from btclab.wire import NETWORKS, FrameDecoder, frame

MAGIC = NETWORKS["regtest"]


def _peer(**kw):
    return Peer(MAGIC, NetAddr(0, "127.0.0.1", 18444), **kw)


def _commands(data: bytes) -> list[str]:
    return [f.command for f in FrameDecoder(MAGIC).feed(data)]


def test_two_peers_complete_handshake_in_memory():
    a, b = _peer(nonce=1), _peer(nonce=2)
    to_b = a.start(now=0)
    to_a = b.start(now=0)
    # Each sees the other's version and answers wtxidrelay + verack.
    reply_b = b.receive(to_b)
    reply_a = a.receive(to_a)
    assert _commands(reply_b) == ["wtxidrelay", "verack"]
    # Deliver the replies; verack completes the handshake and triggers sendheaders.
    assert _commands(a.receive(reply_b)) == ["sendheaders"]
    assert _commands(b.receive(reply_a)) == ["sendheaders"]
    assert a.ready and b.ready
    assert a.remote_version.nonce == 2


def test_handshake_survives_byte_at_a_time_delivery():
    a, b = _peer(nonce=1), _peer(nonce=2)
    stream = b.start(now=0)
    out = b"".join(a.receive(stream[i:i + 1]) for i in range(len(stream)))
    assert _commands(out) == ["wtxidrelay", "verack"]
    assert a.remote_version is not None and not a.ready


def test_ping_is_answered_with_matching_pong():
    a, b = _peer(nonce=1), _peer(nonce=2)
    a.receive(b.start(now=0))
    a.receive(frame(MAGIC, "verack", b""))
    reply = a.receive(b.ping(nonce=42))
    (f,) = FrameDecoder(MAGIC).feed(reply)
    assert f.command == "pong" and Pong.decode(f.payload).nonce == 42


def test_message_before_version_is_rejected():
    with pytest.raises(HandshakeError):
        _peer().receive(frame(MAGIC, "ping", Ping(1).encode()))


def test_self_connection_is_detected():
    a = _peer(nonce=5)
    with pytest.raises(HandshakeError, match="self"):
        a.receive(a.start(now=0))


def test_old_peer_version_is_rejected():
    old = Version(70001, 0, 0, NetAddr(0, "::1", 1), NetAddr(0, "::1", 1), 9, "/old/", 0)
    with pytest.raises(HandshakeError, match="too old"):
        _peer().receive(frame(MAGIC, "version", old.encode()))


def test_unknown_commands_are_ignored():
    a = _peer(nonce=1)
    a.receive(_peer(nonce=2).start(now=0))
    assert a.receive(frame(MAGIC, "sendaddrv2", b"")) == b""
    assert a.received[-1] == ("sendaddrv2", b"")
