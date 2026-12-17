from btclab.__main__ import main
from btclab.messages import Ping
from btclab.wire import NETWORKS, frame


def test_decode_prints_message(capsys):
    raw = frame(NETWORKS["mainnet"], "ping", Ping(7).encode())
    assert main(["decode", raw.hex()]) == 0
    assert capsys.readouterr().out.strip() == "ping: Ping(nonce=7)"


def test_decode_reports_bad_frame(capsys):
    raw = frame(NETWORKS["mainnet"], "ping", Ping(7).encode())
    assert main(["decode", raw.hex(), "--network", "regtest"]) == 1
    assert "bad magic" in capsys.readouterr().err
