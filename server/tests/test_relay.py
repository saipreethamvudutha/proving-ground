"""Hostile clients must not stop the model relay."""
import importlib.util
import json
import socket
import threading
import time
from pathlib import Path


def load(monkeypatch):
    monkeypatch.setenv("PG_RELAY_TOKEN", "secret")
    monkeypatch.setenv("MODEL", "m")
    spec = importlib.util.spec_from_file_location("relay", Path(__file__).parents[2] / "targets/agent/relay.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_accept_loop_survives_bad_tokens(monkeypatch):
    relay = load(monkeypatch)
    real, ports = socket.create_server, []

    def server(_):
        s = real(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        return s
    monkeypatch.setattr(relay.socket, "create_server", server)
    threading.Thread(target=relay.accept_dialers, daemon=True).start()
    while not ports:
        time.sleep(.01)
    keep = []
    for line in (b'{"token": "\\u00e9"}\n', b"[]\n", b"\xff\xfe\n", b'{"token": "secret"}\n'):
        c = socket.create_connection(("127.0.0.1", ports[0]), 2)
        c.sendall(line)
        keep.append(c)
    relay.idle.get(timeout=3)
    assert relay.idle.empty()


def test_model_call_rejects_bad_shapes(monkeypatch):
    relay = load(monkeypatch)
    for bad in ([], None, "x", {"model": "other"}, {"model": "m", "messages": "x"}):
        assert relay.call_model(bad)["status"] in (400, 403)
    sent = {}
    monkeypatch.setattr(relay.urllib.request, "urlopen", lambda r, timeout: sent.update(json.loads(r.data)) or (_ for _ in ()).throw(OSError()))
    relay.call_model({"model": "m", "messages": [], "max_tokens": [1], "stream": True})
    assert sent["max_tokens"] == 400 and "stream" not in sent
