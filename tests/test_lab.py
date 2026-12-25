"""Site e coletor: os eventos ao vivo saem no formato que as regras entendem."""
import importlib.util
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import HTTPServer

import pytest

from soc.case import REPO, RULES_DIR
from soc.sigma import RuleSet


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def site(monkeypatch):
    module = load("lab/web/app.py", "finx_web")
    events = []
    monkeypatch.setattr(module, "send_event", events.append)
    return module, module.create_app().test_client(), events


def login(module, client, user="ana.souza", password=None):
    return client.post("/api/login", json={"username": user,
                                           "password": password or module.DEMO_PASSWORD})


def test_live_events_trigger_the_rules(site):
    module, client, events = site
    for _ in range(15):
        assert login(module, client, password="errada").status_code == 401
    assert login(module, client).status_code == 200
    assert client.get("/api/transactions?q=aluguel").get_json()[0]["description"] == "Aluguel -- junho"
    assert client.post("/api/pix", json={"amount_cents": 600_000}).status_code == 201
    assert client.get("/api/accounts/1001").get_json()["balance_cents"] == 1_532_099 - 600_000
    alerts = RuleSet.from_dir(RULES_DIR).run(events)
    assert {a.rule_title for a in alerts} == {
        "Muitas falhas de login vindas do mesmo IP", "Pix de valor alto"}


def test_live_schema_matches_synthetic(site, case):
    module, client, events = site
    login(module, client)
    client.get("/api/accounts/1001")
    client.get("/api/transactions")
    client.post("/api/pix-keys", json={"pix_key": "a@exemplo.com"})
    client.post("/api/pix", json={"amount_cents": 100})
    client.get("/inexistente")
    synthetic = case.overview()["event_types"]
    for event in events:
        # O laboratório local não tem geolocalização; o resto precisa bater.
        assert set(event) <= set(synthetic[event["event"]]["fields"])


def test_invalid_requests_are_refused(site):
    module, client, _ = site
    assert client.get("/api/accounts/1001").status_code == 401
    assert client.get("/api/partner/export").status_code == 401
    login(module, client)
    assert client.get("/api/support/customers/1001").status_code == 403
    for amount in (-1, 0, True, "10", None):
        assert client.post("/api/pix", json={"amount_cents": amount}).status_code == 400
    assert client.post("/api/pix", json={"amount_cents": 10**9}).status_code == 422
    assert client.post("/api/login", json=[1]).status_code == 400


@pytest.mark.parametrize("path, token, size, status", [
    ("/events", "outro", 12_000, 401), ("/outro", "segredo", 12_000, 400),
    ("/events", "segredo", 100_000, 413)])
def test_collector_refusal_reaches_the_client(monkeypatch, path, token, size, status):
    """Fechar a conexão com corpo por ler a derruba, e o cliente pode perder a resposta."""
    module = load("lab/collector/collector.py", "finx_collector_refusal")
    monkeypatch.setattr(module, "TOKEN", "segredo")
    server = HTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(server.server_address, timeout=5) as client:
            client.sendall(f"POST {path} HTTP/1.1\r\nHost: lab\r\nAuthorization: Bearer {token}\r\n"
                           f"Content-Length: {size}\r\n\r\n".encode() + b"x" * size)
            answer = b""
            while chunk := client.recv(4096):  # até o fim: uma conexão derrubada falha aqui
                answer += chunk
            time.sleep(0.2)
            # No Linux a resposta chega mesmo assim; a queda só aparece aqui.
            assert client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    finally:
        server.shutdown()
        server.server_close()
    assert int(answer.split()[1]) == status


def test_collector_only_appends_authenticated_events(tmp_path, monkeypatch):
    module = load("lab/collector/collector.py", "finx_collector")
    monkeypatch.setattr(module, "LOG_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(module, "TOKEN", "segredo")
    server = HTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(payload, token="segredo"):
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/events", json.dumps(payload).encode(),
            {"Authorization": f"Bearer {token}"})
        try:
            return opener.open(request, timeout=5).status
        except urllib.error.HTTPError as exc:
            return exc.code

    event = {"event_id": "1", "ts": "2026-11-02T10:00:00Z", "event": "teste"}
    try:
        assert post(event) == 204
        assert post(event, token="outro") == 401
        assert post({"event": "incompleto"}) == 400
    finally:
        server.shutdown()
        server.server_close()
    assert [json.loads(x) for x in (tmp_path / "events.jsonl").read_text().splitlines()] == [event]
