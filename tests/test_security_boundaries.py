import socket

import httpx
from fastapi.testclient import TestClient

from phishguard.sandbox import DetonationVerdict, UrlDetonator
from phishguard.server.app import app


def test_api_requires_configured_key(monkeypatch):
    client = TestClient(app)
    monkeypatch.delenv("PHISHGUARD_API_KEY", raising=False)
    assert client.get("/api/stats").status_code == 503
    monkeypatch.setenv("PHISHGUARD_API_KEY", "test-key")
    assert client.get("/api/stats").status_code == 401
    assert client.get("/api/stats", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/health").status_code == 200


def test_private_address_and_redirect_are_blocked(monkeypatch):
    def resolve(host, port, **kwargs):
        address = "127.0.0.1" if host == "private.example" else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "http://private.example/"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        result = UrlDetonator().detonate("https://public.example/", client=client)
    assert result.verdict == DetonationVerdict.INDETERMINATE
    assert len(requests) == 1
    assert requests[0].url.host == "93.184.216.34"
    assert requests[0].headers["Host"] == "public.example"
    assert requests[0].extensions["sni_hostname"] == "public.example"


def test_network_failure_is_indeterminate(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = UrlDetonator().detonate("https://unavailable.example/")
    assert result.verdict == DetonationVerdict.INDETERMINATE
    assert result.status_code == 0


def test_malformed_url_is_indeterminate():
    result = UrlDetonator().detonate("http://[invalid")
    assert result.verdict == DetonationVerdict.INDETERMINATE
