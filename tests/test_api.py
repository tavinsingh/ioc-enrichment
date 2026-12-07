# Import the auth header and the fake provider from conftest.py.
from tests.conftest import AUTH, FakeProvider


# Check the health endpoint. `client` comes from the fixture in conftest.py.
def test_health(client):
    # Call GET /health and check that the JSON says "ok".
    assert client.get("/health").json()["status"] == "ok"


# Check that /enrich rejects requests without a valid API key.
def test_enrich_requires_api_key(client):
    # With no API key header at all, expect 401 Unauthorized.
    assert client.post("/enrich", json={"value": "8.8.8.8"}).status_code == 401
    # Send a request with the wrong key.
    bad = client.post("/enrich", json={"value": "8.8.8.8"}, headers={"X-API-Key": "nope"})
    # That should also get 401.
    assert bad.status_code == 401


# Check that results from several providers are combined correctly.
def test_enrich_combines_providers(client):
    # Swap in two fake providers that return scores of 10 and 80.
    client.app.state.providers = [FakeProvider("a", 10), FakeProvider("b", 80)]
    # Ask to enrich an IP, with the correct API key.
    resp = client.post("/enrich", json={"value": "1.2.3.4"}, headers=AUTH)
    # The request should succeed.
    assert resp.status_code == 200
    # Parse the JSON response body.
    body = resp.json()
    # The value should be detected as an IP.
    assert body["type"] == "ip"
    # The worst score, 80, is 75 or more, so the verdict should be malicious.
    assert body["verdict"] == "malicious"
    # The overall score should be the worst one: 80.
    assert body["score"] == 80
    # There should be one result per provider.
    assert len(body["results"]) == 2


# Check that providers which can't handle an indicator type are skipped.
def test_enrich_skips_unsupported_providers(client):
    # Use a single fake provider that only supports IPs.
    client.app.state.providers = [FakeProvider("ip-only", 90)]
    # Enrich a domain, which that provider doesn't support, and parse the JSON response.
    body = client.post("/enrich", json={"value": "example.com"}, headers=AUTH).json()
    # The value should be detected as a domain.
    assert body["type"] == "domain"
    # With no provider asked, the verdict should be unknown.
    assert body["verdict"] == "unknown"
    # And there should be no provider results.
    assert body["results"] == []


# Check that input which isn't a valid indicator is rejected.
def test_enrich_rejects_bad_input(client):
    # Send text that isn't an IP, domain or hash.
    resp = client.post("/enrich", json={"value": "definitely not an ioc"}, headers=AUTH)
    # Expect 422 Unprocessable Entity.
    assert resp.status_code == 422
