"""Smoke tests for the health endpoint and JSON 404 behaviour."""


def test_health_returns_ok(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_unknown_api_route_returns_json_404(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.is_json
    assert response.get_json() == {"error": "Not found"}


def test_index_page_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"SecuScan" in response.data
