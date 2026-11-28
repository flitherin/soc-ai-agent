from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(settings, monkeypatch, tmp_path):
    config = tmp_path / "api-config.yaml"
    config.write_text(
        json.dumps(
            {
                "database": {"url": settings.database.url},
                "llm": {"provider": "mock", "model": "test"},
                "api": {"rate_limit": "100/minute", "max_request_bytes": 65536},
                "enrichment": {
                    "asset_inventory": settings.enrichment.asset_inventory,
                    "user_inventory": settings.enrichment.user_inventory,
                    "reputation_enabled": False,
                },
                "critical_assets": settings.critical_assets,
                "known_activities": [a.model_dump() for a in settings.known_activities],
                "audit_file": settings.audit_file,
                "prompt_file": settings.prompt_file,
                "queue": {"workers": 2, "max_size": 10},
            }
        )
    )
    monkeypatch.setenv("SOC_CONFIG", str(config))
    monkeypatch.setenv("SOC_API_TOKEN", "test-token")
    # Reload because settings and the rate limit are intentionally process-level configuration.
    import importlib

    import soc_alert_analyst.main as main

    main = importlib.reload(main)
    with TestClient(main.app) as test_client:
        yield test_client


def test_auth_and_full_api(client, raw_alert):
    assert client.get("/health").status_code == 200
    assert client.get("/alerts").status_code == 401
    headers = {"Authorization": "Bearer test-token"}
    response = client.post("/alerts", json=raw_alert, headers=headers)
    assert response.status_code == 202
    alert_id = response.json()["alerts"][0]["alert_id"]
    duplicate = client.post("/alerts", json=raw_alert, headers=headers).json()
    assert duplicate["alerts"][0]["created"] is False
    client.app.state.limiter.reset()
    for _ in range(50):
        report = client.get(f"/reports/{alert_id}?format=json", headers=headers)
        if report.status_code == 200:
            break
    assert report.status_code == 200
    data = report.json()
    assert data["alert_id"] == alert_id
    assert client.get("/alerts", headers=headers).status_code == 200
    assert client.get(f"/reports/{alert_id}/export.md", headers=headers).status_code == 200
    html = client.get(f"/reports/{alert_id}", headers={"Accept": "text/html", **headers})
    assert html.status_code == 200
    assert "SOC Alert Analyst" in html.text
    assert client.get("/", headers={"Accept": "text/html", **headers}).status_code == 200


def test_basic_auth(client):
    import os

    os.environ["SOC_API_PASSWORD"] = "basic-secret"
    try:
        assert client.get("/alerts", auth=("soc", "basic-secret")).status_code == 200
        assert client.get("/alerts", auth=("wrong", "basic-secret")).status_code == 401
        assert client.get("/alerts", auth=("soc", "wrong")).status_code == 401
    finally:
        del os.environ["SOC_API_PASSWORD"]


def test_validation_and_body_limit(client, raw_alert):
    headers = {"Authorization": "Bearer test-token"}
    assert client.post("/alerts", data="not-json", headers=headers).status_code == 400
    assert client.post("/alerts", json={"id": "missing-fields"}, headers=headers).status_code == 422
    response = client.post(
        "/alerts", content=b"x" * 65537, headers={**headers, "Content-Type": "application/json"}
    )
    assert response.status_code == 413
    # A chunked request has no reliable Content-Length and must be limited while streaming.
    response = client.post(
        "/alerts",
        content=iter([b"x" * 60000, b"y" * 60000]),
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 413
