import os
import tempfile
import uuid

test_db = os.path.join(tempfile.gettempdir(), f"clouddefense_test_{uuid.uuid4().hex}.db")
os.environ["DATABASE_URL"] = f"sqlite:///{test_db}"
os.environ["SEED_DEMO_ON_STARTUP"] = "false"

from fastapi.testclient import TestClient

from app.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
