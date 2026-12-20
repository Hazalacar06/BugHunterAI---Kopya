"""BugHunter AI - Aşama 1 REST API ve SQLite testleri."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path


def test_index_returns_api_info_and_endpoints(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.get_json()

    assert data["name"] == "BugHunter AI"
    assert isinstance(data["endpoints"], list)
    paths = {(item["method"], item["path"]) for item in data["endpoints"]}
    assert ("GET", "/") in paths
    assert ("POST", "/api/v1/analyses") in paths
    assert ("GET", "/api/v1/analyses") in paths
    assert ("GET", "/api/v1/analyses/<id>") in paths
    assert ("PUT", "/api/v1/analyses/<id>") in paths
    assert ("DELETE", "/api/v1/analyses/<id>") in paths


def test_create_analysis_returns_201_and_required_fields(client):
    payload = {"source_code": "print('Merhaba BugHunter')\n"}
    response = client.post("/api/v1/analyses", json=payload)

    assert response.status_code == 201
    assert response.headers["Location"] == "/api/v1/analyses/1"

    data = response.get_json()
    assert data["id"] == 1
    assert data["source_code"] == payload["source_code"]
    assert data["status"] == "clean"
    assert data["findings"] == []
    assert data["created_at"]
    assert data["updated_at"]


def test_create_analysis_does_not_execute_user_code(client, tmp_path: Path):
    marker_file = tmp_path / "should_not_exist.txt"
    dangerous_code = (
        f"with open(r'{marker_file}', 'w') as f:\n"
        "    f.write('executed')\n"
    )
    response = client.post("/api/v1/analyses", json={"source_code": dangerous_code})

    assert response.status_code == 201
    assert not marker_file.exists()


def test_list_and_get_analyses(client):
    assert client.get("/api/v1/analyses").get_json() == []

    first = client.post("/api/v1/analyses", json={"source_code": "x = 1"}).get_json()
    second = client.post("/api/v1/analyses", json={"source_code": "y = 2"}).get_json()

    list_response = client.get("/api/v1/analyses")
    assert list_response.status_code == 200
    items = list_response.get_json()
    assert len(items) == 2
    assert [item["id"] for item in items] == [second["id"], first["id"]]

    get_response = client.get(f"/api/v1/analyses/{first['id']}")
    assert get_response.status_code == 200
    assert get_response.get_json()["source_code"] == "x = 1"


def test_update_analysis_updates_fields_and_timestamp(client):
    created = client.post("/api/v1/analyses", json={"source_code": "a = 1"}).get_json()

    update_response = client.put(
        f"/api/v1/analyses/{created['id']}",
        json={"source_code": "a = 2\nprint(a)", "status": "clean"},
    )
    assert update_response.status_code == 200
    updated = update_response.get_json()
    assert updated["id"] == created["id"]
    assert updated["source_code"] == "a = 2\nprint(a)"
    assert updated["status"] == "clean"
    assert updated["updated_at"] >= created["updated_at"]
    assert updated["created_at"] == created["created_at"]


def test_delete_analysis_returns_204_and_removes_record(client):
    created = client.post("/api/v1/analyses", json={"source_code": "pass"}).get_json()

    delete_response = client.delete(f"/api/v1/analyses/{created['id']}")
    assert delete_response.status_code == 204
    assert delete_response.data == b""

    get_after_delete = client.get(f"/api/v1/analyses/{created['id']}")
    assert get_after_delete.status_code == 404
    assert get_after_delete.get_json()["error"]["code"] == "NOT_FOUND"


def test_delete_cascades_findings_in_sqlite(client, app):
    created = client.post("/api/v1/analyses", json={"source_code": "x = 1 / 0"}).get_json()
    initial_count = len(created["findings"])

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(
            """
            INSERT INTO findings (
                analysis_id, rule_id, category, severity,
                title, message, suggestion, line_number, column_number, code_snippet
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created["id"],
                "BUG001",
                "bug",
                "high",
                "Sıfıra bölme",
                "0'a bölme tespit edildi.",
                "Bölen değeri kontrol edin.",
                1,
                4,
                "x = 1 / 0",
            ),
        )
        conn.commit()

    get_response = client.get(f"/api/v1/analyses/{created['id']}")
    assert len(get_response.get_json()["findings"]) == initial_count + 1

    assert client.delete(f"/api/v1/analyses/{created['id']}").status_code == 204

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        remaining = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    assert remaining == 0


def test_validation_rejects_empty_or_missing_source_code(client):
    for bad_payload in [{}, {"source_code": ""}, {"source_code": "   \n\t  "}, {"source_code": 123}]:
        response = client.post("/api/v1/analyses", json=bad_payload)
        assert response.status_code == 400
        assert response.get_json()["error"]["code"] == "VALIDATION_ERROR"


def test_validation_rejects_oversized_source_code(client):
    response = client.post("/api/v1/analyses", json={"source_code": "a = 1\n" * 300})
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "VALIDATION_ERROR"


def test_invalid_json_returns_400(client):
    malformed = client.post(
        "/api/v1/analyses",
        data="{bozuk json",
        content_type="application/json",
    )
    assert malformed.status_code == 400
    assert malformed.get_json()["error"]["code"] == "INVALID_JSON"

    wrong_content_type = client.post(
        "/api/v1/analyses",
        data=json.dumps({"source_code": "x = 1"}),
        content_type="text/plain",
    )
    assert wrong_content_type.status_code == 400
    assert wrong_content_type.get_json()["error"]["code"] == "INVALID_JSON"

    non_object = client.post(
        "/api/v1/analyses",
        data=json.dumps(["x = 1"]),
        content_type="application/json",
    )
    assert non_object.status_code == 400
    assert non_object.get_json()["error"]["code"] == "INVALID_JSON"


def test_update_validation_errors(client):
    created = client.post("/api/v1/analyses", json={"source_code": "x = 1"}).get_json()

    empty_body = client.put(f"/api/v1/analyses/{created['id']}", json={})
    assert empty_body.status_code == 400

    empty_code = client.put(f"/api/v1/analyses/{created['id']}", json={"source_code": "   "})
    assert empty_code.status_code == 400

    bad_status = client.put(f"/api/v1/analyses/{created['id']}", json={"status": "gecersiz"})
    assert bad_status.status_code == 400


def test_missing_analysis_id_returns_404(client):
    assert client.get("/api/v1/analyses/9999").status_code == 404
    assert client.put("/api/v1/analyses/9999", json={"source_code": "x = 1"}).status_code == 404
    assert client.delete("/api/v1/analyses/9999").status_code == 404
    assert client.get("/api/v1/analyses/abc").status_code == 404


def test_test_database_is_separate_from_real_database(app):
    db_path = Path(app.config["DATABASE"])
    real_db_path = Path(__file__).resolve().parent.parent / "instance" / "bughunter.db"
    assert db_path.resolve() != real_db_path.resolve()
    assert db_path.name == "test_bughunter.db"
