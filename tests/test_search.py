"""BugHunter AI - Aşama 3 arama, filtreleme ve regresyon testleri."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture()
def seeded_client(client):
    """Farklı durum, kategori ve önem derecelerine sahip örnek kayıtlar ekler."""
    samples = [
        # 1: clean
        "def selamla(isim):\n    return f'Merhaba {isim}'\nprint(selamla('Dünya'))\n",
        # 2: syntax_error (SYN001 - syntax / critical)
        "def bozuk_fonksiyon(:\n    return 1\n",
        # 3: issues_found (SEC001 - dangerous_eval / critical, UNU002 - unused_import / low)
        "import os\nsonuc = eval('2 + 2')\nprint(sonuc)\n",
        # 4: issues_found (SEC003 - hardcoded_secret / high)
        "api_key = 'gizli-anahtar-12345'\nprint(len(api_key))\n",
        # 5: issues_found (EXC001 - empty_except / medium, EXC002 - broad_except / medium)
        "try:\n    print('işlem')\nexcept Exception:\n    pass\n",
    ]
    ids = []
    for code in samples:
        resp = client.post("/api/v1/analyses", json={"source_code": code})
        assert resp.status_code == 201
        ids.append(resp.get_json()["id"])
    return client, ids


def test_list_without_filters_returns_all_records(seeded_client):
    client, ids = seeded_client
    resp = client.get("/api/v1/analyses")
    assert resp.status_code == 200
    items = resp.get_json()
    assert len(items) == len(ids)
    assert [item["id"] for item in items] == list(reversed(ids))


def test_text_search_matches_source_code_and_findings(seeded_client):
    client, ids = seeded_client

    by_code = client.get("/api/v1/analyses?q=selamla")
    assert by_code.status_code == 200
    assert [item["id"] for item in by_code.get_json()] == [ids[0]]

    by_rule = client.get("/api/v1/analyses?q=SEC001")
    assert by_rule.status_code == 200
    assert [item["id"] for item in by_rule.get_json()] == [ids[2]]

    by_message = client.get("/api/v1/analyses?q=sözdizimi")
    assert by_message.status_code == 200
    assert [item["id"] for item in by_message.get_json()] == [ids[1]]


def test_search_is_case_insensitive_including_turkish(seeded_client):
    client, ids = seeded_client

    upper = client.get("/api/v1/analyses?q=EVAL")
    lower = client.get("/api/v1/analyses?q=eval")
    assert upper.status_code == 200
    assert [item["id"] for item in upper.get_json()] == [ids[2]]
    assert upper.get_json() == lower.get_json()

    turkish_upper = client.get("/api/v1/analyses?q=SÖZDİZİMİ")
    turkish_lower = client.get("/api/v1/analyses?q=sözdizimi")
    assert turkish_upper.status_code == 200
    assert [item["id"] for item in turkish_upper.get_json()] == [ids[1]]
    assert turkish_upper.get_json() == turkish_lower.get_json()


def test_filter_by_severity(seeded_client):
    client, ids = seeded_client

    critical = client.get("/api/v1/analyses?severity=critical")
    assert critical.status_code == 200
    assert [item["id"] for item in critical.get_json()] == [ids[2], ids[1]]

    high = client.get("/api/v1/analyses?severity=high")
    assert high.status_code == 200
    assert [item["id"] for item in high.get_json()] == [ids[3]]

    medium = client.get("/api/v1/analyses?severity=medium")
    assert medium.status_code == 200
    assert [item["id"] for item in medium.get_json()] == [ids[4]]

    low = client.get("/api/v1/analyses?severity=low")
    assert low.status_code == 200
    assert [item["id"] for item in low.get_json()] == [ids[2]]


def test_filter_by_category(seeded_client):
    client, ids = seeded_client

    resp = client.get("/api/v1/analyses?category=dangerous_eval")
    assert resp.status_code == 200
    assert [item["id"] for item in resp.get_json()] == [ids[2]]

    resp_secret = client.get("/api/v1/analyses?category=hardcoded_secret")
    assert resp_secret.status_code == 200
    assert [item["id"] for item in resp_secret.get_json()] == [ids[3]]


def test_filter_by_status(seeded_client):
    client, ids = seeded_client

    clean = client.get("/api/v1/analyses?status=clean")
    assert clean.status_code == 200
    assert [item["id"] for item in clean.get_json()] == [ids[0]]

    syntax_err = client.get("/api/v1/analyses?status=syntax_error")
    assert syntax_err.status_code == 200
    assert [item["id"] for item in syntax_err.get_json()] == [ids[1]]

    issues = client.get("/api/v1/analyses?status=issues_found")
    assert issues.status_code == 200
    assert [item["id"] for item in issues.get_json()] == [ids[4], ids[3], ids[2]]


def test_combined_filters_apply_together_and_same_finding(seeded_client):
    client, ids = seeded_client

    combined = client.get(
        "/api/v1/analyses?q=eval&severity=critical&category=dangerous_eval&status=issues_found"
    )
    assert combined.status_code == 200
    assert [item["id"] for item in combined.get_json()] == [ids[2]]

    # ids[2] kaydında critical (SEC001) ve low (UNU002) var; aynı bulguda critical + unused_import yok.
    mismatched_pair = client.get(
        "/api/v1/analyses?severity=critical&category=unused_import"
    )
    assert mismatched_pair.status_code == 200
    assert mismatched_pair.get_json() == []


def test_unmatched_search_returns_empty_list(seeded_client):
    client, _ = seeded_client
    resp = client.get("/api/v1/analyses?q=kesinlikle_eslesmeyen_ifade_xyz999")
    assert resp.status_code == 200
    assert resp.get_json() == []


def test_sql_injection_and_like_wildcards_are_handled_safely(seeded_client):
    client, ids = seeded_client

    injection = client.get("/api/v1/analyses", query_string={"q": "' OR '1'='1"})
    assert injection.status_code == 200
    assert injection.get_json() == []

    # Joker karakter '%' tüm kayıtları getirmemeli.
    wildcard = client.get("/api/v1/analyses", query_string={"q": "%"})
    assert wildcard.status_code == 200
    assert wildcard.get_json() == []

    # Veritabanının hâlâ sağlam olduğunu doğrula.
    all_records = client.get("/api/v1/analyses")
    assert all_records.status_code == 200
    assert len(all_records.get_json()) == len(ids)


def test_invalid_filter_values_return_400(seeded_client):
    client, _ = seeded_client

    for query_string in [
        {"severity": "ultra_kritik"},
        {"category": "olmayan_kategori"},
        {"status": "bilinmeyen_durum"},
    ]:
        resp = client.get("/api/v1/analyses", query_string=query_string)
        assert resp.status_code == 400
        assert resp.get_json()["error"]["code"] == "VALIDATION_ERROR"


def test_search_endpoint_matches_list_endpoint(seeded_client):
    client, ids = seeded_client
    params = {"q": "api_key", "severity": "high", "category": "hardcoded_secret"}

    list_resp = client.get("/api/v1/analyses", query_string=params)
    search_resp = client.get("/api/v1/analyses/search", query_string=params)

    assert list_resp.status_code == 200
    assert search_resp.status_code == 200
    assert search_resp.get_json() == list_resp.get_json()
    assert [item["id"] for item in search_resp.get_json()] == [ids[3]]


def test_search_tests_use_isolated_database(app):
    db_path = Path(app.config["DATABASE"])
    real_db_path = Path(__file__).resolve().parent.parent / "instance" / "bughunter.db"
    assert db_path.resolve() != real_db_path.resolve()
    assert db_path.name == "test_bughunter.db"
