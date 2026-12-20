"""BugHunter AI - Aşama 2 statik analiz motoru ve entegrasyon testleri."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import analyzer

REQUIRED_FINDING_KEYS = {
    "rule_id",
    "title",
    "category",
    "severity",
    "line",
    "description",
    "suggestion",
}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}


def _rule_ids(findings: list[dict]) -> set[str]:
    return {item["rule_id"] for item in findings}


def _assert_valid_findings(findings: list[dict]) -> None:
    for item in findings:
        assert REQUIRED_FINDING_KEYS.issubset(item.keys())
        assert item["severity"] in ALLOWED_SEVERITIES
        assert item["title"]
        assert item["description"]
        assert item["suggestion"]


def test_clean_code_returns_no_findings():
    code = (
        "def topla(a: int, b: int) -> int:\n"
        "    return a + b\n"
        "\n"
        "print(topla(2, 3))\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "clean"
    assert findings == []


def test_syntax_error_is_caught_safely():
    status, findings = analyzer.analyze_code("def bozuk(:\n    return 1\n")
    assert status == "syntax_error"
    assert len(findings) == 1
    _assert_valid_findings(findings)
    assert findings[0]["rule_id"] == "SYN001"
    assert findings[0]["category"] == "syntax"
    assert findings[0]["severity"] == "critical"
    assert findings[0]["line"] == 1


def test_undefined_variable_and_function_detected():
    code = (
        "def hesapla(x):\n"
        "    sonuc = bilinmeyen_fonksiyon(x + tanimsiz_degisken)\n"
        "    return sonuc\n"
        "\n"
        "print(hesapla(5))\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    ids = _rule_ids(findings)
    assert "UND001" in ids
    assert "UND002" in ids


def test_unused_variable_detected_and_underscore_ignored():
    code = (
        "def ornek():\n"
        "    kullanilmayan = 42\n"
        "    _bilincli_bos = 99\n"
        "    aktif = 10\n"
        "    return aktif\n"
        "\n"
        "print(ornek())\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    unused_findings = [f for f in findings if f["rule_id"] == "UNU001"]
    assert len(unused_findings) == 1
    assert "kullanilmayan" in unused_findings[0]["description"]


def test_empty_and_broad_except_detected():
    code = (
        "try:\n"
        "    print(int('10'))\n"
        "except Exception:\n"
        "    pass\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    ids = _rule_ids(findings)
    assert "EXC001" in ids
    assert "EXC002" in ids


def test_dangerous_eval_and_exec_detected_without_execution(tmp_path: Path):
    marker = tmp_path / "pwned.txt"
    marker_posix = marker.as_posix()
    code = (
        f"eval(\"open('{marker_posix}', 'w').write('x')\")\n"
        f"exec(\"open('{marker_posix}', 'w').write('y')\")\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    assert not marker.exists()
    ids = _rule_ids(findings)
    assert "SEC001" in ids
    assert "SEC002" in ids


def test_hardcoded_secret_detected_and_env_ignored():
    code = (
        "import os\n"
        "api_key = 'sk-live-1234567890abcdef'\n"
        "db_password = os.environ.get('DB_PASSWORD')\n"
        "print(len(api_key), db_password)\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    secret_findings = [f for f in findings if f["rule_id"] == "SEC003"]
    assert len(secret_findings) == 1
    assert "api_key" in secret_findings[0]["description"]


def test_unused_import_detected_and_used_import_ignored():
    code = (
        "import os\n"
        "from math import sqrt\n"
        "print(sqrt(16))\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    import_findings = [f for f in findings if f["rule_id"] == "UNU002"]
    assert len(import_findings) == 1
    assert "os" in import_findings[0]["description"]


def test_unreachable_code_detected():
    code = (
        "def selamla():\n"
        "    return 'merhaba'\n"
        "    print('buna ulasilamaz')\n"
        "\n"
        "print(selamla())\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    unreachable = [f for f in findings if f["rule_id"] == "FLW001"]
    assert len(unreachable) == 1
    assert unreachable[0]["line"] == 3


def test_suspicious_comparisons_detected():
    code = (
        "def kontrol(x, y):\n"
        "    if x == None:\n"
        "        return 1\n"
        "    if y is 'test':\n"
        "        return 2\n"
        "    if x == x:\n"
        "        return 3\n"
        "    return 0\n"
        "\n"
        "print(kontrol(None, 'test'))\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    cmp_findings = [f for f in findings if f["rule_id"] == "CMP001"]
    assert len(cmp_findings) == 3


def test_long_function_and_quality_rules_detected():
    body = "\n".join(f"    toplam += {i}" for i in range(42))
    long_line = "metin = '" + ("a" * 130) + "'"
    code = (
        "def cok_uzun(a, b, c, d, e, f, items=[]):\n"
        "    toplam = a + b + c + d + e + f + len(items)\n"
        f"{body}\n"
        "    return toplam\n"
        "\n"
        f"{long_line}\n"
        "print(cok_uzun(1, 2, 3, 4, 5, 6), metin)\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "issues_found"
    _assert_valid_findings(findings)
    ids = _rule_ids(findings)
    assert "QUA001" in ids
    assert "QUA002" in ids
    assert "QUA003" in ids
    assert "QUA004" in ids


def test_false_positive_reductions():
    code = (
        "from math import *\n"
        "class Model:\n"
        "    def eval(self):\n"
        "        return [i * 2 for i in range(3)]\n"
        "\n"
        "m = Model()\n"
        "print(m.eval())\n"
    )
    status, findings = analyzer.analyze_code(code)
    assert status == "clean"
    assert findings == []


def test_rules_endpoint_returns_at_least_14_rules(client):
    response = client.get("/api/v1/rules")
    assert response.status_code == 200
    rules = response.get_json()
    assert isinstance(rules, list)
    assert len(rules) >= 14
    for rule in rules:
        assert rule["rule_id"]
        assert rule["title"]
        assert rule["category"]
        assert rule["severity"] in ALLOWED_SEVERITIES
        assert rule["description"]
        assert rule["suggestion"]


def test_api_persists_findings_in_sqlite_and_reanalyzes_on_put(client, app):
    bad_code = "import os\nx = eval('1 + 1')\nprint(x)\n"
    post_resp = client.post("/api/v1/analyses", json={"source_code": bad_code})
    assert post_resp.status_code == 201
    created = post_resp.get_json()
    assert created["status"] == "issues_found"
    _assert_valid_findings(created["findings"])
    assert {"SEC001", "UNU002"}.issubset(_rule_ids(created["findings"]))

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE analysis_id = ?",
            (created["id"],),
        ).fetchone()[0]
    assert count == len(created["findings"])

    put_resp = client.put(
        f"/api/v1/analyses/{created['id']}",
        json={"source_code": "print('temiz kod')\n"},
    )
    assert put_resp.status_code == 200
    updated = put_resp.get_json()
    assert updated["status"] == "clean"
    assert updated["findings"] == []

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        count_after = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE analysis_id = ?",
            (created["id"],),
        ).fetchone()[0]
    assert count_after == 0
