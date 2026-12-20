"""BugHunter AI - SQLite veritabanı bağlantı yönetimi ve CRUD işlemleri."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, current_app, g

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BASE_DIR / "schema.sql"
DEFAULT_DB_PATH = BASE_DIR / "instance" / "bughunter.db"

VALID_STATUSES = ("pending", "clean", "issues_found", "syntax_error")


def _utc_now_iso() -> str:
    """UTC zamanını ISO-8601 metni olarak döndürür."""
    return datetime.now(timezone.utc).isoformat()


def _safe_casefold(value: str | None) -> str | None:
    """Türkçe/Unicode dahil büyük-küçük harf duyarsız karşılaştırma için yardımcı."""
    if value is None:
        return None
    # Python'da 'İ'.casefold() -> 'i\u0307' ürettiği için Türkçe 'İ' ve 'I' doğrudan 'i'ye normalize edilir.
    return value.replace("İ", "i").replace("I", "i").casefold()


def _escape_like_pattern(text: str) -> str:
    """LIKE sorgularındaki özel joker karakterleri (\\, %, _) güvenli şekilde kaçışlar."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def get_db() -> sqlite3.Connection:
    """Mevcut istek (request) için SQLite bağlantısını döndürür veya oluşturur."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE"])
        db_path.parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.create_function("py_lower", 1, _safe_casefold)
        g.db = conn

    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """İstek sonunda açık SQLite bağlantısını güvenli şekilde kapatır."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """schema.sql dosyasını çalıştırarak veritabanı tablolarını oluşturur."""
    db = get_db()
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    db.executescript(schema_sql)
    db.commit()


def init_app(app: Flask) -> None:
    """Veritabanı temizleme kancasını ve başlangıç şema kurulumunu Flask'a bağlar."""
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    """findings tablosu satırını sözlük formatına çevirir."""
    return {
        "id": row["id"],
        "rule_id": row["rule_id"],
        "title": row["title"],
        "category": row["category"],
        "severity": row["severity"],
        "line": row["line_number"],
        "description": row["message"],
        "suggestion": row["suggestion"],
    }


def _insert_findings(
    db: sqlite3.Connection,
    analysis_id: int,
    findings: list[dict[str, Any]],
) -> None:
    """Analiz bulgularını findings tablosuna parametrik olarak kaydeder."""
    if not findings:
        return

    db.executemany(
        """
        INSERT INTO findings (
            analysis_id, rule_id, category, severity,
            title, message, suggestion, line_number, column_number, code_snippet
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                analysis_id,
                item["rule_id"],
                item["category"],
                item["severity"],
                item["title"],
                item["description"],
                item["suggestion"],
                item.get("line"),
                item.get("column_number"),
                item.get("code_snippet", ""),
            )
            for item in findings
        ],
    )


def _row_to_analysis(
    row: sqlite3.Row,
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """analyses tablosu satırını API yanıt sözlüğüne çevirir."""
    return {
        "id": row["id"],
        "source_code": row["source_code"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "findings": findings if findings is not None else [],
    }


def _fetch_findings_for_analysis(db: sqlite3.Connection, analysis_id: int) -> list[dict[str, Any]]:
    """Belirli bir analize ait bulguları veritabanından getirir."""
    rows = db.execute(
        """
        SELECT id, rule_id, category, severity, title, message,
               suggestion, line_number, column_number, code_snippet
        FROM findings
        WHERE analysis_id = ?
        ORDER BY id ASC
        """,
        (analysis_id,),
    ).fetchall()
    return [_row_to_finding(row) for row in rows]


def create_analysis(
    source_code: str,
    status: str = "pending",
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Yeni bir analiz kaydı ve varsa bulgularını tek işlemde ekler."""
    db = get_db()
    now = _utc_now_iso()

    cursor = db.execute(
        """
        INSERT INTO analyses (source_code, status, created_at, updated_at)
        VALUES (?, ?, ?, ?)
        """,
        (source_code, status, now, now),
    )
    analysis_id = cursor.lastrowid
    assert analysis_id is not None

    if findings:
        _insert_findings(db, analysis_id, findings)

    db.commit()
    return get_analysis_by_id(analysis_id)  # type: ignore[return-value]


def list_analyses(
    query: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Analiz kayıtlarını parametrik filtrelerle (q, severity, category, status) listeler."""
    db = get_db()
    conditions: list[str] = []
    params: list[Any] = []

    if status:
        conditions.append("a.status = ?")
        params.append(status)

    finding_conditions: list[str] = []
    finding_params: list[Any] = []
    if severity:
        finding_conditions.append("f.severity = ?")
        finding_params.append(severity)
    if category:
        finding_conditions.append("f.category = ?")
        finding_params.append(category)

    if finding_conditions:
        where_findings = " AND ".join(finding_conditions)
        conditions.append(
            f"EXISTS (SELECT 1 FROM findings f WHERE f.analysis_id = a.id AND {where_findings})"
        )
        params.extend(finding_params)

    if query and query.strip():
        normalized_query = _safe_casefold(query.strip())
        assert normalized_query is not None
        pattern = f"%{_escape_like_pattern(normalized_query)}%"
        conditions.append(
            """
            (
                py_lower(a.source_code) LIKE ? ESCAPE '\\'
                OR EXISTS (
                    SELECT 1 FROM findings fq
                    WHERE fq.analysis_id = a.id
                      AND (
                          py_lower(fq.rule_id) LIKE ? ESCAPE '\\'
                          OR py_lower(fq.title) LIKE ? ESCAPE '\\'
                          OR py_lower(fq.message) LIKE ? ESCAPE '\\'
                          OR py_lower(fq.suggestion) LIKE ? ESCAPE '\\'
                          OR py_lower(fq.category) LIKE ? ESCAPE '\\'
                      )
                )
            )
            """
        )
        params.extend([pattern] * 6)

    sql = """
        SELECT a.id, a.source_code, a.status, a.created_at, a.updated_at
        FROM analyses a
    """
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY a.id DESC"

    rows = db.execute(sql, params).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        findings = _fetch_findings_for_analysis(db, row["id"])
        results.append(_row_to_analysis(row, findings))
    return results


def get_analysis_by_id(analysis_id: int) -> dict[str, Any] | None:
    """ID'ye göre tek bir analiz kaydını döndürür; yoksa None döner."""
    db = get_db()
    row = db.execute(
        """
        SELECT id, source_code, status, created_at, updated_at
        FROM analyses
        WHERE id = ?
        """,
        (analysis_id,),
    ).fetchone()

    if row is None:
        return None

    findings = _fetch_findings_for_analysis(db, analysis_id)
    return _row_to_analysis(row, findings)


def update_analysis(
    analysis_id: int,
    source_code: str | None = None,
    status: str | None = None,
    findings: list[dict[str, Any]] | None = None,
    replace_findings: bool = False,
) -> dict[str, Any] | None:
    """Mevcut analiz kaydını ve istenirse bulgularını günceller; kayıt yoksa None döner."""
    db = get_db()
    existing = db.execute(
        "SELECT id, source_code, status FROM analyses WHERE id = ?",
        (analysis_id,),
    ).fetchone()

    if existing is None:
        return None

    new_source_code = source_code if source_code is not None else existing["source_code"]
    new_status = status if status is not None else existing["status"]
    now = _utc_now_iso()

    db.execute(
        """
        UPDATE analyses
        SET source_code = ?, status = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_source_code, new_status, now, analysis_id),
    )

    if replace_findings:
        db.execute("DELETE FROM findings WHERE analysis_id = ?", (analysis_id,))
        if findings:
            _insert_findings(db, analysis_id, findings)

    db.commit()

    return get_analysis_by_id(analysis_id)


def delete_analysis(analysis_id: int) -> bool:
    """Analiz kaydını siler. Kayıt silindiyse True, bulunamadıysa False döner."""
    db = get_db()
    cursor = db.execute(
        "DELETE FROM analyses WHERE id = ?",
        (analysis_id,),
    )
    db.commit()
    return cursor.rowcount > 0
