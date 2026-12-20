
"""BugHunter AI - Flask REST API giriş noktası."""

from __future__ import annotations

import os
from typing import Any

from flask import Flask, Response, jsonify, request, render_template
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType

import analyzer
import db
import ai_service


APP_NAME = "BugHunter AI"
APP_VERSION = "0.3.0"
DEFAULT_MAX_CODE_BYTES = 100 * 1024

VALID_CATEGORIES = tuple(
    sorted({rule["category"] for rule in analyzer.get_rules()})
)


def _error_response(
    code: str,
    message: str,
    status_code: int
) -> tuple[Response, int]:
    """Standart JSON hata yanıtı üretir."""
    return jsonify({"error": {"code": code, "message": message}}), status_code


def _parse_json_object() -> tuple[
    dict[str, Any] | None,
    tuple[Response, int] | None
]:
    """İstek gövdesini JSON nesnesi olarak doğrular."""
    if not request.is_json:
        return None, _error_response(
            "INVALID_JSON",
            "İstek Content-Type başlığı application/json olmalıdır.",
            400,
        )

    try:
        payload = request.get_json(silent=False)
    except (BadRequest, UnsupportedMediaType):
        return None, _error_response(
            "INVALID_JSON",
            "İstek gövdesi geçerli bir JSON formatında değil.",
            400,
        )

    if not isinstance(payload, dict):
        return None, _error_response(
            "INVALID_JSON",
            "JSON gövdesi bir nesne olmalıdır.",
            400,
        )

    return payload, None


def _validate_source_code(
    value: Any,
    max_bytes: int
) -> tuple[str | None, str | None]:
    """source_code alanını doğrular."""
    if not isinstance(value, str):
        return None, "source_code alanı metin olmalıdır."

    if not value.strip():
        return None, "source_code alanı boş olamaz."

    if len(value.encode("utf-8")) > max_bytes:
        return None, f"source_code boyutu en fazla {max_bytes} bayt olabilir."

    return value, None


def _parse_filter_params() -> tuple[
    dict[str, str | None] | None,
    tuple[Response, int] | None
]:
    """Listeleme ve arama parametrelerini doğrular."""
    raw_query = request.args.get("q")
    raw_severity = request.args.get("severity")
    raw_category = request.args.get("category")
    raw_status = request.args.get("status")

    query = raw_query.strip() if raw_query and raw_query.strip() else None

    severity = (
        raw_severity.strip().lower()
        if raw_severity and raw_severity.strip()
        else None
    )

    category = (
        raw_category.strip().lower()
        if raw_category and raw_category.strip()
        else None
    )

    status = (
        raw_status.strip().lower()
        if raw_status and raw_status.strip()
        else None
    )

    if severity is not None and severity not in analyzer.VALID_SEVERITIES:
        allowed = ", ".join(analyzer.VALID_SEVERITIES)
        return None, _error_response(
            "VALIDATION_ERROR",
            f"severity filtresi şu değerlerden biri olmalıdır: {allowed}.",
            400,
        )

    if category is not None and category not in VALID_CATEGORIES:
        allowed = ", ".join(VALID_CATEGORIES)
        return None, _error_response(
            "VALIDATION_ERROR",
            f"category filtresi şu değerlerden biri olmalıdır: {allowed}.",
            400,
        )

    if status is not None and status not in db.VALID_STATUSES:
        allowed = ", ".join(db.VALID_STATUSES)
        return None, _error_response(
            "VALIDATION_ERROR",
            f"status filtresi şu değerlerden biri olmalıdır: {allowed}.",
            400,
        )

    return {
        "query": query,
        "severity": severity,
        "category": category,
        "status": status,
    }, None


def _handle_list_analyses() -> tuple[Response, int]:
    """Analiz kayıtlarını filtreleyerek listeler."""
    filters, error = _parse_filter_params()

    if error is not None:
        return error

    assert filters is not None

    records = db.list_analyses(
        query=filters["query"],
        severity=filters["severity"],
        category=filters["category"],
        status=filters["status"],
    )

    return jsonify(records), 200


def _register_error_handlers(app: Flask) -> None:
    """HTTP hata yanıtlarını JSON formatında düzenler."""

    @app.errorhandler(400)
    def handle_bad_request(error: HTTPException) -> tuple[Response, int]:
        return _error_response("BAD_REQUEST", "Geçersiz istek.", 400)

    @app.errorhandler(404)
    def handle_not_found(error: HTTPException) -> tuple[Response, int]:
        return _error_response("NOT_FOUND", "İstenen kaynak bulunamadı.", 404)

    @app.errorhandler(405)
    def handle_method_not_allowed(error: HTTPException) -> tuple[Response, int]:
        return _error_response(
            "METHOD_NOT_ALLOWED",
            "Bu endpoint için kullanılan HTTP metodu desteklenmiyor.",
            405,
        )

    @app.errorhandler(413)
    def handle_payload_too_large(error: HTTPException) -> tuple[Response, int]:
        return _error_response(
            "PAYLOAD_TOO_LARGE",
            "Gönderilen veri izin verilen boyut sınırını aşıyor.",
            413,
        )

    @app.errorhandler(500)
    def handle_internal_error(error: Exception) -> tuple[Response, int]:
        return _error_response(
            "INTERNAL_ERROR",
            "Sunucu tarafında beklenmeyen bir hata oluştu.",
            500,
        )


def _register_routes(app: Flask) -> None:
    """API endpointlerini kaydeder."""

    @app.get("/dashboard")
    def dashboard() -> str:
        """Kullanıcı arayüzünü gösterir."""
        return render_template("index.html")

    @app.get("/")
    def index() -> tuple[Response, int]:
        """API bilgilerini ve endpoint listesini döndürür."""
        return (
            jsonify(
                {
                    "name": APP_NAME,
                    "version": APP_VERSION,
                    "description": (
                        "Python kaynak kodlarını çalıştırmadan AST ile "
                        "statik analiz eden, arama/filtreleme ve "
                        "sağlayıcıdan bağımsız AI altyapısı sunan REST API."
                    ),
                    "endpoints": [
                        {
                            "method": "GET",
                            "path": "/",
                            "description": "API bilgisi ve endpoint listesi",
                        },
                        {
                            "method": "GET",
                            "path": "/api/v1/rules",
                            "description": "Statik analiz kurallarını listele",
                        },
                        {
                            "method": "POST",
                            "path": "/api/v1/analyses",
                            "description": "Python kodunu analiz et ve kaydet",
                        },
                        {
                            "method": "GET",
                            "path": "/api/v1/analyses",
                            "description": "Analiz kayıtlarını listele",
                        },
                        {
                            "method": "GET",
                            "path": "/api/v1/analyses/search",
                            "description": "Analizlerde arama ve filtreleme yap",
                        },
                        {
                            "method": "GET",
                            "path": "/api/v1/analyses/<id>",
                            "description": "Tek analiz kaydını getir",
                        },
                        {
                            "method": "PUT",
                            "path": "/api/v1/analyses/<id>",
                            "description": "Analiz kaydını güncelle",
                        },
                        {
                            "method": "DELETE",
                            "path": "/api/v1/analyses/<id>",
                            "description": "Analiz kaydını sil",
                        },
                        {
                            "method": "POST",
                            "path": "/api/v1/analyses/<id>/explain",
                            "description": "AI destekli Türkçe açıklama üret",
                        },
                    ],
                }
            ),
            200,
        )

    @app.get("/api/v1/rules")
    def list_rules_endpoint() -> tuple[Response, int]:
        """Statik analiz kurallarını döndürür."""
        return jsonify(analyzer.get_rules()), 200

    @app.post("/api/v1/analyses")
    def create_analysis_endpoint() -> tuple[Response, int]:
        """Kodu çalıştırmadan analiz eder ve kaydeder."""
        payload, error = _parse_json_object()

        if error is not None:
            return error

        assert payload is not None

        if "source_code" not in payload:
            return _error_response(
                "VALIDATION_ERROR",
                "source_code alanı zorunludur.",
                400,
            )

        max_bytes = app.config["MAX_CODE_BYTES"]

        source_code, validation_error = _validate_source_code(
            payload["source_code"],
            max_bytes,
        )

        if validation_error is not None:
            return _error_response(
                "VALIDATION_ERROR",
                validation_error,
                400,
            )

        assert source_code is not None

        analysis_status, findings = analyzer.analyze_code(source_code)

        record = db.create_analysis(
            source_code=source_code,
            status=analysis_status,
            findings=findings,
        )

        response = jsonify(record)
        response.headers["Location"] = (
            f"/api/v1/analyses/{record['id']}"
        )

        return response, 201

    @app.get("/api/v1/analyses")
    def list_analyses_endpoint() -> tuple[Response, int]:
        """Analiz kayıtlarını listeler."""
        return _handle_list_analyses()

    @app.get("/api/v1/analyses/search")
    def search_analyses_endpoint() -> tuple[Response, int]:
        """Analiz kayıtlarında arama yapar."""
        return _handle_list_analyses()

    @app.get("/api/v1/analyses/<int:analysis_id>")
    def get_analysis_endpoint(
        analysis_id: int
    ) -> tuple[Response, int]:
        """Tek bir analiz kaydını getirir."""
        record = db.get_analysis_by_id(analysis_id)

        if record is None:
            return _error_response(
                "NOT_FOUND",
                f"ID={analysis_id} olan analiz kaydı bulunamadı.",
                404,
            )

        return jsonify(record), 200

    @app.put("/api/v1/analyses/<int:analysis_id>")
    def update_analysis_endpoint(
        analysis_id: int
    ) -> tuple[Response, int]:
        """Analiz kaydını günceller."""
        payload, error = _parse_json_object()

        if error is not None:
            return error

        assert payload is not None

        if "source_code" not in payload and "status" not in payload:
            return _error_response(
                "VALIDATION_ERROR",
                "Güncelleme için en az source_code veya status gönderilmelidir.",
                400,
            )

        new_source_code: str | None = None

        if "source_code" in payload:
            max_bytes = app.config["MAX_CODE_BYTES"]

            new_source_code, validation_error = _validate_source_code(
                payload["source_code"],
                max_bytes,
            )

            if validation_error is not None:
                return _error_response(
                    "VALIDATION_ERROR",
                    validation_error,
                    400,
                )

        new_status: str | None = None

        if "status" in payload:
            raw_status = payload["status"]

            if (
                not isinstance(raw_status, str)
                or raw_status not in db.VALID_STATUSES
            ):
                allowed = ", ".join(db.VALID_STATUSES)
                return _error_response(
                    "VALIDATION_ERROR",
                    f"status alanı şu değerlerden biri olmalıdır: {allowed}.",
                    400,
                )

            new_status = raw_status

        analyzed_findings: list[dict[str, Any]] | None = None
        replace_findings = False

        if new_source_code is not None:
            computed_status, analyzed_findings = analyzer.analyze_code(
                new_source_code
            )

            replace_findings = True

            if new_status is None:
                new_status = computed_status

        updated = db.update_analysis(
            analysis_id=analysis_id,
            source_code=new_source_code,
            status=new_status,
            findings=analyzed_findings,
            replace_findings=replace_findings,
        )

        if updated is None:
            return _error_response(
                "NOT_FOUND",
                f"ID={analysis_id} olan analiz kaydı bulunamadı.",
                404,
            )

        return jsonify(updated), 200

    @app.delete("/api/v1/analyses/<int:analysis_id>")
    def delete_analysis_endpoint(
        analysis_id: int
    ) -> tuple[str, int] | tuple[Response, int]:
        """Analiz kaydını siler."""
        deleted = db.delete_analysis(analysis_id)

        if not deleted:
            return _error_response(
                "NOT_FOUND",
                f"ID={analysis_id} olan analiz kaydı bulunamadı.",
                404,
            )

        return "", 204

    @app.post("/api/v1/analyses/<int:analysis_id>/explain")
    def explain_analysis_endpoint(
        analysis_id: int
    ) -> tuple[Response, int]:
        """Analiz bulgularına AI açıklaması üretir."""
        record = db.get_analysis_by_id(analysis_id)

        if record is None:
            return _error_response(
                "NOT_FOUND",
                f"ID={analysis_id} olan analiz kaydı bulunamadı.",
                404,
            )

        provider = app.config.get("AI_PROVIDER_INSTANCE")

        try:
            explanation = ai_service.explain_analysis(
                analysis=record,
                config=app.config,
                provider=provider,
            )
        except ai_service.AIServiceError as exc:
            return _error_response(
                exc.code,
                exc.message,
                exc.status_code,
            )

        return jsonify(explanation), 200


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Flask uygulamasını oluşturan fabrika fonksiyonu."""
    app = Flask(__name__)

    default_db = os.environ.get(
        "DATABASE_PATH",
        str(db.DEFAULT_DB_PATH),
    )

    max_code_bytes = int(
        os.environ.get(
            "MAX_CODE_LENGTH_BYTES",
            DEFAULT_MAX_CODE_BYTES,
        )
    )

    app.config.from_mapping(
        DATABASE=default_db,
        MAX_CODE_BYTES=max_code_bytes,
        MAX_CONTENT_LENGTH=max_code_bytes * 2,
        AI_ENABLED=True,
        AI_PROVIDER="mock",
    )

    app.json.ensure_ascii = False

    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    _register_error_handlers(app)
    _register_routes(app)

    return app


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    app = create_app()
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=debug_mode,
    )
