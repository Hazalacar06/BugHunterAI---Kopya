
"""
BugHunter AI - Sağlayıcıdan bağımsız yapay zekâ entegrasyon altyapısı.

Bu modül:
- Gerçek AI sağlayıcıları için ortak bir altyapı sunar.
- Mock AI ile gerçek API kullanmadan test yapılmasını sağlar.
- Hassas bilgileri maskeleyerek güvenliği destekler.
- Kullanıcı tarafından gönderilen kaynak kodları çalıştırmaz.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


DEFAULT_SYSTEM_INSTRUCTION = (
    "Sen Python öğrencilerine yardımcı olan bir statik kod analizi "
    "asistanısın. Verilen analiz bulgularını anlaşılır Türkçe ile açıkla. "
    "Her bulgu için hatanın nedenini, olası etkilerini ve çözüm önerisini "
    "sun. Gönderilen kodu asla çalıştırma."
)

DEFAULT_TIMEOUT_SECONDS = 30
MAX_AI_CODE_CHARS = 12000


# Hassas bilgileri tespit etmek için kullanılan ifadeler.
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?P<prefix>\b(?:password|passwd|pwd|secret|api_?key|access_?token|"
    r"auth_?token|private_?key|sifre|parola|anahtar)[a-zA-Z0-9_]*\b"
    r"(?:\s*:\s*[^=\n]+)?\s*=\s*)"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)",
    re.IGNORECASE,
)

_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{10,}|"
    r"ghp_[A-Za-z0-9]{10,})\b"
)

_BEARER_TOKEN_RE = re.compile(
    r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{10,}"
)


# --------------------------------------------------
# HATA SINIFLARI
# --------------------------------------------------

class AIServiceError(Exception):
    """AI servis katmanındaki temel hata sınıfı."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 503,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class AIDisabledError(AIServiceError):
    """AI özelliği kapalı olduğunda kullanılır."""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            code="AI_DISABLED",
            message=message or (
                "Yapay zekâ açıklaması şu anda devre dışı."
            ),
            status_code=503,
        )


class AIProviderUnavailableError(AIServiceError):
    """Seçilen sağlayıcı kullanılamadığında kullanılır."""

    def __init__(self, message: str) -> None:
        super().__init__(
            code="AI_PROVIDER_UNAVAILABLE",
            message=message,
            status_code=503,
        )


class AIProviderError(AIServiceError):
    """Sağlayıcı çalışırken hata oluştuğunda kullanılır."""

    def __init__(
        self,
        message: str = "Yapay zekâ sağlayıcısından yanıt alınamadı.",
    ) -> None:
        super().__init__(
            code="AI_PROVIDER_ERROR",
            message=message,
            status_code=503,
        )


# --------------------------------------------------
# YAPILANDIRMA
# --------------------------------------------------

@dataclass(frozen=True)
class AIConfig:
    """AI servis ayarlarını tutar."""

    enabled: bool = False
    provider: str = "none"
    api_key: str = ""
    model: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS


def _parse_bool(value: Any) -> bool:
    """Farklı değerleri boolean türüne dönüştürür."""

    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        return value.strip().lower() in (
            "1", "true", "yes", "on", "evet"
        )

    return False


def load_ai_config(
    config: Mapping[str, Any] | None = None,
) -> AIConfig:
    """AI ayarlarını uygulama yapılandırmasından veya ortamdan alır."""

    source = config if config is not None else {}

    raw_enabled = source.get(
        "AI_ENABLED",
        os.environ.get("AI_ENABLED", "false"),
    )

    raw_provider = source.get(
        "AI_PROVIDER",
        os.environ.get("AI_PROVIDER", "none"),
    )

    raw_api_key = source.get(
        "AI_API_KEY",
        os.environ.get("AI_API_KEY", ""),
    )

    raw_model = source.get(
        "AI_MODEL",
        os.environ.get("AI_MODEL", ""),
    )

    raw_timeout = source.get(
        "AI_TIMEOUT_SECONDS",
        os.environ.get(
            "AI_TIMEOUT_SECONDS",
            str(DEFAULT_TIMEOUT_SECONDS),
        ),
    )

    try:
        timeout = max(1, int(raw_timeout))
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT_SECONDS

    provider = (
        str(raw_provider).strip().lower()
        if raw_provider is not None
        else "none"
    )

    if not provider:
        provider = "none"

    return AIConfig(
        enabled=_parse_bool(raw_enabled),
        provider=provider,
        api_key=str(raw_api_key).strip() if raw_api_key else "",
        model=str(raw_model).strip() if raw_model else "",
        timeout_seconds=timeout,
    )


# --------------------------------------------------
# GÜVENLİK VE VERİ MASKELEME
# --------------------------------------------------

def sanitize_source_code(source_code: str) -> tuple[str, int]:
    """Kaynak koddaki olası gizli bilgileri maskeler."""

    redacted_count = 0

    def mask_assignment(match: re.Match[str]) -> str:
        nonlocal redacted_count

        value = match.group("value")

        if value == "[REDACTED]" or not value.strip():
            return match.group(0)

        redacted_count += 1

        quote = match.group("quote")

        return (
            f"{match.group('prefix')}"
            f"{quote}[REDACTED]{quote}"
        )

    sanitized = _SENSITIVE_ASSIGNMENT_RE.sub(
        mask_assignment,
        source_code,
    )

    def mask_token(match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        return "[REDACTED]"

    sanitized = _KNOWN_TOKEN_RE.sub(
        mask_token,
        sanitized,
    )

    def mask_bearer(match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        return f"{match.group(1)}[REDACTED]"

    sanitized = _BEARER_TOKEN_RE.sub(
        mask_bearer,
        sanitized,
    )

    return sanitized, redacted_count


# --------------------------------------------------
# AI VERİSİ HAZIRLAMA
# --------------------------------------------------

def build_ai_payload(
    analysis: Mapping[str, Any],
) -> dict[str, Any]:
    """Analiz kaydını güvenli AI veri yapısına dönüştürür."""

    raw_code = str(analysis.get("source_code", ""))

    sanitized_code, redacted_count = sanitize_source_code(
        raw_code
    )

    truncated = len(sanitized_code) > MAX_AI_CODE_CHARS

    if truncated:
        sanitized_code = sanitized_code[:MAX_AI_CODE_CHARS]

    safe_findings = []

    for item in analysis.get("findings", []):
        safe_findings.append({
            "rule_id": item.get("rule_id"),
            "title": item.get("title"),
            "category": item.get("category"),
            "severity": item.get("severity"),
            "line": item.get("line"),
            "description": item.get("description"),
            "suggestion": item.get("suggestion"),
        })

    return {
        "system_instruction": DEFAULT_SYSTEM_INSTRUCTION,
        "language": "tr",
        "analysis_id": analysis.get("id"),
        "status": analysis.get("status"),
        "source_code": sanitized_code,
        "findings": safe_findings,
        "metadata": {
            "sanitized": redacted_count > 0,
            "redacted_count": redacted_count,
            "truncated": truncated,
        },
    }


# --------------------------------------------------
# ORTAK AI SAĞLAYICI ARAYÜZÜ
# --------------------------------------------------

class AIProvider(ABC):
    """Tüm AI sağlayıcılarının ortak temel sınıfı."""

    name: str = "base"

    @abstractmethod
    def explain(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Analiz bulgularını açıklayan yanıt üretir."""
        raise NotImplementedError


class DisabledAIProvider(AIProvider):
    """AI özelliği kapalıyken kullanılan sağlayıcı."""

    name = "disabled"

    def explain(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        raise AIDisabledError()


# --------------------------------------------------
# MOCK AI SAĞLAYICISI
# --------------------------------------------------

class MockAIProvider(AIProvider):
    """
    Gerçek API kullanmadan test açıklamaları üretir.
    """

    name = "mock"

    def explain(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:

        findings = payload.get("findings", [])
        explanations = []

        for finding in findings:
            explanations.append({
                "rule_id": finding.get("rule_id"),
                "title": finding.get("title"),
                "explanation": (
                    "Bu bulgu, kodun daha güvenilir ve "
                    "okunabilir olması için incelenmesi "
                    "gereken bir noktayı gösterir."
                ),
                "root_cause": finding.get("description", ""),
                "impact": (
                    "Kodun beklenen şekilde çalışmasını "
                    "etkileyebilir."
                ),
                "suggestion": finding.get("suggestion", ""),
                "fixed_code_example": "",
            })

        return {
            "summary": (
                f"Analizde {len(findings)} adet bulgu incelendi."
            ),
            "explanations": explanations,
            "educational_note": (
                "Bu açıklama Mock AI tarafından test amacıyla "
                "oluşturulmuştur. Gerçek bir yapay zekâ yanıtı değildir."
            ),
        }


# --------------------------------------------------
# SAĞLAYICI KAYIT SİSTEMİ
# --------------------------------------------------

_PROVIDER_REGISTRY: dict[str, type[AIProvider]] = {}


def register_provider(
    name: str,
    provider_cls: type[AIProvider],
) -> None:
    """Yeni AI sağlayıcısını kayıt eder."""

    normalized_name = name.strip().lower()

    if not normalized_name:
        raise ValueError("Sağlayıcı adı boş olamaz.")

    _PROVIDER_REGISTRY[normalized_name] = provider_cls


def get_registered_providers() -> list[str]:
    """Kayıtlı sağlayıcıların isimlerini döndürür."""

    return sorted(_PROVIDER_REGISTRY.keys())


# Mock sağlayıcısını uygulama açılırken kaydet.
register_provider("mock", MockAIProvider)


def get_ai_provider(
    config: Mapping[str, Any] | None = None,
) -> AIProvider:
    """Yapılandırmaya göre uygun sağlayıcıyı döndürür."""

    ai_config = load_ai_config(config)

    if not ai_config.enabled or ai_config.provider == "none":
        return DisabledAIProvider()

    provider_cls = _PROVIDER_REGISTRY.get(
        ai_config.provider
    )

    if provider_cls is None:
        raise AIProviderUnavailableError(
            f"'{ai_config.provider}' sağlayıcısı "
            "henüz yapılandırılmamış veya desteklenmiyor."
        )

    # Mock sağlayıcısı gerçek API anahtarı gerektirmez.
    if ai_config.provider == "mock":
        return MockAIProvider()

    if not ai_config.api_key:
        raise AIProviderUnavailableError(
            f"'{ai_config.provider}' sağlayıcısı için "
            "AI_API_KEY ortam değişkeni tanımlanmalıdır."
        )

    return provider_cls(ai_config)


# --------------------------------------------------
# ANALİZ AÇIKLAMA İŞLEMİ
# --------------------------------------------------

def explain_analysis(
    analysis: Mapping[str, Any],
    config: Mapping[str, Any] | None = None,
    provider: AIProvider | None = None,
) -> dict[str, Any]:
    """Analiz kaydını güvenli biçimde açıklatır."""

    active_provider = (
        provider
        if provider is not None
        else get_ai_provider(config)
    )

    if isinstance(active_provider, DisabledAIProvider):
        raise AIDisabledError()

    payload = build_ai_payload(analysis)

    try:
        result = active_provider.explain(payload)

    except AIServiceError:
        raise

    except Exception as exc:
        raise AIProviderError() from exc

    return {
        "analysis_id": analysis.get("id"),
        "provider": active_provider.name,
        "sanitized": payload["metadata"]["sanitized"],
        "redacted_count": payload["metadata"]["redacted_count"],
        "summary": result.get("summary", ""),
        "explanations": result.get("explanations", []),
        "educational_note": result.get("educational_note", ""),
    }
