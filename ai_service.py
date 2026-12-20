"""BugHunter AI - Sağlayıcıdan bağımsız yapay zekâ entegrasyon altyapısı (Aşama 4).

ÖNEMLİ:
- Bu modül şimdilik hiçbir harici AI servisine (Gemini, OpenAI vb.) gerçek istek göndermez.
- API anahtarları kaynak kodda tutulmaz; yalnızca ortam değişkenlerinden okunur.
- Kullanıcı kaynak kodları hiçbir şekilde çalıştırılmaz.
- AI servisine gönderilecek veri öncesinde olası şifre ve API anahtarları maskelenir.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

# Gelecekte gerçek sağlayıcı eklendiğinde kullanılacak öğretici Türkçe sistem talimatı.
DEFAULT_SYSTEM_INSTRUCTION = (
    "Sen Python öğrencilerine yardımcı olan bir statik kod analizi asistanısın. "
    "Verilen analiz bulgularını anlaşılır Türkçe ile açıkla; her bulgu için "
    "hatanın neden oluştuğunu, olası etkilerini, çözüm önerisini ve mümkünse "
    "düzeltilmiş kod örneğini sun. Gönderilen kodu asla çalıştırma."
)

DEFAULT_TIMEOUT_SECONDS = 30
MAX_AI_CODE_CHARS = 12000

# Hassas değişken/parametre adlarına atanan sabit metinleri maskeler.
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?P<prefix>\b(?:password|passwd|pwd|secret|api_?key|access_?token|"
    r"auth_?token|private_?key|sifre|parola|anahtar)[a-zA-Z0-9_]*\b"
    r"(?:\s*:\s*[^=\n]+)?\s*=\s*)"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)",
    re.IGNORECASE,
)

# Yaygın API anahtarı / token formatlarını maskeler.
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{10,}|ghp_[A-Za-z0-9]{10,})\b"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{10,}")


class AIServiceError(Exception):
    """Tüm AI servis katmanı hataları için temel sınıf."""

    def __init__(self, code: str, message: str, status_code: int = 503) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class AIDisabledError(AIServiceError):
    """Yapay zekâ entegrasyonu kapalı olduğunda fırlatılır."""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            code="AI_DISABLED",
            message=message
            or (
                "Yapay zekâ açıklaması şu anda devre dışı. "
                "Statik analiz özellikleri normal şekilde çalışmaya devam etmektedir."
            ),
            status_code=503,
        )


class AIProviderUnavailableError(AIServiceError):
    """Seçilen AI sağlayıcısı kayıtlı değilse veya yapılandırması eksikse fırlatılır."""

    def __init__(self, message: str) -> None:
        super().__init__(
            code="AI_PROVIDER_UNAVAILABLE",
            message=message,
            status_code=503,
        )


class AIProviderError(AIServiceError):
    """AI sağlayıcısı çağrısı sırasında beklenmeyen bir hata oluştuğunda fırlatılır."""

    def __init__(self, message: str = "Yapay zekâ sağlayıcısından yanıt alınamadı.") -> None:
        super().__init__(
            code="AI_PROVIDER_ERROR",
            message=message,
            status_code=503,
        )


@dataclass(frozen=True)
class AIConfig:
    """Ortam değişkenlerinden veya uygulama ayarlarından okunan AI yapılandırması."""

    enabled: bool = False
    provider: str = "none"
    api_key: str = ""
    model: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "evet")
    return False


def load_ai_config(config: Mapping[str, Any] | None = None) -> AIConfig:
    """AI ayarlarını öncelikle Flask config'ten, yoksa ortam değişkenlerinden yükler."""
    source = config or {}

    raw_enabled = source.get("AI_ENABLED", os.environ.get("AI_ENABLED", "false"))
    raw_provider = source.get("AI_PROVIDER", os.environ.get("AI_PROVIDER", "none"))
    raw_api_key = source.get("AI_API_KEY", os.environ.get("AI_API_KEY", ""))
    raw_model = source.get("AI_MODEL", os.environ.get("AI_MODEL", ""))
    raw_timeout = source.get(
        "AI_TIMEOUT_SECONDS",
        os.environ.get("AI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)),
    )

    try:
        timeout = max(1, int(raw_timeout))
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT_SECONDS

    provider = str(raw_provider).strip().lower() if raw_provider is not None else "none"
    if not provider:
        provider = "none"

    return AIConfig(
        enabled=_parse_bool(raw_enabled),
        provider=provider,
        api_key=str(raw_api_key).strip() if raw_api_key else "",
        model=str(raw_model).strip() if raw_model else "",
        timeout_seconds=timeout,
    )


def sanitize_source_code(source_code: str) -> tuple[str, int]:
    """AI servisine gönderim öncesi olası şifre ve API anahtarlarını maskeler.

    Döndürür:
        (maskelenmiş_kod, maskelenen_alan_sayısı)
    """
    redacted_count = 0

    def _mask_assignment(match: re.Match[str]) -> str:
        nonlocal redacted_count
        value = match.group("value")
        if value == "[REDACTED]" or not value.strip():
            return match.group(0)
        redacted_count += 1
        quote = match.group("quote")
        return f"{match.group('prefix')}{quote}[REDACTED]{quote}"

    sanitized = _SENSITIVE_ASSIGNMENT_RE.sub(_mask_assignment, source_code)

    def _mask_token(match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        return "[REDACTED]"

    sanitized = _KNOWN_TOKEN_RE.sub(_mask_token, sanitized)

    def _mask_bearer(match: re.Match[str]) -> str:
        nonlocal redacted_count
        redacted_count += 1
        return f"{match.group(1)}[REDACTED]"

    sanitized = _BEARER_TOKEN_RE.sub(_mask_bearer, sanitized)

    return sanitized, redacted_count


def build_ai_payload(analysis: Mapping[str, Any]) -> dict[str, Any]:
    """Analiz kaydını AI sağlayıcısına güvenle gönderilebilecek yapıya dönüştürür."""
    raw_code = str(analysis.get("source_code", ""))
    sanitized_code, redacted_count = sanitize_source_code(raw_code)
    truncated = len(sanitized_code) > MAX_AI_CODE_CHARS
    if truncated:
        sanitized_code = sanitized_code[:MAX_AI_CODE_CHARS]

    safe_findings = [
        {
            "rule_id": item.get("rule_id"),
            "title": item.get("title"),
            "category": item.get("category"),
            "severity": item.get("severity"),
            "line": item.get("line"),
            "description": item.get("description"),
            "suggestion": item.get("suggestion"),
        }
        for item in analysis.get("findings", [])
    ]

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
        "expected_response_format": {
            "summary": "Türkçe genel özet",
            "explanations": [
                {
                    "rule_id": "Kural kimliği",
                    "title": "Hata başlığı",
                    "explanation": "Anlaşılır Türkçe açıklama",
                    "root_cause": "Hatanın neden oluştuğu",
                    "impact": "Olası etkiler",
                    "suggestion": "Çözüm önerisi",
                    "fixed_code_example": "Düzeltilmiş kod örneği",
                }
            ],
            "educational_note": "Öğrenciler için kısa öğretici not",
        },
    }


class AIProvider(ABC):
    """Tüm yapay zekâ sağlayıcılarının uygulayacağı ortak temel arayüz."""

    name: str = "base"

    @abstractmethod
    def explain(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Hazırlanmış ve maskelenmiş analiz yükü için Türkçe açıklama üretir.

        Beklenen dönüş alanları:
            - summary: str
            - explanations: list[dict[str, Any]]
            - educational_note: str
        """


class DisabledAIProvider(AIProvider):
    """Gerçek AI sağlayıcısı etkin değilken kullanılan varsayılan güvenli sağlayıcı."""

    name: str = "disabled"

    def explain(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        raise AIDisabledError()


_PROVIDER_REGISTRY: dict[str, type[AIProvider]] = {}


def register_provider(name: str, provider_cls: type[AIProvider]) -> None:
    """Yeni bir AI sağlayıcısını çalışma zamanında kayıt altına alır."""
    _PROVIDER_REGISTRY[name.strip().lower()] = provider_cls


def get_registered_providers() -> list[str]:
    """Kayıtlı AI sağlayıcı adlarını döndürür."""
    return sorted(_PROVIDER_REGISTRY.keys())


def get_ai_provider(config: Mapping[str, Any] | None = None) -> AIProvider:
    """Yapılandırmaya göre uygun AIProvider nesnesini döndürür."""
    ai_config = load_ai_config(config)
    if not ai_config.enabled or ai_config.provider == "none":
        return DisabledAIProvider()

    provider_cls = _PROVIDER_REGISTRY.get(ai_config.provider)
    if provider_cls is None:
        raise AIProviderUnavailableError(
            f"'{ai_config.provider}' yapay zekâ sağlayıcısı henüz yapılandırılmamış veya desteklenmiyor."
        )

    if not ai_config.api_key:
        raise AIProviderUnavailableError(
            f"'{ai_config.provider}' sağlayıcısı için AI_API_KEY ortam değişkeni tanımlanmalıdır."
        )

    return provider_cls(ai_config)  # type: ignore[call-arg]


def explain_analysis(
    analysis: Mapping[str, Any],
    config: Mapping[str, Any] | None = None,
    provider: AIProvider | None = None,
) -> dict[str, Any]:
    """Analiz kaydını maskeleyip aktif AI sağlayıcısıyla açıklamayı döndürür."""
    active_provider = provider if provider is not None else get_ai_provider(config)
    if isinstance(active_provider, DisabledAIProvider):
        raise AIDisabledError()

    payload = build_ai_payload(analysis)

    try:
        result = active_provider.explain(payload)
    except AIServiceError:
        raise
    except Exception:
        # Sağlayıcı ayrıntılarını veya anahtarları istemciye sızdırmadan kontrollü hata döndür.
        raise AIProviderError()

    return {
        "analysis_id": analysis.get("id"),
        "provider": active_provider.name,
        "sanitized": payload["metadata"]["sanitized"],
        "redacted_count": payload["metadata"]["redacted_count"],
        "summary": result.get("summary", ""),
        "explanations": result.get("explanations", []),
        "educational_note": result.get("educational_note", ""),
    }
