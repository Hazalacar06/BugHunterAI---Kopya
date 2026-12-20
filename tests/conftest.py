"""BugHunter AI - pytest fixture tanımları (izole test veritabanı ile)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Proje kök dizinini import yoluna ekler.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app


@pytest.fixture()
def app(tmp_path: Path):
    """Her test için gerçek veritabanından ayrı, geçici bir SQLite veritabanı oluşturur."""
    test_db_path = tmp_path / "test_bughunter.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE": str(test_db_path),
            "MAX_CODE_BYTES": 1024,
        }
    )
    yield application


@pytest.fixture()
def client(app):
    """Flask test istemcisini döndürür."""
    return app.test_client()
