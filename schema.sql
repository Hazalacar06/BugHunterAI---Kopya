-- BugHunter AI - SQLite Veritabanı Şeması
-- Her bağlantıda PRAGMA foreign_keys = ON ile yabancı anahtar desteği etkinleştirilir.

CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'clean', 'issues_found', 'syntax_error')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Statik analiz motoru (sonraki aşama) tarafından üretilecek bulgular bu tabloda tutulur.
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    suggestion TEXT NOT NULL,
    line_number INTEGER,
    column_number INTEGER,
    code_snippet TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (analysis_id) REFERENCES analyses (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_analyses_created_at
    ON analyses (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_findings_analysis_id
    ON findings (analysis_id);
