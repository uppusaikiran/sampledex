"""The index: one SQLite file with a versioned schema (PRAGMA user_version), so future
releases can migrate existing vaults in place."""

from __future__ import annotations

import sqlite3
from pathlib import Path

MIGRATIONS: list[str] = [
    # v1
    """
    CREATE TABLE samples (
        sha256      TEXT PRIMARY KEY,
        md5         TEXT NOT NULL,
        sha1        TEXT NOT NULL,
        size        INTEGER NOT NULL,
        entropy     REAL NOT NULL,
        type        TEXT NOT NULL,
        description TEXT NOT NULL,
        tlsh        TEXT,
        imphash     TEXT,
        label       TEXT NOT NULL DEFAULT 'unknown'
                    CHECK (label IN ('malicious', 'clean', 'unknown')),
        family      TEXT,
        first_seen  TEXT NOT NULL,
        last_seen   TEXT NOT NULL,
        times_seen  INTEGER NOT NULL DEFAULT 1,
        verdict     TEXT,
        score       INTEGER,
        enrichment  TEXT
    );
    CREATE INDEX samples_md5 ON samples(md5);
    CREATE INDEX samples_sha1 ON samples(sha1);
    CREATE INDEX samples_imphash ON samples(imphash);
    CREATE INDEX samples_label_type ON samples(label, type);

    CREATE TABLE names (
        sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
        name   TEXT NOT NULL,
        UNIQUE (sha256, name)
    );
    CREATE TABLE tags (
        sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
        tag    TEXT NOT NULL,
        UNIQUE (sha256, tag)
    );
    CREATE TABLE sightings (
        id            INTEGER PRIMARY KEY,
        sha256        TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
        source        TEXT,
        author        TEXT,
        seen_at       TEXT NOT NULL,
        original_path TEXT
    );
    CREATE TABLE notes (
        id         INTEGER PRIMARY KEY,
        sha256     TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        text       TEXT NOT NULL
    );
    CREATE TABLE yara_hits (
        sha256     TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
        rule       TEXT NOT NULL,
        ruleset    TEXT NOT NULL,
        scanned_at TEXT NOT NULL,
        UNIQUE (sha256, rule)
    );
    CREATE INDEX tags_tag ON tags(tag);
    CREATE INDEX names_name ON names(name);
    CREATE INDEX yara_rule ON yara_hits(rule);
    """,
]


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> int:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
        with con:
            con.executescript(script)
            con.execute(f"PRAGMA user_version = {number}")
    return len(MIGRATIONS)
