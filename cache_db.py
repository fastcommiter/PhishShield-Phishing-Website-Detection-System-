
import sqlite3
import json
from datetime import datetime, timezone

DB_NAME = "phishdetector.db"

def get_connection():
    return sqlite3.connect(DB_NAME, timeout=10)

def create_cache_table():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS url_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE NOT NULL,
                domain TEXT,
                scraped_text TEXT,
                features TEXT,
                prediction TEXT,
                confidence REAL,
                scanned_at TEXT
            )
        """)

def get_cached_url(url):
    with get_connection() as conn:
        conn.row_factory = sqlite3.Row
        result = conn.execute(
            "SELECT * FROM url_cache WHERE url = ?",
            (url,)
        ).fetchone()

        return dict(result) if result else None

def save_scanned_url(url, domain, text,
                     features, prediction, confidence):

    with get_connection() as conn:
        conn.execute("""
            INSERT INTO url_cache
            (url, domain, scraped_text, features,
             prediction, confidence, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(url) DO UPDATE SET
                scraped_text = excluded.scraped_text,
                features = excluded.features,
                prediction = excluded.prediction,
                confidence = excluded.confidence,
                scanned_at = excluded.scanned_at
        """, (
            url,
            domain,
            text,
            json.dumps(features),
            prediction,
            confidence,
            datetime.now(timezone.utc).isoformat()
        ))
