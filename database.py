import json
import sqlite3
from datetime import datetime, timezone

DB_PATH = "phishdetector.db"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_email TEXT NOT NULL,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            is_safe INTEGER NOT NULL,
            risk_score INTEGER NOT NULL,
            timestamp TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS url_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            domain TEXT,
            features_json TEXT NOT NULL,
            prediction INTEGER NOT NULL,
            phish_proba REAL NOT NULL,
            is_safe INTEGER NOT NULL,
            risk_score INTEGER NOT NULL,
            result TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS verified_training_data (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            features_json TEXT NOT NULL,
            class_label INTEGER NOT NULL CHECK(class_label IN (-1, 1)),
            verified_by TEXT,
            verified_at TEXT NOT NULL
        )""")


def create_user(name, email, password_hash):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO users(name,email,password_hash,created_at) VALUES(?,?,?,?)",
            (name, email.lower().strip(), password_hash, datetime.now(timezone.utc).isoformat())
        )


def get_user_by_email(email):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id,name,email,password_hash FROM users WHERE email=?",
            (email.lower().strip(),)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id,name,email FROM users WHERE id=?", (user_id,)
        ).fetchone()
        return dict(row) if row else None


def save_scan(user_email, url, result, is_safe, risk_score):
    with get_db() as conn:
        conn.execute("""INSERT INTO scans
            (user_email,url,result,is_safe,risk_score,timestamp)
            VALUES(?,?,?,?,?,?)""",
            (user_email, url, result, int(is_safe), int(risk_score),
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")))


def get_user_scans(user_email):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM scans WHERE user_email=? ORDER BY timestamp DESC",
            (user_email,)
        ).fetchall()


def get_user_stats(user_email):
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans WHERE user_email=?", (user_email,)).fetchone()[0]
        safe = conn.execute("SELECT COUNT(*) FROM scans WHERE user_email=? AND is_safe=1", (user_email,)).fetchone()[0]
        unsafe = conn.execute("SELECT COUNT(*) FROM scans WHERE user_email=? AND is_safe=0", (user_email,)).fetchone()[0]
        recent = conn.execute(
            "SELECT * FROM scans WHERE user_email=? ORDER BY timestamp DESC LIMIT 5",
            (user_email,)
        ).fetchall()
    return {"total": total, "safe": safe, "unsafe": unsafe, "recent": recent}


def delete_scans(user_email, scan_ids):
    if not scan_ids:
        return
    ids = [int(value) for value in scan_ids]
    placeholders = ",".join("?" for _ in ids)
    with get_db() as conn:
        conn.execute(
            f"DELETE FROM scans WHERE user_email=? AND id IN ({placeholders})",
            [user_email] + ids
        )


def get_cached_url(url):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM url_cache WHERE url=?", (url,)).fetchone()
        return dict(row) if row else None


def save_cached_url(url, domain, features, prediction, phish_proba,
                    is_safe, risk_score, result, scanned_at):
    features_json = json.dumps([int(value) for value in features])
    with get_db() as conn:
        conn.execute("""INSERT INTO url_cache
            (url,domain,features_json,prediction,phish_proba,is_safe,risk_score,result,scanned_at)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(url) DO UPDATE SET
            domain=excluded.domain, features_json=excluded.features_json,
            prediction=excluded.prediction, phish_proba=excluded.phish_proba,
            is_safe=excluded.is_safe, risk_score=excluded.risk_score,
            result=excluded.result, scanned_at=excluded.scanned_at""",
            (url, domain, features_json, int(prediction), float(phish_proba),
             int(is_safe), int(risk_score), result, scanned_at))


def save_verified_training_sample(url, features, class_label, verified_by=None):
    if class_label not in (-1, 1):
        raise ValueError("class_label must be -1 (phishing) or 1 (legitimate).")
    if len(features) != 30:
        raise ValueError("Exactly 30 features are required.")
    with get_db() as conn:
        conn.execute("""INSERT INTO verified_training_data
            (url,features_json,class_label,verified_by,verified_at)
            VALUES(?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET
            features_json=excluded.features_json, class_label=excluded.class_label,
            verified_by=excluded.verified_by, verified_at=excluded.verified_at""",
            (url, json.dumps([int(v) for v in features]), int(class_label),
             verified_by, datetime.now(timezone.utc).isoformat()))
