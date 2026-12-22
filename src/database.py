
import sqlite3
import json
import math

from pathlib import Path
from datetime import datetime, timezone


# =====================================
# DATABASE CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = BASE_DIR / "threat_events.db"


# =====================================
# DATABASE CONNECTION
# =====================================

def connect():
    connection = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")

    return connection


# =====================================
# INITIALIZE DATABASE
# =====================================

def init_db():

    with connect() as con:

        con.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                predicted_attack TEXT,
                severity TEXT,
                risk_score REAL,
                details TEXT,
                analyst_label INTEGER
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS response_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                event_id INTEGER,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                FOREIGN KEY(event_id) REFERENCES events(id)
            )
        """)


# =====================================
# SAVE SECURITY EVENT
# =====================================

def save_event(row):

    def clean_value(value):

        if value is None:
            return None

        try:
            if isinstance(value, float) and math.isnan(value):
                return None
        except (TypeError, ValueError):
            pass

        return str(value)

    details = json.dumps(
        {
            key: clean_value(value)
            for key, value in row.items()
        },
        default=str
    )

    risk_score = row.get("risk_score", 0)

    try:
        risk_score = float(risk_score)
        if not math.isfinite(risk_score):
            risk_score = 0.0
    except (TypeError, ValueError):
        risk_score = 0.0

    with connect() as con:

        cur = con.execute("""
            INSERT INTO events (
                created_at,
                predicted_attack,
                severity,
                risk_score,
                details
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            row.get("predicted_attack"),
            row.get("severity"),
            risk_score,
            details
        ))

        return cur.lastrowid


# =====================================
# SAVE AUTOMATED RESPONSE
# =====================================

def save_response(
    event_id,
    action,
    status="SIMULATED",
    notes=""
):

    with connect() as con:

        con.execute("""
            INSERT INTO response_logs (
                created_at,
                event_id,
                action,
                status,
                notes
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            event_id,
            action,
            status,
            notes
        ))


# =====================================
# SAVE ANALYST FEEDBACK
# =====================================

def save_feedback(event_id, label):

    if int(label) not in (0, 1):
        raise ValueError("Label must be 0 or 1.")

    with connect() as con:

        cur = con.execute("""
            UPDATE events
            SET analyst_label = ?
            WHERE id = ?
        """, (
            int(label),
            int(event_id)
        ))

        if cur.rowcount == 0:
            raise ValueError(
                f"Event ID {event_id} was not found."
            )


# =====================================
# GET SECURITY EVENTS
# =====================================

def get_events(limit=500):

    with connect() as con:

        return con.execute("""
            SELECT
                id,
                created_at,
                predicted_attack,
                severity,
                risk_score,
                analyst_label

            FROM events

            ORDER BY id DESC

            LIMIT ?
        """, (
            int(limit),
        )).fetchall()


# =====================================
# GET RESPONSE LOGS
# =====================================

def get_responses(limit=500):

    with connect() as con:

        return con.execute("""
            SELECT
                id,
                created_at,
                event_id,
                action,
                status,
                notes

            FROM response_logs

            ORDER BY id DESC

            LIMIT ?
        """, (
            int(limit),
        )).fetchall()
