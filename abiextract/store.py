"""SQLite persistence and CSV export for extracted ABI entries."""

import csv
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    signature TEXT NOT NULL,
    selector TEXT NOT NULL DEFAULT '',
    topic TEXT NOT NULL DEFAULT '',
    anonymous INTEGER NOT NULL DEFAULT 0,
    UNIQUE (source, signature)
);
CREATE INDEX IF NOT EXISTS entries_kind ON entries (kind);
"""

COLUMNS = ("kind", "name", "signature", "selector", "topic", "anonymous")


def open_store(path):
    """Open or create the SQLite store at *path* and apply the schema."""
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(target)
    connection.executescript(SCHEMA)
    return connection


def save_entries(connection, source, records):
    """Insert records for *source*, replacing any signature already stored."""
    rows = [
        (
            source,
            record["kind"],
            record["name"],
            record["signature"],
            record["selector"],
            record["topic"],
            int(record["anonymous"]),
        )
        for record in records
    ]
    with connection:
        connection.executemany(
            "INSERT OR REPLACE INTO entries"
            " (source, kind, name, signature, selector, topic, anonymous)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
    return len(rows)


def select_entries(connection, kind=None):
    """Return stored rows ordered by kind and canonical signature."""
    query = "SELECT " + ", ".join(COLUMNS) + " FROM entries"
    params = ()
    if kind:
        query += " WHERE kind = ?"
        params = (kind,)
    query += " ORDER BY kind, signature"
    return [dict(zip(COLUMNS, row)) for row in connection.execute(query, params)]


def export_csv(rows, destination):
    """Write rows to *destination* as UTF-8 CSV and return the row count."""
    path = Path(destination)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)
