"""SQLite persistence layer for Serpent's Eye investigation cases."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class CaseVault:
    """Thread-safe SQLite storage for OSINT investigation cases."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    target TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    risk_level TEXT NOT NULL DEFAULT 'INFO',
                    tags TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    findings_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "title": row["title"],
            "target": row["target"],
            "target_type": row["target_type"],
            "risk_level": row["risk_level"],
            "tags": json.loads(row["tags"]),
            "notes": row["notes"],
            "findings": json.loads(row["findings_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_cases(self, query: str = "") -> list[dict[str, Any]]:
        """Return all saved cases, optionally filtered by target, title, or notes."""
        with self._connect() as conn:
            if query.strip():
                like = f"%{query.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM cases
                    WHERE title LIKE ? OR target LIKE ? OR notes LIKE ? OR tags LIKE ?
                    ORDER BY updated_at DESC
                    """,
                    (like, like, like, like),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cases ORDER BY updated_at DESC"
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        """Fetch a single case by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cases WHERE id = ?", (case_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def create_case(
        self,
        *,
        title: str,
        target: str,
        target_type: str,
        risk_level: str,
        tags: list[str],
        notes: str,
        findings: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist a new investigation case and return the saved record."""
        now = datetime.now(timezone.utc).isoformat()
        case_id = uuid.uuid4().hex[:12]
        clean_tags = [t.strip() for t in tags if t and t.strip()]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    id, title, target, target_type, risk_level,
                    tags, notes, findings_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    title.strip() or f"{target_type.upper()} — {target}",
                    target.strip(),
                    target_type.strip().lower(),
                    risk_level.strip().upper() or "INFO",
                    json.dumps(clean_tags),
                    notes,
                    json.dumps(findings),
                    now,
                    now,
                ),
            )
            conn.commit()
        created = self.get_case(case_id)
        assert created is not None
        return created

    def update_case(
        self,
        case_id: str,
        *,
        title: str | None = None,
        risk_level: str | None = None,
        tags: list[str] | None = None,
        notes: str | None = None,
    ) -> dict[str, Any] | None:
        """Update editable metadata on an existing case."""
        existing = self.get_case(case_id)
        if not existing:
            return None
        now = datetime.now(timezone.utc).isoformat()
        new_title = title.strip() if title is not None else existing["title"]
        new_risk = risk_level.strip().upper() if risk_level is not None else existing["risk_level"]
        new_tags = (
            [t.strip() for t in tags if t and t.strip()]
            if tags is not None
            else existing["tags"]
        )
        new_notes = notes if notes is not None else existing["notes"]

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE cases
                SET title = ?, risk_level = ?, tags = ?, notes = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_title, new_risk, json.dumps(new_tags), new_notes, now, case_id),
            )
            conn.commit()
        return self.get_case(case_id)

    def delete_case(self, case_id: str) -> bool:
        """Delete a case by ID. Returns True if a row was removed."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            conn.commit()
            return cur.rowcount > 0

    def export_markdown(self, case_id: str) -> str | None:
        """Render a saved case as a structured Markdown investigation report."""
        case = self.get_case(case_id)
        if not case:
            return None
        lines = [
            f"# Serpent's Eye Investigation Report — {case['title']}",
            "",
            f"- **Case ID:** `{case['id']}`",
            f"- **Target:** `{case['target']}`",
            f"- **Module:** `{case['target_type']}`",
            f"- **Risk / Priority:** `{case['risk_level']}`",
            f"- **Tags:** {', '.join(case['tags']) if case['tags'] else 'None'}",
            f"- **Created:** {case['created_at']}",
            f"- **Updated:** {case['updated_at']}",
            "",
            "## Analyst Notes",
            case["notes"].strip() or "_No analyst notes recorded._",
            "",
            "## Technical Findings",
            "```json",
            json.dumps(case["findings"], indent=2),
            "```",
            "",
        ]
        return "\n".join(lines)
