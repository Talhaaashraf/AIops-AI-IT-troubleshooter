"""Backup AI answers, kept to train the local model later.

When Ollama is unavailable and Groq or Gemini answers instead (backend/llm/backup.py), the masked messages that were
sent and the answer that came back are stored here: questions, evidence, tool calls and the reply. They are raw
material for a later fine-tune of the local model, exported as chat-format JSONL.

The export leaves Gemini's answers out unless asked, because Gemini's terms restrict using its output to build other
models; they are still kept, for the record and for comparison. Nothing here trains anything by itself, and the
aiops-brain lessons still come only from verified fixes (store.py).
"""

import json
import sqlite3

from ..config import DB_PATH
from .store import utc_now

KEEP_ROWS = 5000
TRAINABLE = ("groq",)  # providers whose answers go into the training export by default


def _connect():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("""
        CREATE TABLE IF NOT EXISTS backup_ai_answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT,
            kind TEXT NOT NULL,
            messages_json TEXT NOT NULL,
            answer_json TEXT NOT NULL
        )
    """)
    return connection


def _assistant(reply):
    message = {"role": "assistant", "content": reply.get("content") or ""}
    calls = [{"id": call.get("id"), "name": call.get("name"), "arguments": call.get("arguments") or {}} for call in reply.get("tool_calls") or []]
    if calls:
        message["tool_calls"] = calls
    return message


def _plain(message):
    """A message as stored: the normalized fields only (Gemini's thought signatures are not training data)."""
    item = {key: message[key] for key in ("role", "content", "tool_call_id", "name") if key in message}
    if message.get("tool_calls"):
        item["tool_calls"] = [{"id": call.get("id"), "name": call.get("name"), "arguments": call.get("arguments") or {}} for call in message["tool_calls"]]
    return item


def save(provider, model, kind, messages, reply):
    """Keep one backup answer: the masked messages exactly as sent, and the reply. Only the newest KEEP_ROWS stay."""
    with _connect() as connection:
        cursor = connection.execute(
            "INSERT INTO backup_ai_answers (created_at, provider, model, kind, messages_json, answer_json) VALUES (?, ?, ?, ?, ?, ?)",
            (utc_now(), provider, model, kind, json.dumps([_plain(message) for message in messages], default=str, ensure_ascii=False),
             json.dumps(_assistant(reply), default=str, ensure_ascii=False)))
        connection.execute("DELETE FROM backup_ai_answers WHERE id <= ?", (cursor.lastrowid - KEEP_ROWS,))


def stats():
    with _connect() as connection:
        rows = connection.execute("SELECT provider, COUNT(*) AS count, MAX(created_at) AS last FROM backup_ai_answers GROUP BY provider").fetchall()
    by_provider = {row["provider"]: row["count"] for row in rows}
    return {"total": sum(by_provider.values()), "by_provider": by_provider,
            "trainable": sum(count for provider, count in by_provider.items() if provider in TRAINABLE),
            "last_at": max((row["last"] for row in rows), default=None)}


def export_jsonl(include_gemini=False):
    """Chat-format JSONL, one answer per line: the messages sent plus the backup AI's reply as the assistant turn."""
    providers = TRAINABLE + (("gemini",) if include_gemini else ())
    marks = ",".join("?" * len(providers))
    with _connect() as connection:
        rows = connection.execute(f"SELECT * FROM backup_ai_answers WHERE provider IN ({marks}) ORDER BY id", providers).fetchall()
    lines = [json.dumps({"messages": json.loads(row["messages_json"]) + [json.loads(row["answer_json"])],
                         "source": row["provider"], "model": row["model"], "kind": row["kind"]}, ensure_ascii=False) for row in rows]
    return "\n".join(lines) + ("\n" if lines else "")
