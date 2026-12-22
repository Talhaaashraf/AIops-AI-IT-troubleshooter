"""Meaning-based recall of past cases: sqlite-vec in the existing database plus a local Ollama embedding model.

The keyword match in store.find_similar misses tickets that say the same thing in other words ("net nahi chal raha"
and "no internet"). Each case's complaint is turned into an embedding by a small embedding model in the same Ollama
(EMBEDDING_MODEL, default qwen3-embedding:0.6b, multilingual), kept in the table case_embeddings, and compared with
sqlite-vec's vec_distance_cosine. No data leaves the server: embeddings are made locally only, never by a cloud AI.

Only the complaint is embedded, like the keyword match: an earlier diagnosis must not make an unrelated complaint
look similar. Embeddings are made when they are first needed (a few per diagnosis) and again when the model changes.
When the extension, Ollama or the model is missing, everything falls back to the keyword match by itself.

VECTOR_SEARCH=off turns it off. VECTOR_MIN_SIMILARITY (default 0.80) is how close a complaint must be in meaning to
count as similar on its own; tune it per model with the evaluation.
"""

import hashlib
import logging
import os
import sqlite3
import threading
import time

import httpx

from ..config import DB_PATH
from .store import utc_now

logger = logging.getLogger(__name__)
DEFAULT_MODEL = "qwen3-embedding:0.6b"
DEFAULT_MIN_SIMILARITY = 0.80
BACKFILL_PER_CALL = 32  # complaints embedded per lookup at most; the rest follow in later lookups
RETRY_SECONDS = 60  # after a failed embedding call, keyword-only until then (no slow call on every diagnosis)
MAX_TEXT_CHARS = 1000
_state = {"down_until": 0.0, "last_error": None}
_lock = threading.Lock()


def enabled():
    return os.getenv("VECTOR_SEARCH", "on").strip().lower() not in ("off", "false", "0", "no", "")


def model():
    return os.getenv("EMBEDDING_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL


def min_similarity():
    try:
        return min(0.99, max(0.5, float(os.getenv("VECTOR_MIN_SIMILARITY", DEFAULT_MIN_SIMILARITY))))
    except ValueError:
        return DEFAULT_MIN_SIMILARITY


def _host():
    return os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")


def _fail(reason):
    with _lock:
        _state.update(down_until=time.time() + RETRY_SECONDS, last_error=reason)
    logger.info("Vector search unavailable for %ss, using the keyword match: %s", RETRY_SECONDS, reason)


def embed(texts):
    """[[float]] for texts from the local embedding model, or None (off, failing, or resting after a failure)."""
    if not texts or not enabled() or time.time() < _state["down_until"]:
        return None
    try:
        response = httpx.post(f"{_host()}/api/embed", timeout=60, json={
            "model": model(), "input": [str(text)[:MAX_TEXT_CHARS] for text in texts], "keep_alive": os.getenv("EMBEDDING_KEEP_ALIVE", "30m")})
        if response.status_code == 404:
            _fail(f"embedding model {model()} is not pulled (ollama pull {model()})")
            return None
        response.raise_for_status()
        vectors = response.json()["embeddings"]
        if len(vectors) != len(texts) or not all(isinstance(vector, list) and vector for vector in vectors):
            raise ValueError("unexpected embedding reply")
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        _fail(f"{type(error).__name__}: {error}"[:200])
        return None
    with _lock:
        _state["last_error"] = None
    return [[float(value) for value in vector] for vector in vectors]


def cosine(first, second):
    """Cosine similarity of two vectors (0 when either is empty or zero)."""
    dot = sum(a * b for a, b in zip(first, second))
    norm = (sum(a * a for a in first) ** 0.5) * (sum(b * b for b in second) ** 0.5)
    return dot / norm if norm else 0.0


def _connect():
    """The database with sqlite-vec loaded, or None when the extension cannot load here."""
    try:
        import sqlite_vec
        connection = sqlite3.connect(DB_PATH)
        connection.enable_load_extension(True)
        sqlite_vec.load(connection)
        connection.enable_load_extension(False)
    except (ImportError, AttributeError, sqlite3.Error) as error:
        _fail(f"sqlite-vec unavailable: {error}"[:200])
        return None
    connection.execute("""
        CREATE TABLE IF NOT EXISTS case_embeddings (
            session_id TEXT PRIMARY KEY,
            model TEXT NOT NULL,
            text_hash TEXT NOT NULL,
            dims INTEGER NOT NULL,
            embedding BLOB NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    return connection


def _hash(text):
    return hashlib.sha256(f"{model()}\n{text}".encode("utf-8")).hexdigest()


def _serialize(vector):
    import sqlite_vec
    return sqlite_vec.serialize_float32(vector)


def similarities(query, cases):
    """{session_id: similarity 0..1} of each case's complaint to `query`, by meaning. {} when vector search is
    unavailable, so the caller keeps the keyword result."""
    if not cases or not str(query or "").strip() or not enabled() or time.time() < _state["down_until"]:
        return {}
    connection = _connect()
    if connection is None:
        return {}
    try:
        with connection:
            ids = [case["session_id"] for case in cases]
            stored = {row[0]: row[1] for row in connection.execute(
                f"SELECT session_id, text_hash FROM case_embeddings WHERE session_id IN ({','.join('?' * len(ids))})", ids)}
            missing = [case for case in cases if stored.get(case["session_id"]) != _hash(case["issue"])][:BACKFILL_PER_CALL]
            vectors = embed([query] + [case["issue"] for case in missing])
            if vectors is None:
                return {}
            query_vector, now = vectors[0], utc_now()
            connection.executemany(
                "INSERT OR REPLACE INTO case_embeddings (session_id, model, text_hash, dims, embedding, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                [(case["session_id"], model(), _hash(case["issue"]), len(vector), _serialize(vector), now) for case, vector in zip(missing, vectors[1:])])
            rows = connection.execute(
                f"SELECT session_id, vec_distance_cosine(embedding, ?) FROM case_embeddings WHERE model = ? AND dims = ? "
                f"AND session_id IN ({','.join('?' * len(ids))})", [_serialize(query_vector), model(), len(query_vector)] + ids).fetchall()
        return {session_id: round(1 - distance, 4) for session_id, distance in rows if distance is not None}
    except sqlite3.Error as error:
        _fail(f"vector query failed: {error}"[:200])
        return {}
    finally:
        connection.close()


def _model_ready():
    """(ready, reason): is the embedding model pulled in Ollama right now? A quick look, no embedding made."""
    try:
        response = httpx.get(f"{_host()}/api/tags", timeout=3)
        response.raise_for_status()
        names = {item.get("name", "") for item in response.json().get("models", [])}
    except (httpx.HTTPError, ValueError, AttributeError) as error:
        return False, f"Ollama is not reachable at {_host()} ({type(error).__name__})"
    if model() in names or f"{model()}:latest" in names:
        return True, None
    return False, f"embedding model {model()} is not pulled (ollama pull {model()})"


def stats():
    info = {"enabled": enabled(), "model": model(), "min_similarity": min_similarity(), "embedded_cases": 0,
            "available": False, "last_error": _state["last_error"]}
    if not enabled():
        return info
    ready, reason = _model_ready()
    resting = time.time() < _state["down_until"]
    info.update(available=ready and not resting, last_error=reason or (_state["last_error"] if resting else None))
    connection = _connect()
    if connection is None:
        return {**info, "available": False, "last_error": _state["last_error"]}
    try:
        info["embedded_cases"] = connection.execute("SELECT COUNT(*) FROM case_embeddings WHERE model = ?", (model(),)).fetchone()[0]
    finally:
        connection.close()
    return info
