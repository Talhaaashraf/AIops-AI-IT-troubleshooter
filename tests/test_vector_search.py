"""Meaning search for past cases: sqlite-vec + a local embedding model, blended with the keyword match."""
import httpx
import pytest

from backend.learning import store, vectors

# A tiny fake embedding model: each text becomes the direction of the topic it talks about.
TOPICS = {"internet": ("internet", "net ", "wifi", "website", "browser"), "printer": ("print",)}


def fake_vector(text):
    text = f" {text.lower()} "
    for index, words in enumerate(TOPICS.values()):
        if any(word in text for word in words):
            return [1.0 if position == index else 0.0 for position in range(3)]
    return [0.0, 0.0, 1.0]


class Reply:
    def __init__(self, status_code, data=None):
        self.status_code, self.data = status_code, data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("bad", request=httpx.Request("POST", "http://ollama"), response=httpx.Response(self.status_code))

    def json(self):
        return self.data


@pytest.fixture
def ollama(monkeypatch):
    calls = []

    def post(url, json=None, timeout=None):
        calls.append(json)
        return Reply(200, {"embeddings": [fake_vector(text) for text in json["input"]]})

    monkeypatch.setattr(vectors.httpx, "post", post)
    monkeypatch.setattr(vectors.httpx, "get", lambda url, timeout=None: Reply(200, {"models": [{"name": vectors.model()}]}))
    return calls


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "memory.db")
    monkeypatch.setattr(vectors, "DB_PATH", tmp_path / "memory.db")
    monkeypatch.setattr(vectors, "_state", {"down_until": 0.0, "last_error": None})
    monkeypatch.setenv("VECTOR_SEARCH", "on")
    monkeypatch.delenv("EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("VECTOR_MIN_SIMILARITY", raising=False)


def case(session_id, issue, os_type="Windows", playbook="no_internet"):
    return store.record_session({
        "session_id": session_id, "device_id": "agent-one", "os_type": os_type, "issue": issue, "playbook_id": playbook,
        "report": {"root_cause": "DNS server unreachable", "evidence": ["DNS lookups fail"],
                   "proposed_fixes": [{"tool_id": "flush_dns", "status": "applied"}]},
        "verify": {"resolved": True},
    })


def test_other_words_same_meaning_is_recalled(ollama):
    case("past", "No internet connection on the laptop")
    recalled = store.find_similar("net nahi chal raha", "Windows", playbook_id="no_internet")
    assert [item["session_id"] for item in recalled] == ["past"]
    assert recalled[0]["match"] == "meaning" and recalled[0]["keyword_score"] == 0 and recalled[0]["meaning_score"] == 1.0


def test_same_words_still_match_and_rank_with_meaning(ollama):
    case("same", "Websites are not opening in the browser")
    recalled = store.find_similar("Websites are not opening in the browser", "Windows", playbook_id="no_internet")
    assert recalled[0]["match"] == "words and meaning" and recalled[0]["similarity"] == 1.0


def test_filters_and_floor_still_apply(ollama):
    case("printer-talk", "Printer queue is stuck")  # same playbook, different meaning
    case("linux", "No internet on this machine", os_type="Linux")  # same meaning, other OS
    assert store.find_similar("net nahi chal raha", "Windows", playbook_id="no_internet") == []


def test_embeddings_are_kept_and_redone_when_the_model_changes(ollama, monkeypatch):
    case("past", "No internet connection on the laptop")
    store.find_similar("wifi down", "Windows", playbook_id="no_internet")
    store.find_similar("browser cannot reach websites", "Windows", playbook_id="no_internet")
    assert [len(call["input"]) for call in ollama] == [2, 1]  # the case once, then only the query
    info = vectors.stats()
    assert info["embedded_cases"] == 1 and info["available"] is True and info["last_error"] is None
    monkeypatch.setenv("EMBEDDING_MODEL", "other-embedder")
    store.find_similar("wifi down", "Windows", playbook_id="no_internet")
    assert len(ollama[-1]["input"]) == 2 and ollama[-1]["model"] == "other-embedder"


def test_without_the_embedding_model_recall_is_the_keyword_match(monkeypatch):
    calls = []

    def missing(url, json=None, timeout=None):
        calls.append(json)
        return Reply(404)

    monkeypatch.setattr(vectors.httpx, "post", missing)
    monkeypatch.setattr(vectors.httpx, "get", lambda url, timeout=None: Reply(200, {"models": [{"name": "qwen3:4b"}]}))
    case("past", "No internet connection on the laptop")
    assert store.find_similar("net nahi chal raha", "Windows", playbook_id="no_internet") == []
    recalled = store.find_similar("No internet connection", "Windows", playbook_id="no_internet")
    assert recalled[0]["match"] == "words" and recalled[0]["meaning_score"] is None
    assert len(calls) == 1  # after a failure it rests instead of slowing every diagnosis
    info = vectors.stats()
    assert info["available"] is False and "ollama pull qwen3-embedding:0.6b" in info["last_error"]
    monkeypatch.setattr(vectors.httpx, "get", lambda url, timeout=None: (_ for _ in ()).throw(httpx.ConnectError("refused")))
    assert "Ollama is not reachable" in vectors.stats()["last_error"]


def test_off_switch_never_calls_ollama(monkeypatch):
    monkeypatch.setenv("VECTOR_SEARCH", "off")
    monkeypatch.setattr(vectors.httpx, "post", lambda *args, **kwargs: pytest.fail("no embedding call when off"))
    case("past", "No internet connection on the laptop")
    assert store.find_similar("No internet connection", "Windows", playbook_id="no_internet")[0]["match"] == "words"
    assert vectors.stats()["enabled"] is False


def test_similarity_floor_is_bounded(monkeypatch):
    monkeypatch.setenv("VECTOR_MIN_SIMILARITY", "0.1")
    assert vectors.min_similarity() == 0.5
    monkeypatch.setenv("VECTOR_MIN_SIMILARITY", "nonsense")
    assert vectors.min_similarity() == vectors.DEFAULT_MIN_SIMILARITY
