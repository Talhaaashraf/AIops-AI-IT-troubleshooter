"""Backup brain: Groq, then Gemini, answer while Ollama is unavailable, on masked data, and every answer is saved."""
import asyncio
import json

import pytest
from fastapi import HTTPException

from backend.learning import cloud_answers
from backend.llm import LLMTimeoutError, LLMUnavailableError, answering_provider, backup, gemini_provider
from backend.llm.backup import BackupProvider, backup_order


class Fake:
    def __init__(self, name, available=True, reply=None, error=None, model="m"):
        self.name, self.available, self.reply, self.error, self.model = name, available, reply, error, model
        self.sent = []

    def status(self):
        return {"available": self.available, "provider": self.name, "model": self.model, "message": f"{self.name} is down"}

    def is_available(self):
        return self.available

    def warm_up(self):
        return self.available

    def chat(self, messages, **kwargs):
        self.sent.append((messages, kwargs))
        if self.error:
            raise self.error
        return {"content": self.reply or f"answer from {self.name}", "tool_calls": [], "model": self.model}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(cloud_answers, "DB_PATH", tmp_path / "backup.db")
    monkeypatch.setattr(backup, "_private_names", lambda: {"PC-TALHA"})
    monkeypatch.delenv("LLM_FALLBACK", raising=False)


def wrapper(ollama, groq=None, gemini=None, ollama_cloud=None):
    provider = BackupProvider(ollama)
    provider._backups = {name: item for name, item in (("ollama_cloud", ollama_cloud), ("groq", groq), ("gemini", gemini)) if item}
    for name in ("ollama_cloud", "groq", "deepseek", "gemini"):
        provider._backups.setdefault(name, Fake(name, available=False))
    return provider


MESSAGES = [{"role": "system", "content": "You are a technician."},
            {"role": "user", "content": "PC-TALHA at 10.164.68.20 is slow; user talha@example.com, folder C:\\Users\\talha\\Desktop"}]


def test_fallback_order_and_off_switch(monkeypatch):
    assert backup_order() == ["ollama_cloud", "groq", "deepseek", "gemini"]
    monkeypatch.setenv("LLM_FALLBACK", "gemini, groq, nonsense, gemini")
    assert backup_order() == ["gemini", "groq"]
    monkeypatch.setenv("LLM_FALLBACK", "off")
    assert backup_order() == []


def test_ollama_answers_when_it_is_there():
    ollama, groq = Fake("ollama"), Fake("groq")
    provider = wrapper(ollama, groq)
    reply = provider.chat(MESSAGES, max_tokens=100)
    assert reply["content"] == "answer from ollama" and "provider" not in reply
    assert ollama.sent[0][0] == MESSAGES  # local: nothing masked
    assert not groq.sent and cloud_answers.stats()["total"] == 0
    assert answering_provider(provider) == "ollama" and provider.status()["provider"] == "ollama"


def test_groq_answers_masked_when_ollama_is_down_and_the_answer_is_saved():
    groq = Fake("groq", reply='{"root_cause": "disk full"}', model="openai/gpt-oss-20b")
    provider = wrapper(Fake("ollama", available=False), groq, Fake("gemini"))
    status = provider.status()
    assert status["available"] and status["provider"] == "groq" and status["backup_for"] == "ollama"
    assert answering_provider(provider) == "groq" and provider.model == "openai/gpt-oss-20b"

    reply = provider.chat(MESSAGES, json_mode=True, max_tokens=100, on_delta=lambda *args: None)
    assert reply["provider"] == "groq" and reply["backup_for"] == "ollama"
    sent, kwargs = groq.sent[0]
    text = sent[1]["content"]
    for private in ("PC-TALHA", "10.164.68.20", "talha@example.com", "Users\\talha"):
        assert private not in text
    assert "<device>" in text and "<ip>" in text and "<email>" in text
    assert "on_delta" not in kwargs and kwargs["json_mode"] is True
    assert MESSAGES[1]["content"].startswith("PC-TALHA")  # the caller's messages are not changed

    assert cloud_answers.stats() == {"total": 1, "by_provider": {"groq": 1}, "trainable": 1, "last_at": cloud_answers.stats()["last_at"]}
    row = json.loads(cloud_answers.export_jsonl())
    assert row["source"] == "groq" and row["kind"] == "answer"
    assert row["messages"][-1] == {"role": "assistant", "content": '{"root_cause": "disk full"}'}
    assert "PC-TALHA" not in json.dumps(row)


def test_gemini_steps_in_when_groq_fails_and_is_left_out_of_the_export():
    groq = Fake("groq", error=LLMUnavailableError("rate limited"))
    gemini = Fake("gemini", model="gemini-x")
    provider = wrapper(Fake("ollama", available=False), groq, gemini)
    reply = provider.chat(MESSAGES, tools=[{"type": "function", "function": {"name": "disk_usage"}}])
    assert reply["provider"] == "gemini" and groq.sent and gemini.sent
    assert cloud_answers.stats()["by_provider"] == {"gemini": 1} and cloud_answers.stats()["trainable"] == 0
    assert cloud_answers.export_jsonl() == ""
    row = json.loads(cloud_answers.export_jsonl(include_gemini=True))
    assert row["source"] == "gemini" and row["kind"] == "tool_pick"


def test_no_backup_means_the_ollama_message_and_rules():
    provider = wrapper(Fake("ollama", available=False))
    assert provider.status()["available"] is False and provider.status()["message"] == "ollama is down"
    with pytest.raises(LLMUnavailableError, match="ollama is down"):
        provider.chat(MESSAGES)
    failing = wrapper(Fake("ollama", available=False), Fake("groq", error=LLMUnavailableError("bad key")))
    with pytest.raises(LLMUnavailableError, match="backup AI failed: groq: bad key"):
        failing.chat(MESSAGES)


def test_a_slow_ollama_is_not_replaced(monkeypatch):
    groq = Fake("groq")
    provider = wrapper(Fake("ollama", error=LLMTimeoutError("too slow")), groq)
    with pytest.raises(LLMTimeoutError):
        provider.chat(MESSAGES)
    assert not groq.sent
    # A crashed Ollama is: the backup answers.
    provider = wrapper(Fake("ollama", error=LLMUnavailableError("connection refused")), groq)
    assert provider.chat(MESSAGES)["provider"] == "groq"


def test_backup_off_switch(monkeypatch):
    monkeypatch.setenv("LLM_FALLBACK", "off")
    groq = Fake("groq")
    provider = wrapper(Fake("ollama", available=False), groq)
    assert provider.status()["available"] is False
    with pytest.raises(LLMUnavailableError):
        provider.chat(MESSAGES)
    assert not groq.sent


def test_only_the_newest_answers_are_kept(monkeypatch):
    monkeypatch.setattr(cloud_answers, "KEEP_ROWS", 2)
    for number in range(4):
        cloud_answers.save("groq", "m", "answer", [{"role": "user", "content": f"q{number}"}], {"content": f"a{number}"})
    rows = [json.loads(line) for line in cloud_answers.export_jsonl().splitlines()]
    assert [row["messages"][0]["content"] for row in rows] == ["q2", "q3"]


def test_gemini_provider_speaks_tool_calls(monkeypatch):
    sent = {}

    def fake_request(provider, method, path, **kwargs):
        sent.update(provider=provider, path=path, body=kwargs["json"])
        return {"candidates": [{"content": {"parts": [
            {"text": "thinking", "thought": True},
            {"text": "Checking the disk."},
            {"functionCall": {"name": "disk_usage", "args": {"path": "C:"}}, "thoughtSignature": "sig-1"}]}}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5}}

    from backend import ai_verifier, intelligence
    monkeypatch.setattr(intelligence, "request", fake_request)
    monkeypatch.setattr(ai_verifier, "_model", lambda: "gemini-x")
    messages = [
        {"role": "system", "content": "Pick checks."},
        {"role": "user", "content": "slow"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "cpu_usage", "arguments": {}, "thought_signature": "sig-0"},
                                                            {"id": "c2", "name": "memory_usage", "arguments": {}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "cpu_usage", "content": "cpu 20%"},
        {"role": "tool", "tool_call_id": "c2", "content": "ram 95%"},
    ]
    tools = [{"type": "function", "function": {"name": "disk_usage", "description": "Disk space", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}]
    reply = gemini_provider.GeminiProvider().chat(messages, tools=tools, max_tokens=300)

    body = sent["body"]
    assert sent["provider"] == "gemini" and sent["path"] == "/models/gemini-x:generateContent"
    assert body["systemInstruction"]["parts"][0]["text"] == "Pick checks."
    assert body["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"]["properties"]["path"]["type"] == "string"
    assert body["generationConfig"]["maxOutputTokens"] == gemini_provider.MIN_OUTPUT_TOKENS
    model_turn, results = body["contents"][1], body["contents"][2]
    assert model_turn["role"] == "model" and model_turn["parts"][0] == {"functionCall": {"name": "cpu_usage", "args": {}}, "thoughtSignature": "sig-0"}
    assert results["role"] == "user" and [part["functionResponse"]["name"] for part in results["parts"]] == ["cpu_usage", "memory_usage"]
    assert reply["content"] == "Checking the disk."
    assert reply["tool_calls"][0]["name"] == "disk_usage" and reply["tool_calls"][0]["arguments"] == {"path": "C:"}
    assert reply["tool_calls"][0]["thought_signature"] == "sig-1" and reply["model"] == "gemini-x"


def test_gemini_provider_json_and_budget(monkeypatch):
    from backend import ai_verifier, intelligence
    monkeypatch.setattr(ai_verifier, "_model", lambda: "gemini-x")
    bodies = []

    def answer(provider, method, path, **kwargs):
        bodies.append(kwargs["json"])
        return {"candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}]}

    monkeypatch.setattr(intelligence, "request", answer)
    assert gemini_provider.GeminiProvider().chat([{"role": "user", "content": "q"}], json_mode={"type": "object"})["content"] == '{"ok": true}'
    assert bodies[0]["generationConfig"]["responseMimeType"] == "application/json" and "tools" not in bodies[0]

    def over_budget(*args, **kwargs):
        raise HTTPException(429, "Provider rate limit reached")

    monkeypatch.setattr(intelligence, "request", over_budget)
    with pytest.raises(LLMUnavailableError, match="budget"):
        gemini_provider.GeminiProvider().chat([{"role": "user", "content": "q"}])


def test_threat_findings_hide_people_when_a_backup_answers(monkeypatch):
    from backend import ai_technician
    monkeypatch.setattr(ai_technician, "get_provider", lambda: wrapper(Fake("ollama", available=False), Fake("groq")))
    assert ai_technician._cloud_ai() is True
    monkeypatch.setattr(ai_technician, "get_provider", lambda: wrapper(Fake("ollama"), Fake("groq")))
    assert ai_technician._cloud_ai() is False


def test_gemini_does_not_review_a_diagnosis_it_wrote(monkeypatch):
    """The reviewer is told who wrote the diagnosis, so Gemini is left out and only a stand-in may check it."""
    from backend import ai_verifier
    from backend.agent_brain import planner
    from backend.agent_brain.executor import Target
    monkeypatch.setattr(planner.session_store, "update_session", lambda session_id, **fields: None)
    monkeypatch.setattr(planner.session_store, "add_step", lambda *a, **k: {})
    monkeypatch.setattr(planner.events, "publish", lambda session_id, event: None)
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    asked = []
    monkeypatch.setattr(ai_verifier, "verify", lambda *args, answered_by=None, **kwargs: asked.append(answered_by))  # no reviewer answered
    report = {"ai": {"provider": "gemini", "backup_for": "ollama"}, "root_cause": "disk full", "confidence": "medium"}
    shown, found = asyncio.run(planner._second_opinion("s1", Target("dev1", "Windows", "pc", "online"), "slow", report, [], [], None))
    assert asked == ["gemini"] and shown is report and found == [] and "second_opinion" not in shown
    assert "gemini" not in ai_verifier.reviewers("gemini") and ai_verifier.reviewers("groq") == ["gemini", "deepseek", "ollama_cloud"]
