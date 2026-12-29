"""DeepSeek: the first stand-in reviewer (deepseek-v4-pro) and a backup brain after Groq (deepseek-flash), through the
key vault, on masked data only. All HTTP is mocked."""
import json

import httpx
import pytest
from fastapi import HTTPException

from backend import ai_verifier, intelligence as intel
from backend.learning import cloud_answers
from backend.llm import LLMUnavailableError, backup, is_cloud
from backend.llm.backup import BACKUPS, NAMES, BackupProvider, backup_order, make_backup
from backend.llm.deepseek_provider import MIN_THINKING_TOKENS, DeepSeekProvider

KEY = "sk-" + "d" * 32
BASIS = "Synthetic permission for mocked tests only"
VERDICT = json.dumps({"verdict": "agree", "confidence": 0.8, "reason": "The disk evidence fits."})


def enable(**extra):
    intel.configure("deepseek", dict(api_key=KEY, enabled=True, business_authorized=True, use_basis=BASIS, **extra))


def reply(content="", reasoning="", tool_calls=None, model="deepseek-v4-pro"):
    message = {"role": "assistant", "content": content, "reasoning_content": reasoning}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return 200, {"model": model, "choices": [{"message": message, "finish_reason": "stop"}],
                 "usage": {"prompt_tokens": 50, "completion_tokens": 9, "prompt_cache_hit_tokens": 32}}


@pytest.fixture
def api(monkeypatch):
    """A mocked api.deepseek.com: `answers` is a list of (status, json) replies, `seen` the requests."""
    client, seen, answers = httpx.Client, [], []

    def handle(request):
        seen.append(request)
        status, body = answers.pop(0) if answers else (200, {})
        return httpx.Response(status, json=body)

    monkeypatch.setattr(intel.httpx, "Client", lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs))
    return seen, answers


def body(request):
    return json.loads(request.content)


# -- key vault ---------------------------------------------------------------------------------------------------

def test_deepseek_uses_the_vault_never_receives_files_and_checks_both_model_ids():
    assert DeepSeekProvider().status()["state"] == "off"  # no key, no permission: off, never a failed diagnosis
    enable()
    data = intel.status("deepseek")
    assert data["configured"] and data["enabled"] and KEY not in json.dumps(data)
    assert data["policy"]["model"] == "deepseek-v4-pro" and data["policy"]["backup_model"] == "deepseek-flash"
    with pytest.raises(HTTPException, match="never receives files"):
        intel.configure("deepseek", {"upload_authorized": True})
    with pytest.raises(HTTPException, match="model must be a DeepSeek model id"):
        intel.configure("deepseek", {"model": "gpt-4o"})
    with pytest.raises(HTTPException, match="backup_model must be a DeepSeek model id"):
        intel.configure("deepseek", {"backup_model": "deepseek-flash; rm -rf /"})
    intel.configure("deepseek", {"model": "deepseek-flash", "backup_model": "Deepseek-V4-Pro"})
    assert intel.model_id("deepseek") == "deepseek-flash" and intel.model_id("deepseek", "backup_model") == "deepseek-v4-pro"
    intel.configure("deepseek", {"model": "", "backup_model": ""})  # blank: back to the defaults
    assert DeepSeekProvider(role="review").model == "deepseek-v4-pro" and DeepSeekProvider().model == "deepseek-flash"
    with pytest.raises(HTTPException, match="file-reputation"):
        intel.reputation_provider("deepseek")


def test_no_balance_rests_the_account_for_an_hour_and_the_provider_steps_aside(api):
    seen, answers = api
    enable()
    answers.append((402, {"error": {"message": "Insufficient Balance"}}))
    with pytest.raises(LLMUnavailableError, match="no balance"):
        DeepSeekProvider().chat([{"role": "user", "content": "hi"}])
    assert seen[0].url.path == "/chat/completions" and seen[0].headers["authorization"] == f"Bearer {KEY}"
    assert 3500 < intel.out_of_credits("deepseek") <= 3600 and not intel.policy("deepseek").get("backoff")
    status = DeepSeekProvider().status()
    assert not status["available"] and status["state"] == "no_credits" and "platform.deepseek.com" in status["message"]


def test_settings_test_reads_the_free_balance_call(api):
    seen, answers = api
    enable()
    answers.append((200, {"is_available": True, "balance_infos": [{"currency": "USD", "total_balance": "5.00"}]}))
    result = intel.test_ai_account("deepseek")
    assert result["state"] == "completed" and "5.00 USD" in result["result"]["detail"] and "deepseek-v4-pro" in result["result"]["detail"]
    assert seen[0].method == "GET" and seen[0].url.path == "/user/balance" and KEY not in json.dumps(result)
    assert DeepSeekProvider().status()["state"] == "ready"
    answers.append((200, {"is_available": False, "balance_infos": [{"currency": "USD", "total_balance": "0.00"}]}))
    result = intel.test_ai_account("deepseek")
    assert result["state"] == "failed" and "0.00 USD" in result["result"]["detail"] and "platform.deepseek.com" in result["result"]["detail"]
    assert DeepSeekProvider().status()["state"] == "no_credits"  # the key works; only the balance is missing


def test_a_refused_request_is_a_short_reason_not_a_bad_key(api):
    _seen, answers = api
    enable()
    answers.append((400, {"error": {"message": "Invalid max_tokens value"}}))
    with pytest.raises(LLMUnavailableError, match="Invalid max_tokens value"):
        DeepSeekProvider().chat([{"role": "user", "content": "hi"}])
    assert DeepSeekProvider().status()["available"]  # the account stays usable


# -- request and reply mapping -----------------------------------------------------------------------------------

def test_a_review_thinks_with_the_pro_model_and_asks_for_json(api):
    seen, answers = api
    enable()
    answers.append(reply(VERDICT, reasoning="Check the disk counters first."))
    result = DeepSeekProvider(role="review").chat([{"role": "system", "content": "You review answers."},
                                                    {"role": "user", "content": "Is the disk the cause?"}], json_mode=True, max_tokens=700, temperature=0.1)
    sent = body(seen[0])
    assert sent["model"] == "deepseek-v4-pro" and sent["thinking"] == {"type": "enabled"} and sent["reasoning_effort"] == "low"
    assert sent["max_tokens"] == MIN_THINKING_TOKENS and "temperature" not in sent  # thinking ignores temperature
    assert sent["response_format"] == {"type": "json_object"} and "json" in sent["messages"][0]["content"].lower()  # JSON mode needs the word
    assert result["content"] == VERDICT and result["thinking"] == "Check the disk counters first." and result["thought"]
    assert result["usage"] == {"prompt_tokens": 50, "output_tokens": 9, "cached_tokens": 32, "stopped": "stop"}


def test_a_backup_tool_pick_runs_without_thinking_with_the_flash_model(api):
    seen, answers = api
    enable()
    call = {"id": "call_1", "type": "function", "function": {"name": "disk_usage", "arguments": json.dumps({"path": "C:\\"})}}
    answers.append(reply(tool_calls=[call], model="deepseek-flash"))
    tools = [{"type": "function", "function": {"name": "disk_usage", "parameters": {"type": "object", "properties": {}}}}]
    result = DeepSeekProvider().chat([{"role": "user", "content": "Why is the PC slow?"}], tools=tools, json_mode=True, think=True, max_tokens=300)
    sent = body(seen[0])
    # With tools, thinking would need reasoning_content sent back on every later turn (else HTTP 400), so it is off.
    assert sent["model"] == "deepseek-flash" and sent["thinking"] == {"type": "disabled"} and "reasoning_effort" not in sent
    assert sent["tools"] == tools and "response_format" not in sent and sent["temperature"] == 0.2 and sent["max_tokens"] == 300
    assert result["tool_calls"] == [{"id": "call_1", "name": "disk_usage", "arguments": {"path": "C:\\"}}] and not result["thought"]


def test_blank_json_content_is_retried_once_without_json_mode(api):
    seen, answers = api
    enable()
    answers.extend([reply(""), reply('{"root_cause": "disk"}', model="deepseek-flash")])
    result = DeepSeekProvider().chat([{"role": "user", "content": "Answer in JSON."}], json_mode=True, max_tokens=500)
    assert len(seen) == 2 and body(seen[0])["response_format"] == {"type": "json_object"}
    assert "response_format" not in body(seen[1]) and body(seen[1])["max_tokens"] == 1000
    assert result["content"] == '{"root_cause": "disk"}'


# -- backup chain ------------------------------------------------------------------------------------------------

class Down:
    name, model = "ollama", "aiops-brain"

    def status(self):
        return {"available": False, "provider": "ollama", "message": "Ollama is not running"}

    def is_available(self):
        return False


def test_deepseek_answers_after_groq_on_masked_data(api, tmp_path, monkeypatch):
    seen, answers = api
    monkeypatch.setattr(cloud_answers, "DB_PATH", tmp_path / "backup.db")
    monkeypatch.setattr(backup, "_private_names", lambda: {"PC-TALHA"})
    monkeypatch.delenv("LLM_FALLBACK", raising=False)
    assert BACKUPS == ("ollama_cloud", "groq", "deepseek", "gemini") and backup_order() == list(BACKUPS)
    assert NAMES["deepseek"] == "DeepSeek" and is_cloud("deepseek")
    assert make_backup("deepseek").role == "backup" and make_backup("deepseek", role="review").role == "review"
    enable()
    monkeypatch.setenv("LLM_FALLBACK", "deepseek")
    answers.append(reply('{"root_cause": "disk full"}', model="deepseek-flash"))
    provider = BackupProvider(Down())
    assert provider.answering() == "deepseek"
    result = provider.chat([{"role": "user", "content": "PC-TALHA at 10.164.68.20 is slow; user talha@example.com"}], json_mode=True)
    assert result["provider"] == "deepseek" and result["backup_for"] == "ollama" and result["model"] == "deepseek-flash"
    sent = seen[0].content.decode()
    assert "PC-TALHA" not in sent and "10.164.68.20" not in sent and "talha@example.com" not in sent  # masked before it left
    assert cloud_answers.stats()["total"] == 1


# -- second opinion ----------------------------------------------------------------------------------------------

def test_deepseek_reviews_a_groq_answer_and_never_its_own(api, monkeypatch):
    seen, answers = api
    enable()
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.delenv("SECOND_OPINION_STANDINS", raising=False)

    def busy(_text, **_kwargs):
        raise HTTPException(502, "Provider unavailable")
    monkeypatch.setattr(ai_verifier, "_generate", busy)
    assert ai_verifier.reviewers("groq") == ["gemini", "deepseek", "ollama_cloud"]
    assert "deepseek" not in ai_verifier.reviewers("deepseek")
    answers.append(reply(VERDICT))
    opinion = ai_verifier.verify("diagnosis", "slow pc", {"checks": "PC-1 at 10.0.0.5"}, {"root_cause": "disk"}, names=("PC-1",), answered_by="groq")
    assert opinion["state"] == "done" and opinion["provider"] == "deepseek" and opinion["verdict"] == "agree"
    assert opinion["model"] == "deepseek-v4-pro" and opinion["stand_in_reason"] == "Gemini could not answer"
    sent = body(seen[0])
    assert sent["model"] == "deepseek-v4-pro" and sent["thinking"] == {"type": "enabled"}  # the reviewer model, thinking on
    assert "PC-1" not in seen[0].content.decode() and "10.0.0.5" not in seen[0].content.decode()
