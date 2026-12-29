"""Backup-AI keys and the decision board (docs/13): Ollama cloud as a backup brain and stand-in reviewer, Hugging Face
for model checks, the Groq status fix, gates that can only lower confidence, and the meaning match at intake."""
import asyncio
import json

import httpx
import pytest
from fastapi import HTTPException

from backend import ai_verifier, intelligence as intel
from backend.agent_brain import decision_board, planner, playbooks
from backend.llm import LLMModelError, LLMUnavailableError, backup, catalog, is_cloud
from backend.llm.groq_provider import GroqProvider
from backend.llm.ollama_cloud_provider import OllamaCloudProvider

KEY = "k" * 57
HF_KEY = "hf_" + "x" * 34
BASIS = "Synthetic permission for mocked tests only"


def enable(provider, key=KEY, **extra):
    intel.configure(provider, dict(api_key=key, enabled=True, business_authorized=True, use_basis=BASIS, **extra))


@pytest.fixture
def cloud(monkeypatch):
    """A mocked ollama.com / huggingface.co: `answers` is a list of (status, json) replies, `seen` the requests."""
    client, seen, answers = httpx.Client, [], []

    def handle(request):
        seen.append(request)
        status, body = answers.pop(0) if answers else (200, {})
        return httpx.Response(status, json=body)

    monkeypatch.setattr(intel.httpx, "Client", lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs))
    return seen, answers


# -- key vault ---------------------------------------------------------------------------------------------------

def test_ai_accounts_use_the_vault_never_receive_files_and_check_the_model_id():
    enable("ollama_cloud")
    data = intel.status("ollama_cloud")
    assert data["configured"] and data["enabled"] and data["policy"]["model"] == "gpt-oss:120b" and KEY not in json.dumps(data)
    with pytest.raises(HTTPException, match="never receives files"):
        intel.configure("ollama_cloud", {"upload_authorized": True})
    with pytest.raises(HTTPException, match="Ollama cloud model id"):
        intel.configure("ollama_cloud", {"model": "rm -rf /"})
    intel.configure("ollama_cloud", {"model": "glm-5.3"})
    assert intel.model_id("ollama_cloud") == "glm-5.3"
    with pytest.raises(HTTPException, match="file-reputation"):
        intel.reputation_provider("huggingface")


def test_no_credits_is_not_a_bad_key_and_rests_the_account_for_an_hour(cloud):
    seen, answers = cloud
    enable("ollama_cloud")
    answers.append((402, {"error": "Add usage credits"}))
    with pytest.raises(HTTPException) as error:
        intel.request("ollama_cloud", "POST", "/api/chat", json={"model": "gpt-oss:120b"}, timeout=90)
    assert error.value.status_code == 402 and seen[0].headers["authorization"] == f"Bearer {KEY}"
    assert 3500 < intel.out_of_credits("ollama_cloud") <= 3600
    assert not intel.policy("ollama_cloud").get("backoff")  # the key itself stays usable
    status = OllamaCloudProvider().status()
    assert not status["available"] and status["state"] == "no_credits" and "ollama.com/plans" in status["message"]


def test_settings_test_reports_no_credits_in_plain_words(cloud):
    _seen, answers = cloud
    enable("ollama_cloud")
    answers.append((402, {"error": "Add usage credits"}))
    result = intel.test_ai_account("ollama_cloud")
    assert result["state"] == "failed" and "no credits" in result["result"]["detail"]
    enable("huggingface", key=HF_KEY)
    answers.append((200, {"type": "user", "auth": {"accessToken": {"role": "fineGrained"}}}))
    result = intel.test_ai_account("huggingface")
    assert result["state"] == "completed" and "fineGrained" in result["result"]["detail"] and HF_KEY not in json.dumps(result)


# -- Ollama cloud provider ---------------------------------------------------------------------------------------

def test_ollama_cloud_is_off_until_set_up_then_answers_in_the_normal_format(cloud):
    seen, answers = cloud
    assert OllamaCloudProvider().status()["state"] == "off" and is_cloud("ollama_cloud")
    enable("ollama_cloud")
    answers.append((200, {"message": {"content": '{"root_cause": "x"}', "tool_calls": [{"function": {"name": "check_internet", "arguments": "{}"}}]},
                          "prompt_eval_count": 10, "eval_count": 5, "done_reason": "stop"}))
    reply = OllamaCloudProvider().chat([{"role": "user", "content": "q"}], json_mode={"type": "object"}, max_tokens=300, think=False)
    body = json.loads(seen[0].content)
    assert body["think"] == "low" and body["format"] == {"type": "object"} and body["options"]["num_predict"] == 2048  # gpt-oss needs room to think
    assert reply["content"] == '{"root_cause": "x"}' and reply["tool_calls"][0]["name"] == "check_internet" and reply["model"] == "gpt-oss:120b"


def test_ollama_cloud_errors_become_provider_errors(cloud):
    _seen, answers = cloud
    enable("ollama_cloud")
    answers.append((402, {"error": "Add usage credits"}))
    with pytest.raises(LLMUnavailableError, match="no credits"):
        OllamaCloudProvider().chat([{"role": "user", "content": "q"}])
    intel.configure("ollama_cloud", {"model": "unknown-model"})
    answers.append((404, {"error": "model not found"}))
    with pytest.raises(LLMModelError, match="model id"):
        OllamaCloudProvider().chat([{"role": "user", "content": "q"}])


def test_a_refused_schema_is_retried_as_plain_json(cloud):
    seen, answers = cloud
    enable("ollama_cloud")
    intel.configure("ollama_cloud", {"model": "glm-5.3"})
    answers.extend([(400, {"error": "invalid format"}), (200, {"message": {"content": "{}"}})])
    OllamaCloudProvider().chat([{"role": "user", "content": "q"}], json_mode={"type": "object"}, think=True)
    first, second = json.loads(seen[0].content), json.loads(seen[1].content)
    assert first["format"] == {"type": "object"} and first["think"] is True
    assert second["format"] == "json" and "think" not in second


# -- backup chain and Groq status --------------------------------------------------------------------------------

class Fake:
    def __init__(self, name, available=True, error=None):
        self.name, self.available, self.error, self.model, self.sent = name, available, error, f"{name}-model", []

    def status(self):
        return {"available": self.available, "provider": self.name, "model": self.model, "state": "ready" if self.available else "off", "message": "m"}

    def is_available(self):
        return self.available

    def chat(self, messages, **kwargs):
        self.sent.append(messages)
        if self.error:
            raise self.error
        return {"content": json.dumps({"verdict": "agree", "confidence": 0.9, "reason": "fits"}), "model": self.model, "tool_calls": []}


def test_ollama_cloud_comes_first_and_the_last_answer_is_remembered(tmp_path, monkeypatch):
    from backend.learning import cloud_answers
    monkeypatch.setattr(cloud_answers, "DB_PATH", tmp_path / "b.db")
    monkeypatch.setattr(backup, "_private_names", lambda: set())
    monkeypatch.delenv("LLM_FALLBACK", raising=False)
    provider = backup.BackupProvider(Fake("ollama", available=False))
    provider._backups = {"ollama_cloud": Fake("ollama_cloud", error=LLMUnavailableError("no credits")), "groq": Fake("groq"), "gemini": Fake("gemini")}
    reply = provider.chat([{"role": "user", "content": "q"}])
    assert reply["provider"] == "groq" and provider._backups["ollama_cloud"].sent  # tried first, then Groq answered
    assert backup.last_answer()["provider"] == "groq" and backup.last_answer()["backup_for"] == "ollama"
    assert provider.backup("groq") is provider._backups["groq"] and provider.backup("nonsense") is None


def test_groq_reports_unavailable_while_every_key_rests(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "g" * 40)
    monkeypatch.delenv("GROQ_API_KEYS", raising=False)
    provider = GroqProvider()
    assert provider.status()["available"] and provider.status()["state"] == "ready"
    provider._rest("g" * 40, 120)
    status = provider.status()
    assert not status["available"] and status["state"] == "resting" and 100 < status["retry_in_seconds"] <= 120
    monkeypatch.delenv("GROQ_API_KEY")
    assert GroqProvider().status()["state"] == "off"


# -- second opinion: stand-ins -----------------------------------------------------------------------------------

@pytest.fixture
def reviewers_setup(monkeypatch):
    stand_ins = {"deepseek": Fake("deepseek", available=False), "ollama_cloud": Fake("ollama_cloud", available=False), "groq": Fake("groq")}
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "_standin", lambda name: stand_ins[name])
    monkeypatch.delenv("SECOND_OPINION_STANDINS", raising=False)
    return stand_ins


def test_a_stand_in_reviews_when_gemini_cannot(monkeypatch, reviewers_setup):
    def busy(_text, **_kwargs):
        raise HTTPException(502, "Provider unavailable")
    monkeypatch.setattr(ai_verifier, "_generate", busy)
    opinion = ai_verifier.verify("diagnosis", "slow pc", {"checks": "PC-1 at 10.0.0.5"}, {"root_cause": "disk"}, names=("PC-1",), answered_by="ollama")
    assert opinion["state"] == "done" and opinion["provider"] == "groq" and opinion["stand_in_reason"] == "Gemini could not answer"
    sent = json.dumps(reviewers_setup["groq"].sent)
    assert "PC-1" not in sent and "10.0.0.5" not in sent  # masked before any cloud reviewer


def test_the_author_never_reviews_itself_and_unset_stand_ins_stay_quiet(monkeypatch, reviewers_setup):
    monkeypatch.setattr(ai_verifier, "_generate", lambda *a, **k: pytest.fail("Gemini must not review its own answer"))
    opinion = ai_verifier.verify("chat", "q", {}, {"a": 1}, answered_by="gemini")
    assert opinion["provider"] == "groq" and opinion["stand_in_reason"] == "Gemini wrote this answer itself"
    # Groq wrote it, Ollama cloud is not set up and Gemini wrote nothing: only Gemini may review; Groq never.
    assert ai_verifier.reviewers("groq") == ["gemini", "deepseek", "ollama_cloud"]
    reviewers_setup["groq"].available = False
    assert ai_verifier.verify("chat", "q", {}, {}, answered_by="gemini") is None  # nobody else could review
    monkeypatch.setenv("SECOND_OPINION_STANDINS", "off")
    assert ai_verifier.reviewers("ollama") == ["gemini"]


def test_every_reviewer_failing_is_reported_once(monkeypatch, reviewers_setup):
    monkeypatch.setattr(ai_verifier, "_generate", lambda *a, **k: (_ for _ in ()).throw(HTTPException(429, "Request budget reached")))
    reviewers_setup["groq"].error = LLMUnavailableError("rate limited")
    opinion = ai_verifier.verify("diagnosis", "q", {}, {}, answered_by="ollama")
    assert opinion["state"] == "unavailable" and "Gemini: Request budget reached" in opinion["reason"] and "Groq: rate limited" in opinion["reason"]


# -- decision board ----------------------------------------------------------------------------------------------

OK, FAIL = {"ok": True, "summary": "fine"}, {"ok": False, "summary": "agent too old"}


def test_evidence_gate_caps_confidence_and_never_raises_it():
    report = {"confidence": "high"}
    assert decision_board.cap_for_evidence(report, [("a", {}, FAIL), ("b", {}, FAIL), ("c", {}, OK)]) and report["confidence"] == "medium"
    assert decision_board.cap_for_evidence(report, [("a", {}, FAIL)]) and report["confidence"] == "low"
    low = {"confidence": "low"}
    assert not decision_board.cap_for_evidence(low, [("a", {}, OK)]) and low["confidence"] == "low"


def test_review_runs_only_when_it_matters():
    local_high = {"confidence": "high", "proposed_fixes": [], "ai": {"provider": "ollama"}}
    assert decision_board.review_reason(local_high) is None
    assert decision_board.review_reason({**local_high, "confidence": "medium"}) == "confidence is medium"
    assert decision_board.review_reason({**local_high, "proposed_fixes": [{"tool_id": "flush_dns"}]}) == "a solution would change the device"
    assert decision_board.review_reason({**local_high, "ai": {"provider": "groq", "backup_for": "ollama"}}) == "a backup AI wrote it"


def test_a_disagreeing_reviewer_lowers_confidence_and_asks_for_a_technician():
    report = {"confidence": "high", "review": {"revised": True}, "escalation": None}
    decision_board.apply_review(report, {"state": "done", "verdict": "disagree"})
    assert report["confidence"] == "low" and report["needs_technician"] and "even after the revision" in report["confidence_note"]
    assert any("technician" in reason for reason in report["escalation"]["reasons"])
    partly = {"confidence": "high"}
    decision_board.apply_review(partly, {"state": "done", "verdict": "partly"})
    assert partly["confidence"] == "medium" and not partly.get("needs_technician")
    agree = {"confidence": "low"}
    decision_board.apply_review(agree, {"state": "done", "verdict": "agree"})
    assert agree["confidence"] == "low"  # agreement never raises confidence
    unavailable = {"confidence": "high"}
    decision_board.apply_review(unavailable, {"state": "unavailable", "verdict": "disagree"})
    assert unavailable["confidence"] == "high"


def test_the_board_lists_every_gate_in_order():
    report = {"confidence": "medium", "ai_confidence": "high", "grounded_confidence": "medium", "confidence_note": "the finding is only medium",
              "ai": {"provider": "groq", "backup_for": "ollama", "model": "gpt-oss"}, "cause_finding": "ram_high", "related_findings": ["ram_high"],
              "other_findings": [], "similar_cases": [{"match": "meaning"}], "review_gate": {"state": "ran", "reason": "confidence is medium"},
              "second_opinion": {"state": "done", "verdict": "agree", "provider": "gemini"}}
    board = decision_board.build(report, playbook=playbooks.get_playbook("slow_pc"), intake={"source": "meaning", "similarity": 0.71},
                                 evidence=[("top_processes", {}, OK)], found=[{"key": "ram_high", "title": "Memory almost full", "severity": "medium"}])
    assert [gate["id"] for gate in board["gates"]] == ["intake", "evidence", "rules", "past_cases", "ai", "grounding", "review"]
    states = {gate["id"]: gate["state"] for gate in board["gates"]}
    assert states == {"intake": "passed", "evidence": "passed", "rules": "passed", "past_cases": "used", "ai": "answered", "grounding": "capped", "review": "agree"}
    assert "by meaning" in board["gates"][0]["summary"] and "backup" in board["gates"][4]["summary"]
    assert [step["confidence"] for step in board["confidence_trail"]] == ["high", "medium", "medium"] and board["decided_by"] == "ai"
    compact = decision_board.compact(board)
    assert compact["gates"][0] == {"id": "intake", "state": "passed", "summary": board["gates"][0]["summary"]}


# -- intake: meaning match ---------------------------------------------------------------------------------------

def fake_embeddings(monkeypatch, vectors_by_text):
    from backend.learning import vectors
    monkeypatch.setattr(playbooks, "_meaning_cache", {})
    monkeypatch.setattr(vectors, "embed", lambda texts: [vectors_by_text.get(text, [0.0, 0.0, 1.0]) for text in texts])


def test_a_complaint_without_shared_words_is_matched_by_meaning(monkeypatch):
    printer = next(item for item in playbooks.MEANING_CANDIDATES if item["id"] == "printer")
    fake_embeddings(monkeypatch, {"chhapai nahi ho rahi": [1.0, 0.0, 0.0], playbooks.meaning_text(printer): [0.95, 0.31, 0.0]})
    match, similarity = playbooks.match_by_meaning("chhapai nahi ho rahi")
    assert match["id"] == "printer" and similarity > 0.9
    picked, intake = asyncio.run(planner.intake_playbook(None, "chhapai nahi ho rahi"))
    assert picked["id"] == "printer" and intake["source"] == "meaning"
    assert asyncio.run(planner.intake_playbook("audio", "chhapai nahi ho rahi"))[1] == {"source": "picked"}
    assert asyncio.run(planner.intake_playbook(None, "printer is stuck"))[1] == {"source": "keywords"}


def test_an_unclear_or_close_call_runs_the_general_checks(monkeypatch):
    printer = next(item for item in playbooks.MEANING_CANDIDATES if item["id"] == "printer")
    audio = next(item for item in playbooks.MEANING_CANDIDATES if item["id"] == "audio")
    fake_embeddings(monkeypatch, {"kuch theek nahi": [1.0, 0.0, 0.0], playbooks.meaning_text(printer): [0.8, 0.6, 0.0],
                                  playbooks.meaning_text(audio): [0.79, 0.61, 0.0]})
    assert playbooks.match_by_meaning("kuch theek nahi")[0] is None  # too close between printer and audio
    from backend.learning import vectors
    monkeypatch.setattr(vectors, "embed", lambda texts: None)  # embedding model not there
    monkeypatch.setattr(playbooks, "_meaning_cache", {})
    assert playbooks.match_by_meaning("kuch theek nahi") == (None, None)
    assert asyncio.run(planner.intake_playbook(None, "kuch theek nahi")) == (None, None)


def test_vector_eval_prefers_no_wrong_pick_and_a_threshold_no_different_pair_reaches():
    from backend.learning import vector_eval
    rows = [("printer", [("printer", 0.80), ("audio", 0.50)]),  # clear
            (None, [("audio", 0.58), ("printer", 0.40)]),  # unrelated, fairly close: must stay unpicked
            ("audio", [("audio", 0.66), ("printer", 0.65)])]  # close call
    best, grid = vector_eval.tune_playbooks(rows)
    assert best["wrong"] == 0 and best["right"] >= 1 and len(grid) == len(vector_eval.MIN_GRID) * len(vector_eval.MARGIN_GRID)
    assert vector_eval.pick(rows[0][1], best["min"], best["margin"]) == "printer"
    assert vector_eval.pick(rows[1][1], best["min"], best["margin"]) is None
    similarity = vector_eval.tune_similarity([0.90, 0.85, 0.65], [0.60, 0.70])
    assert similarity["threshold"] == 0.71 and similarity["same_pass"] == 2 and similarity["different_pass"] == 0


def test_vector_eval_uses_local_embeddings_only_and_says_when_they_are_missing(monkeypatch):
    from backend.learning import vector_eval, vectors
    ids = [item["id"] for item in playbooks.MEANING_CANDIDATES]
    by_text = {playbooks.meaning_text(item): item["id"] for item in playbooks.MEANING_CANDIDATES}
    by_text.update({text: expected for text, expected in vector_eval.LABELLED})

    def embed(texts):
        assert len(texts) <= vector_eval.BATCH
        return [[1.0 if by_text.get(text) == pid else 0.0 for pid in ids] + [0.0 if text in by_text else 1.0] for text in texts]

    monkeypatch.setattr(vectors, "embed", embed)
    result = vector_eval.run()
    assert result["ok"] and result["playbook"]["wrong"] == 0 and result["playbook"]["right"] == len(vector_eval.LABELLED)
    assert set(result["env"]) == {"PLAYBOOK_MEANING_MIN", "PLAYBOOK_MEANING_MARGIN", "VECTOR_MIN_SIMILARITY"}
    monkeypatch.setattr(vectors, "embed", lambda texts: None)
    assert vector_eval.run()["ok"] is False and vector_eval.main([]) == 1


# -- Hugging Face models -----------------------------------------------------------------------------------------

def hub(monkeypatch, info):
    monkeypatch.setattr(catalog, "_hub_get", lambda path: info)


def test_a_hub_model_is_checked_before_ollama_downloads_it(monkeypatch):
    hub(monkeypatch, {"siblings": [{"rfilename": "m-Q4_K_M.gguf", "size": 2_000_000_000}, {"rfilename": "m-Q8_0.gguf", "size": 4_000_000_000},
                                   {"rfilename": "mmproj.gguf", "size": 1}], "tags": ["license:apache-2.0"]})
    entry = catalog.check_hf_model("hf.co/someone/model-GGUF")
    assert entry["size_gb"] == 2.0 and entry["commercial"] is True and entry["custom"]
    assert catalog.check_hf_model("hf.co/someone/model-GGUF:Q8_0")["size_gb"] == 4.0
    with pytest.raises(ValueError, match="No .gguf file with 'Q2_K'"):
        catalog.check_hf_model("hf.co/someone/model-GGUF:Q2_K")
    with pytest.raises(ValueError, match="hf.co/<owner>/<repo>"):
        catalog.check_hf_model("https://evil.example/model")
    hub(monkeypatch, {"gated": "manual", "siblings": [{"rfilename": "m.gguf"}]})
    with pytest.raises(ValueError, match="gated"):
        catalog.check_hf_model("hf.co/someone/model-GGUF")
    hub(monkeypatch, {"siblings": [{"rfilename": "model.safetensors"}], "cardData": {"license": "llama3.2"}})
    with pytest.raises(ValueError, match="no .gguf"):
        catalog.check_hf_model("hf.co/someone/model")


def test_the_pull_api_remembers_a_checked_hub_model(monkeypatch, tmp_path):
    from backend import main
    saved = {}
    monkeypatch.setattr(catalog, "get_setting", lambda key: saved.get(key))
    monkeypatch.setattr(catalog, "set_setting", lambda key, value: saved.__setitem__(key, value))
    hub(monkeypatch, {"siblings": [{"rfilename": "x-Q4_K_M.gguf", "size": 1_000_000_000}], "cardData": {"license": "llama3.2"}})
    started = []
    monkeypatch.setattr(main, "_ollama_provider", lambda: type("P", (), {"host": "http://ollama:11434"})())
    monkeypatch.setattr(catalog, "start_pull", lambda host, name: started.append(name) or True)
    assert main.llm_catalog is catalog
    result = main.ai_pull_model({"model": "hf.co/someone/tiny-GGUF"})
    assert result == {"model": "hf.co/someone/tiny-GGUF", "started": True} and started == ["hf.co/someone/tiny-GGUF"]
    assert catalog.known_model("HF.CO/someone/tiny-gguf")["commercial"] is None  # a custom licence needs a person to read it
    with pytest.raises(HTTPException) as error:
        main.ai_pull_model({"model": "qwen9:99b"})
    assert error.value.status_code == 400
