"""Gemini second opinion: off by default, masked, advice only; plus the local-vs-VirusTotal/Hybrid Analysis cross-check.
All HTTP is mocked; no real key or provider is used."""
import asyncio
import json
import time

import httpx
import pytest
from fastapi import HTTPException

from backend import ai_verifier, chat_agent, intelligence as intel, intelligence_jobs as jobs, security_samples as samples
from backend import security_store as store
from backend.agent_brain import planner, session_store
from backend.agent_brain.executor import Target

K1, K2 = "g" * 39 + "1", "g" * 39 + "2"
SHA = "a" * 64
VERDICT = {"verdict": "disagree", "confidence": 0.8, "reason": "The evidence shows DNS works; the cause is the proxy.", "concerns": ["proxy not checked"]}


def enable(**extra):
    return intel.configure("gemini", {"api_key": K1, "enabled": True, "business_authorized": True,
                                      "use_basis": "Synthetic permission for mocked tests only", **extra})


def gemini_reply(payload=VERDICT, status=200):
    return {"status": status, "json": {"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]}}


@pytest.fixture
def transport(monkeypatch):
    client, calls, replies = httpx.Client, [], []

    def handle(req):
        calls.append(req)
        reply = replies.pop(0) if len(replies) > 1 else replies[0]
        return httpx.Response(reply["status"], json=reply.get("json"), headers=reply.get("headers", {}))

    monkeypatch.setattr(intel.httpx, "Client", lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs))
    return calls, replies


def test_it_is_off_until_enabled_and_then_sends_nothing(transport):
    calls, replies = transport
    replies.append(gemini_reply())
    assert ai_verifier.verify("chat", "q", {}, {"a": 1}) is None
    intel.configure("gemini", {"api_key": K1})  # a key alone is not permission
    assert ai_verifier.verify("chat", "q", {}, {"a": 1}) is None and calls == []


def test_settings_validate_the_model_and_refuse_file_submission():
    status = enable()
    assert status["enabled"] and status["policy"]["model"] == intel.DEFAULT_GEMINI_MODEL and K1 not in json.dumps(status)
    assert intel.configure("gemini", {"model": "gemini-3-flash"})["policy"]["model"] == "gemini-3-flash"
    for bad in ("gpt-4o", "gemini-x/../../keys", "../models"):
        with pytest.raises(HTTPException) as error:
            intel.configure("gemini", {"model": bad})
        assert error.value.status_code == 400
    with pytest.raises(HTTPException):
        intel.configure("gemini", {"upload_authorized": True})


def test_gemini_is_never_a_file_reputation_provider():
    enable()
    for call in (lambda: intel.get_file("gemini", SHA), lambda: jobs.enqueue("gemini", SHA), lambda: samples.stage("gemini", b"x")):
        with pytest.raises(HTTPException) as error:
            call()
        assert error.value.status_code == 404


def test_a_verdict_is_returned_and_names_are_masked(transport):
    calls, replies = transport
    replies.append(gemini_reply())
    enable(model="gemini-3-flash")
    evidence = {"host": "FINANCE-PC-07", "ip": "192.168.1.44", "mac": "AA:BB:CC:DD:EE:FF", "mail": "ali@corp.example",
                "path": "C:\\Users\\ali.khan\\Downloads\\x.exe", "linux": "/home/ali/x"}
    result = ai_verifier.verify("diagnosis", "internet down on FINANCE-PC-07", evidence, {"root_cause": "DNS"}, ("FINANCE-PC-07",))
    assert result["state"] == "done" and result["verdict"] == "disagree" and result["concerns"] == ["proxy not checked"]
    assert result["model"] == "gemini-3-flash" and "never changes anything" in result["note"]
    sent = calls[0]
    assert str(sent.url) == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash:generateContent"
    assert sent.headers["x-goog-api-key"] == K1 and K1 not in str(sent.url)
    body = sent.content.decode()
    for secret in ("FINANCE-PC-07", "192.168.1.44", "AA:BB:CC:DD:EE:FF", "ali@corp.example", "ali.khan", "/home/ali"):
        assert secret not in body
    assert "<device>" in body and "<ip>" in body and "responseSchema" in body


def test_a_bad_answer_or_provider_error_never_breaks_the_local_answer(transport):
    calls, replies = transport
    enable()
    replies.append(gemini_reply({"verdict": "maybe", "reason": "?"}))
    assert ai_verifier.verify("chat", "q", {}, {})["state"] == "unavailable"
    replies[:] = [{"status": 500, "json": {}}]
    assert ai_verifier.verify("chat", "q", {}, {})["state"] == "unavailable"
    replies[:] = [{"status": 404, "json": {}}]
    assert "model" in ai_verifier.verify("chat", "q", {}, {})["reason"]


def test_a_rate_limited_key_hands_over_to_the_next(transport):
    calls, replies = transport
    enable()
    intel.configure("gemini", {"add_api_key": K2})
    replies[:] = [{"status": 429, "json": {}, "headers": {"Retry-After": "30"}}, gemini_reply()]
    assert ai_verifier.verify("chat", "q", {}, {})["verdict"] == "disagree"
    assert [req.headers["x-goog-api-key"] for req in calls] == [K1, K2]


def test_connection_test_reports_the_model(transport):
    calls, replies = transport
    replies.append(gemini_reply({"verdict": "agree", "confidence": 1, "reason": "ok"}))
    enable()
    result = intel.test_connection("gemini")
    assert result["state"] == "completed" and intel.DEFAULT_GEMINI_MODEL in result["result"]["detail"]


def test_local_verdict_cross_check_with_virustotal_and_hybrid_analysis():
    flagged, clean, unknown = {"classification": "malicious"}, {"classification": "no_detections_reported"}, {"classification": "unknown"}
    assert ai_verifier.agreement("malicious", [flagged, unknown])["state"] == "match"
    assert ai_verifier.agreement("clean", [flagged])["state"] == "mismatch"
    assert ai_verifier.agreement("suspicious", [clean])["state"] == "mismatch"
    assert ai_verifier.agreement("clean", [clean])["state"] == "match"
    assert ai_verifier.agreement("clean", [unknown])["state"] == "no_evidence"  # unknown is never proof of safety
    assert ai_verifier.agreement("unknown", [flagged])["state"] == "no_evidence"


def test_hash_explanation_flags_a_mismatch(monkeypatch):
    from backend import ai_technician, workers
    store.state_set("report:virustotal:" + SHA, {"expires": time.time() + 100, "report": {"classification": "malicious", "stats": {"malicious": 9}}})
    monkeypatch.setattr(ai_technician, "is_ai_available", lambda: True)
    monkeypatch.setattr(ai_technician, "_schema_completion", lambda *a, **k: json.dumps({"verdict": "clean", "summary": "Looks fine", "evidence_refs": ["virustotal"], "next_steps": []}))

    async def run_now(func, *args):
        return func(*args)
    monkeypatch.setattr(workers, "run_ai", run_now)
    result = asyncio.run(intel.explain_hash(SHA))
    assert result["local_verdict"] == "clean" and result["agreement"]["state"] == "mismatch"
    assert result["second_opinion"] is None  # Gemini is off in this test


def test_chat_answer_carries_the_second_opinion_but_the_fix_card_is_unchanged(monkeypatch, tmp_path):
    monkeypatch.setattr(session_store, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(chat_agent, "turns", {})
    seen = []

    async def brain(messages, tools=None, **kwargs):
        if tools:
            return {"content": "done", "tool_calls": []}
        return {"content": json.dumps({"plain_explanation": "Restart the spooler", "fix": {"tool_id": "restart_service", "args": {"name": "Spooler"}}})}

    def verify(kind, question, evidence, answer, names=(), specialist=None, answered_by=None):
        seen.append((kind, names, specialist))
        return {"state": "done", "verdict": "disagree", "provider": "gemini", "model": "m", "reason": "r", "confidence": 0.5, "concerns": []}

    monkeypatch.setattr(chat_agent, "_chat", brain)
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", verify)
    target = Target("dev1", "Windows", "FINANCE-PC", "offline")
    turn = chat_agent.create_turn("printer not printing", target, None, {"source": "agent"}, [], False)
    asyncio.run(chat_agent.run_turn(turn))
    view = chat_agent.public(turn)
    # Gemini disagreed, so the local AI wrote the answer again and Gemini checked that one too.
    assert seen == [("chat", ("FINANCE-PC", "dev1"), "hardware"), ("chat_revised", ("FINANCE-PC", "dev1"), "hardware")]
    assert view["second_opinion"]["verdict"] == "disagree" and view["review"]["revised"] and view["state"] == "done"


def _quiet_planner(monkeypatch):
    monkeypatch.setattr(planner.session_store, "update_session", lambda session_id, **fields: None)
    monkeypatch.setattr(planner.session_store, "add_step", lambda *a, **k: {})
    monkeypatch.setattr(planner.events, "publish", lambda session_id, event: None)


def test_diagnosis_is_checked_before_it_is_shown_and_an_agreeing_review_changes_nothing(monkeypatch):
    _quiet_planner(monkeypatch)
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", lambda *a, **k: {"state": "done", "verdict": "agree", "provider": "gemini", "model": "m", "reason": "fits", "confidence": 0.9, "concerns": []})

    async def revise(review):
        pytest.fail("an agreeing review needs no revision")
    report = {"ai": {"model": "aiops-brain"}, "root_cause": "Disk full", "proposed_fixes": [{"tool_id": "clear_temp_files", "title": "Clear temp files"}]}
    shown, found = asyncio.run(planner._second_opinion("s1", Target("dev1", "Windows", "pc", "online"), "slow pc", report, [], [], None, revise))
    assert shown is report and shown["second_opinion"]["verdict"] == "agree" and "review" not in shown

    rules_only = {"root_cause": "Disk full"}  # a rule-based (instant) diagnosis has no AI answer to check
    shown, _ = asyncio.run(planner._second_opinion("s2", Target("dev1", "Windows", "pc", "online"), "slow pc", rules_only, [], [], None, revise))
    assert "second_opinion" not in shown


def disagree_then_agree(seen):
    def verify(kind, question, evidence, answer, names=(), specialist=None, answered_by=None):
        seen.append((kind, answer))
        verdict = "agree" if kind.endswith("_revised") else "disagree"
        return {"state": "done", "verdict": verdict, "provider": "gemini", "model": "m", "reason": f"{verdict} reason", "confidence": 0.8,
                "concerns": [] if verdict == "agree" else ["the proxy was never checked"]}
    return verify


def test_when_gemini_disagrees_the_local_ai_revises_the_diagnosis_and_gemini_checks_it_again(monkeypatch):
    _quiet_planner(monkeypatch)
    seen, reviews, fresh = [], [], []
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", disagree_then_agree(seen))

    async def revise(review):
        reviews.append(review)
        return {"ai": {"model": "aiops-brain"}, "root_cause": "Proxy misconfigured", "proposed_fixes": []}, fresh
    first = {"ai": {"model": "aiops-brain"}, "root_cause": "DNS down", "proposed_fixes": []}
    shown, found = asyncio.run(planner._second_opinion("s1", Target("dev1", "Windows", "pc", "online"), "no internet", first, [], [], None, revise))
    assert shown["root_cause"] == "Proxy misconfigured" and found is fresh
    assert [kind for kind, _ in seen] == ["diagnosis", "diagnosis_revised"] and seen[1][1]["root_cause"] == "Proxy misconfigured"
    assert shown["second_opinion"]["verdict"] == "agree"
    assert shown["review"] == {"revised": True, "first_verdict": "disagree", "first_reason": "disagree reason",
                               "first_concerns": ["the proxy was never checked"], "previous_answer": "DNS down"}
    # The local AI reads Gemini's points and its own first answer, and is told the evidence decides.
    assert "the proxy was never checked" in reviews[0] and "DNS down" in reviews[0] and "the evidence decides" in reviews[0]


def test_a_failed_revision_keeps_the_first_diagnosis(monkeypatch):
    _quiet_planner(monkeypatch)
    seen = []
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", disagree_then_agree(seen))

    async def fallback(review):  # the model timed out: _ai_report answered from the rules
        return {"ai": {"fallback": True}, "root_cause": "rules"}, []
    first = {"ai": {"model": "aiops-brain"}, "root_cause": "DNS down", "proposed_fixes": []}
    shown, _ = asyncio.run(planner._second_opinion("s1", Target("dev1", "Windows", "pc", "online"), "no internet", first, [], [], None, fallback))
    assert shown is first and shown["review"]["revised"] is False and shown["second_opinion"]["verdict"] == "disagree"
    assert [kind for kind, _ in seen] == ["diagnosis"]


def test_a_full_diagnosis_saves_only_the_reviewed_report(monkeypatch, tmp_path):
    """Through _diagnose: the report saved as "diagnosed" is the revised one, and the model saw Gemini's points."""
    from backend import task_queue
    from backend.agent_brain.eval_cases import CASES_BY_ID
    from backend.learning import model_builder, store as learning_store
    from test_accuracy import DISK_BLAMED, Scripted
    for module in (session_store, task_queue, learning_store):
        monkeypatch.setattr(module, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(model_builder, "LEARNED_DIR", tmp_path / "brain")
    monkeypatch.setattr(planner, "get_alerts", lambda *args, **kwargs: [])
    seen = []
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", disagree_then_agree(seen))
    memory = {**DISK_BLAMED, "cause": "F1", "root_cause": "Memory is 92% used by chrome.exe and the WSL/Docker VM.", "confidence": "high"}
    provider = Scripted(DISK_BLAMED, memory)
    monkeypatch.setattr(planner, "get_provider", lambda: provider)
    case = CASES_BY_ID["slow_memory_win"]
    session_id = session_store.create_session("dev1", "laptop", case["os_type"], case["issue"], None)
    target = Target("dev1", case["os_type"], "laptop")
    asyncio.run(planner._diagnose(session_store.get_session(session_id, include_steps=False), target, "fast", preset_evidence=case["evidence"]))
    saved = session_store.get_session(session_id)
    assert saved["status"] == "diagnosed" and saved["report"]["review"]["revised"] and saved["report"]["second_opinion"]["verdict"] == "agree"
    assert saved["report"]["root_cause"] == memory["root_cause"] and saved["report"]["review"]["previous_answer"]
    report_prompts = [call["messages"][-1]["content"] for call in provider.calls if call.get("json_mode")]
    assert len(report_prompts) == 2 and "the proxy was never checked" in report_prompts[1]
    assert "Review of your first diagnosis" not in report_prompts[0]


def test_agreement_score_per_specialist_shows_the_weakest_area(transport):
    calls, replies = transport
    enable()
    assert intel.policy("gemini")["per_minute"] == 5 and intel.policy("gemini")["per_day"] == 20  # the free tier's reported caps
    intel.configure("gemini", {"per_minute": 100})
    plan = [("network", "agree")] * 3 + [("network", "partly")] + [("hardware", "disagree")] * 2 + [("hardware", "agree")]
    for specialist, verdict in plan:
        replies[:] = [gemini_reply({**VERDICT, "verdict": verdict})]
        ai_verifier.verify("diagnosis", "q", {}, {}, specialist=specialist)
    replies[:] = [{"status": 500, "json": {}}]
    ai_verifier.verify("chat", "q", {}, {}, specialist="os")
    stats = ai_verifier.agreement_stats()
    rows = {row["id"]: row for row in stats["by_specialist"]}
    assert rows["network"]["agreement_rate"] == 0.88 and rows["hardware"]["agreement_rate"] == 0.33
    assert rows["os"]["judged"] == 0 and rows["os"]["unavailable"] == 1 and rows["os"]["agreement_rate"] is None
    assert stats["weakest"] == "hardware" and stats["overall"]["judged"] == 7 and stats["enabled"]
    with store.connect() as db:  # labels only: never the question, evidence or answers
        assert db.execute("SELECT COUNT(*) FROM second_opinions").fetchone()[0] == 8
        assert {len(row) for row in db.execute("SELECT * FROM second_opinions")} == {6}


def test_learning_stats_include_the_agreement_score(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from backend import main
    from backend.learning import store as learning_store
    monkeypatch.setattr(learning_store, "DB_PATH", tmp_path / "learn.db")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "check-pass-123")
    client = TestClient(main.app)
    client.post("/login", data={"password": "check-pass-123"}, follow_redirects=False)
    data = client.get("/api/learning/stats").json()["second_opinion"]
    assert data["overall"]["judged"] == 0 and data["weakest"] is None and data["enabled"] is False


def test_only_a_real_objection_starts_a_revision():
    done = {"state": "done", "reason": "r"}
    assert ai_verifier.needs_revision({**done, "verdict": "disagree", "concerns": []})
    assert ai_verifier.needs_revision({**done, "verdict": "partly", "concerns": ["cpu number misquoted"]})
    assert not ai_verifier.needs_revision({**done, "verdict": "partly", "concerns": []})  # nothing specific to fix
    assert not ai_verifier.needs_revision({**done, "verdict": "agree"})
    assert not ai_verifier.needs_revision({"state": "unavailable", "verdict": "disagree"}) and not ai_verifier.needs_revision(None)


def _chat_turn(monkeypatch, tmp_path, brain, verify):
    monkeypatch.setattr(session_store, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(chat_agent, "turns", {})
    monkeypatch.setattr(chat_agent, "_chat", brain)
    monkeypatch.setattr(ai_verifier, "enabled", lambda: True)
    monkeypatch.setattr(ai_verifier, "verify", verify)
    turn = chat_agent.create_turn("printer not printing", Target("dev1", "Windows", "FINANCE-PC", "offline"), None, {"source": "agent"}, [], False)
    asyncio.run(chat_agent.run_turn(turn))
    return turn, chat_agent.public(turn)


def test_chat_uses_the_revised_answer_and_tells_the_ai_what_gemini_said(monkeypatch, tmp_path):
    seen, prompts = [], []

    async def brain(messages, tools=None, **kwargs):
        if tools:
            return {"content": "done", "tool_calls": []}
        prompts.append(messages[-1]["content"])
        revised = "review_of_your_first_answer" in messages[-1]["content"]
        return {"content": json.dumps({"plain_explanation": "The proxy blocks it" if revised else "DNS is down"})}
    turn, view = _chat_turn(monkeypatch, tmp_path, brain, disagree_then_agree(seen))
    assert view["reply"]["plain_explanation"] == "The proxy blocks it" and view["second_opinion"]["verdict"] == "agree"
    assert view["review"]["revised"] and view["review"]["previous_answer"] == "DNS is down"
    assert "the proxy was never checked" in prompts[1] and [kind for kind, _ in seen] == ["chat", "chat_revised"]


def test_chat_keeps_the_first_answer_and_its_card_when_the_revision_fails(monkeypatch, tmp_path):
    from backend.llm import LLMUnavailableError
    calls = []

    async def brain(messages, tools=None, **kwargs):
        if tools:
            return {"content": "done", "tool_calls": []}
        calls.append(1)
        if len(calls) > 1:
            raise LLMUnavailableError("timed out")
        return {"content": json.dumps({"plain_explanation": "Restart the spooler"})}
    turn, view = _chat_turn(monkeypatch, tmp_path, brain, disagree_then_agree([]))
    assert view["state"] == "done" and view["reply"]["plain_explanation"] == "Restart the spooler"
    assert view["review"]["revised"] is False and view["second_opinion"]["verdict"] == "disagree"


def test_threat_explanation_is_revised_when_gemini_disagrees(monkeypatch):
    from backend import main
    seen, reviews = [], []
    monkeypatch.setattr(ai_verifier, "verify", disagree_then_agree(seen))

    def explain(analysis, think=False, review=None):
        reviews.append(review)
        return {"summary": "T2 matters most", "priorities": [{"finding_id": "T2", "why": "running from Temp"}], "next_steps": [], "source": "ai"}
    monkeypatch.setattr(main, "explain_threats", explain)
    first = {"summary": "T1 matters most", "priorities": [], "next_steps": [], "source": "ai"}
    analysis = {"findings": [{"id": "T1", "title": "a"}, {"id": "T2", "title": "b"}]}
    result = main._reviewed_threat_explanation(Target("dev1", "Windows", "pc", "online"), analysis, False, first)
    assert result["summary"] == "T2 matters most" and result["review"]["previous_answer"] == "T1 matters most"
    assert "the proxy was never checked" in reviews[0] and [kind for kind, _ in seen] == ["threat_analysis", "threat_analysis_revised"]


def test_the_agreement_score_counts_first_answers_and_shows_revisions_apart(transport):
    calls, replies = transport
    enable()
    intel.configure("gemini", {"per_minute": 100})
    for kind, verdict in (("diagnosis", "disagree"), ("diagnosis_revised", "agree"), ("chat", "agree")):
        replies[:] = [gemini_reply({**VERDICT, "verdict": verdict})]
        ai_verifier.verify(kind, "q", {}, {}, specialist="network")
    stats = ai_verifier.agreement_stats()
    assert stats["overall"]["judged"] == 2 and stats["overall"]["agreement_rate"] == 0.5
    assert stats["after_revision"]["agree"] == 1 and {row["id"] for row in stats["by_kind"]} == {"diagnosis", "diagnosis_revised", "chat"}
