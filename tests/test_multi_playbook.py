"""Several common problems picked for one diagnosis: their checks run together, and fixes, findings, tips and the
specialist follow the problems picked."""

import asyncio

import pytest

from backend import main, task_queue
from backend.agent_brain import session_store, specialists
from backend.agent_brain.executor import Target
from backend.agent_brain.playbooks import (MAX_COMBINED, baseline_tools, filter_relevant_fixes, get_playbook, is_complaint, is_related,
                                           playbook_ids, playbook_tips, relevant_fixes)


def test_ids_are_cleaned_in_the_order_picked():
    assert playbook_ids(["printer", "no_internet", "printer", "made_up"]) == ["printer", "no_internet"]
    assert playbook_ids("disk_full+printer") == ["disk_full", "printer"]
    assert playbook_ids(["slow_pc", "printer", "disk_full", "audio"]) == ["slow_pc", "printer", "disk_full"][:MAX_COMBINED]
    assert playbook_ids(None) == [] and playbook_ids("") == []


def test_one_playbook_is_unchanged_and_several_combine():
    assert get_playbook("printer")["id"] == "printer" and "members" not in get_playbook("printer")
    assert get_playbook("made_up") is None
    combo = get_playbook("printer+no_internet")
    assert combo["id"] == "printer+no_internet" and combo["title"] == "Printer not working + No / slow internet"
    tools = [tool_id for tool_id, _ in baseline_tools(combo, "Windows")]
    assert {"printer_status", "check_internet", "wifi_status"} <= set(tools)
    keys = [(tool_id, tuple(sorted(args.items()))) for tool_id, args in baseline_tools(combo, "Windows")]
    assert len(keys) == len(set(keys))  # each check runs once


def test_fixes_and_findings_follow_every_problem_picked():
    combo = get_playbook(["printer", "disk_full"])
    assert relevant_fixes(combo) == {"clear_print_queue", "restart_service", "clear_temp_files", "empty_recycle_bin", "clear_windows_update_cache"}
    fixes = [{"tool_id": "clear_print_queue"}, {"tool_id": "clear_temp_files"}, {"tool_id": "renew_ip"}]
    assert [fix["tool_id"] for fix in filter_relevant_fixes(fixes, combo)] == ["clear_print_queue", "clear_temp_files"]
    assert is_related({"key": "print_queue_stuck"}, combo) and is_related({"key": "disk_full:C"}, combo)
    assert not is_related({"key": "wifi_weak"}, combo)
    assert is_complaint(combo)
    # A check-up inside the mix means every fix and finding may matter.
    checkup = get_playbook(["printer", "full_checkup"])
    assert relevant_fixes(checkup) is None and not is_complaint(checkup) and is_related({"key": "wifi_weak"}, checkup)


def test_specialist_and_tips():
    assert specialists.route(get_playbook("no_internet+wifi_drops"))["id"] == specialists.route(get_playbook("no_internet"))["id"] != "general"
    assert specialists.route(get_playbook("no_internet+printer"))["id"] == "general"
    titles = [tip["title"] for tip in playbook_tips(get_playbook("disk_full+slow_pc"), "Windows")]
    assert len(titles) == len(set(titles))
    first_generic = titles.index("Restart the computer")
    assert titles.index("Remove large files you no longer need") < first_generic
    assert titles.index("Close programs you are not using") < first_generic


@pytest.fixture
def start(tmp_path, monkeypatch):
    for module in (session_store, task_queue):
        monkeypatch.setattr(module, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(main, "resolve_target", {"a": Target("a", "Windows", "laptop a")}.get)

    async def fake_run_diagnosis(session_id, mode=None, preset_evidence=None):
        return None

    monkeypatch.setattr(main, "run_diagnosis", fake_run_diagnosis)

    def run(payload):
        async def scenario():
            reply = await main.start_troubleshoot({"issue": "printer and internet", "device_ids": ["a"], **payload})
            await asyncio.sleep(0)
            session_store.update_session(reply["session_id"], status="diagnosed")  # free the device for the next start
            return session_store.get_session(reply["session_id"], include_steps=False)["playbook_id"]
        return asyncio.run(scenario())
    return run


def test_api_stores_the_problems_picked(start):
    assert start({"playbook_ids": ["printer", "no_internet", "bogus"]}) == "printer+no_internet"
    assert start({"playbook_id": "printer"}) == "printer"  # older clients
    assert start({"playbook_ids": []}) is None
