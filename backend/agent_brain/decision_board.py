"""Decision board: how one diagnosis was decided, gate by gate (docs/13-backup-ai-keys-and-decision-board.md).

Each gate may only decide what its evidence supports, and confidence may only go DOWN when a later gate disagrees,
never up on a model's say-so:

  0 Intake        which common problem(s) the complaint is (picked by the user, matched by words, or by meaning)
  1 Evidence      the read-only checks: how many ran, which failed (no check ran: low; most failed: medium at most)
  2 Rules         deterministic findings: does one of them explain the complaint?
  3 Past cases    similar solved tickets and fixes that worked before (hints, never proof)
  4 AI brain      which AI wrote the diagnosis (local, a backup, or none: rules only), then grounding against the findings
  5 Review        a second AI checks it (only when it matters); disagreement lowers confidence and asks for a technician
  6-8             a person approves a fix, the same checks run again, and only a verified fix teaches the AI;
                  those happen later, so the dashboard reads them from the live session

Rules only: the board is computed from data the diagnosis already holds and never spends an AI call. It is stored
in the report (report["decision_board"]) and in the decisions folder with the diagnosis.
"""

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


def _cap(report, cap, why):
    """Lower the confidence to `cap` (never raise it); True when it changed."""
    if CONFIDENCE_RANK.get(report.get("confidence"), 1) > CONFIDENCE_RANK[cap]:
        report["confidence"] = cap
        report["confidence_note"] = why
        return True
    return False


# -- gates that change the report -------------------------------------------------------------------------------

def evidence_counts(evidence):
    ran = len(evidence or [])
    failed = sorted({tool_id for tool_id, _args, result in evidence or [] if not (isinstance(result, dict) and result.get("ok"))})
    failed_runs = sum(1 for _tool, _args, result in evidence or [] if not (isinstance(result, dict) and result.get("ok")))
    return ran, failed_runs, failed


def cap_for_evidence(report, evidence):
    """Gate 1: a diagnosis is only as sure as the checks behind it."""
    ran, failed_runs, _failed = evidence_counts(evidence)
    if ran and failed_runs == ran:
        return _cap(report, "low", "no check could run on the device, so nothing was measured")
    if ran and failed_runs * 2 > ran:
        return _cap(report, "medium", f"{failed_runs} of {ran} checks could not run, so the evidence is incomplete")
    return False


def review_reason(report):
    """Gate 5 trigger: why a second AI should check this diagnosis, or None when it is not needed (high confidence
    backed by the checks, written by the local AI, and nothing that would change the device)."""
    if report.get("confidence") != "high":
        return f"confidence is {report.get('confidence') or 'unknown'}"
    if report.get("proposed_fixes"):
        return "a solution would change the device"
    if (report.get("ai") or {}).get("backup_for"):
        return "a backup AI wrote it"
    return None


def apply_review(report, opinion):
    """Gate 5 result: the reviewer can lower confidence, never raise it. Still disagreeing (after the one revision the
    loop allows) means the AIs cannot settle it from this evidence: a technician should look."""
    verdict = (opinion or {}).get("verdict") if (opinion or {}).get("state") == "done" else None
    revised = bool((report.get("review") or {}).get("revised"))
    if verdict == "disagree":
        _cap(report, "low", "the reviewing AI disagrees" + (" even after the revision" if revised else ""))
        report["needs_technician"] = True
        escalation = report.get("escalation") or {"reasons": [], "note": "A technician should look before anything is changed."}
        reason = "The diagnosing AI and the reviewing AI disagree on this evidence; a technician should decide."
        if reason not in escalation["reasons"]:
            escalation["reasons"].append(reason)
        report["escalation"] = escalation
    elif verdict == "partly":
        _cap(report, "medium", "the reviewing AI only partly agrees")
    return report


# -- the board ---------------------------------------------------------------------------------------------------

INTAKE_LABELS = {"picked": "picked by you", "keywords": "matched by its words", "meaning": "matched by meaning (no shared words)"}


def _gate(gate_id, title, state, summary, **extra):
    return {"id": gate_id, "title": title, "state": state, "summary": summary, **{key: value for key, value in extra.items() if value is not None}}


def _intake(playbook, intake):
    source = (intake or {}).get("source")
    if not playbook:
        return _gate("intake", "Intake", "general", "No common problem matched, so general checks ran. Pick up to 3 common problems for targeted checks.")
    titles = " + ".join(item["title"] for item in playbook.get("members") or [playbook])
    similarity = (intake or {}).get("similarity")
    return _gate("intake", "Intake", "passed", f"{titles} ({INTAKE_LABELS.get(source, 'matched')})", source=source,
                 similarity=round(similarity, 3) if similarity is not None else None)


def _evidence(evidence):
    ran, failed_runs, failed = evidence_counts(evidence)
    if not ran:
        return _gate("evidence", "Evidence", "failed", "No check ran on the device.")
    if failed_runs == ran:
        return _gate("evidence", "Evidence", "failed", f"None of the {ran} checks could run (device offline or agent too old?).", failed=failed)
    if failed_runs:
        return _gate("evidence", "Evidence", "partial", f"{ran - failed_runs} of {ran} read-only checks ran; could not run: {', '.join(failed[:4])}.", failed=failed)
    return _gate("evidence", "Evidence", "passed", f"All {ran} read-only checks ran.")


def _rules(report, found):
    found = found or []
    by_key = {item["key"]: item for item in found}
    cause = by_key.get(report.get("cause_finding"))
    related, other = report.get("related_findings") or [], report.get("other_findings") or []
    if not found:
        return _gate("rules", "Rules", "clear", "The rules found no problem in the checks.")
    detail = f"{len(found)} finding(s): {len(related)} can explain the complaint, {len(other)} are separate problems."
    if cause:
        decided = str(report.get("root_cause_source") or "").startswith("rules") or report.get("mode") == "instant" or (report.get("ai") or {}).get("fallback")
        return _gate("rules", "Rules", "decided" if decided else "passed",
                     f"{detail} Cause backed by: {cause['title']} ({cause.get('severity', 'medium')}).", cause=cause["title"])
    return _gate("rules", "Rules", "passed", detail + " None of them was named as the cause.")


def _past_cases(report, learned):
    similar = report.get("similar_cases") or []
    learned = learned or []
    if not similar and not learned:
        return _gate("past_cases", "Past cases", "none", "No similar solved ticket yet.")
    parts = []
    if similar:
        by_meaning = sum(1 for case in similar if case.get("match") == "meaning")
        parts.append(f"{len(similar)} similar ticket(s) used as hints" + (f" ({by_meaning} by meaning)" if by_meaning else ""))
    if learned:
        parts.append(f"{len(learned)} fix(es) that solved similar tickets before: " + ", ".join(item["tool_id"] for item in learned[:3]))
    return _gate("past_cases", "Past cases", "used", "; ".join(parts) + ".")


def _ai(report, note):
    ai = report.get("ai") or {}
    if not ai:
        return _gate("ai", "AI brain", "skipped", note or "Instant mode: the rules answered, no AI was asked.")
    if ai.get("fallback"):
        return _gate("ai", "AI brain", "fallback", f"No AI answer, so the rules answered: {ai.get('fallback_reason') or 'AI unavailable'}.",
                     provider=ai.get("provider"))
    from ..llm.backup import NAMES
    who = NAMES.get(ai.get("provider"), ai.get("provider") or "AI")
    backup = f" as a backup ({NAMES.get(ai.get('backup_for'), ai.get('backup_for'))} was unavailable; private data masked)" if ai.get("backup_for") else ""
    return _gate("ai", "AI brain", "answered", f"{who} ({ai.get('model') or 'model unknown'}) wrote the diagnosis{backup}.",
                 provider=ai.get("provider"), model=ai.get("model"))


def _grounding(report):
    ai = report.get("ai") or {}
    if not ai or ai.get("fallback"):
        return _gate("grounding", "Grounding", "skipped", "Nothing to check: the cause comes from the rules.")
    said, grounded = report.get("ai_confidence"), report.get("grounded_confidence") or report.get("confidence")
    if str(report.get("root_cause_source") or "").startswith("rules"):
        return _gate("grounding", "Grounding", "overruled", f"The findings overruled the AI's pick: {report['root_cause_source'][7:]}.")
    if said in CONFIDENCE_RANK and grounded in CONFIDENCE_RANK and CONFIDENCE_RANK[grounded] < CONFIDENCE_RANK[said]:
        return _gate("grounding", "Grounding", "capped", f"Confidence lowered from {said} to {grounded}: {report.get('confidence_note') or 'the evidence is weaker'}.")
    if report.get("cause_finding"):
        return _gate("grounding", "Grounding", "passed", "The cause the AI named is backed by a finding from the checks.")
    return _gate("grounding", "Grounding", "passed", "No finding contradicts the AI's cause, but none proves it either: it rests on the AI's "
                                                     f"reading of the checks (confidence {report.get('confidence') or 'unknown'}).")


def _review(report):
    gate = report.get("review_gate") or {}
    opinion = report.get("second_opinion") or {}
    if gate.get("state") in ("off", "not_needed", "skipped"):
        return _gate("review", "Second opinion", "skipped", gate.get("reason") or "Not run.")
    if opinion.get("state") != "done":
        return _gate("review", "Second opinion", "unavailable", opinion.get("reason") or "No reviewer could answer.")
    from ..ai_verifier import REVIEWER_NAMES
    who = REVIEWER_NAMES.get(opinion.get("provider"), opinion.get("provider") or "The reviewer")
    stand_in = f" (stand-in: {opinion['stand_in_reason']})" if opinion.get("stand_in_reason") else ""
    revised = " after one revision" if (report.get("review") or {}).get("revised") else ""
    words = {"agree": "agrees", "partly": "partly agrees", "disagree": "disagrees"}[opinion["verdict"]]
    summary = f"{who}{stand_in} {words}{revised}." + (" A technician should decide." if report.get("needs_technician") else "")
    return _gate("review", "Second opinion", opinion["verdict"], summary, provider=opinion.get("provider"), trigger=gate.get("reason"))


def confidence_trail(report):
    """How confidence moved: what the AI said, after grounding and the evidence gate, after the review."""
    trail = []
    if report.get("ai_confidence") and not (report.get("ai") or {}).get("fallback"):
        trail.append({"stage": "AI said", "confidence": report["ai_confidence"]})
    if report.get("grounded_confidence"):
        trail.append({"stage": "after the checks", "confidence": report["grounded_confidence"]})
    trail.append({"stage": "final", "confidence": report.get("confidence"), "why": report.get("confidence_note")})
    return trail


def decided_by(report):
    ai = report.get("ai") or {}
    if report.get("needs_technician"):
        return "technician"
    if not ai or ai.get("fallback") or str(report.get("root_cause_source") or "").startswith("rules"):
        return "rules"
    return "ai"


def build(report, *, playbook=None, intake=None, evidence=(), found=(), learned=(), note=None):
    """The board for a finished diagnosis (gates 0-5)."""
    return {
        "gates": [_intake(playbook, intake), _evidence(evidence), _rules(report, found), _past_cases(report, learned),
                  _ai(report, note), _grounding(report), _review(report)],
        "decided_by": decided_by(report),
        "confidence": report.get("confidence"),
        "confidence_trail": confidence_trail(report),
        "needs_technician": bool(report.get("needs_technician")),
        "rule": "Confidence only goes down when a later gate disagrees, never up on an AI's say-so. Nothing runs on the device without your approval.",
    }


def compact(board):
    """The board for the decisions folder: gate states and summaries only."""
    if not board:
        return None
    return {"decided_by": board.get("decided_by"), "confidence": board.get("confidence"), "needs_technician": board.get("needs_technician"),
            "gates": [{"id": gate["id"], "state": gate["state"], "summary": gate["summary"]} for gate in board.get("gates") or []],
            "confidence_trail": board.get("confidence_trail")}
