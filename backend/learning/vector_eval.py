"""Measure the meaning thresholds on labelled complaints, with the local embedding model only.

    docker compose exec -T sentinel python -m backend.learning.vector_eval [--json-out PATH]

It tunes three numbers and prints them; nothing is changed or stored (set them in .env yourself):
- PLAYBOOK_MEANING_MIN and PLAYBOOK_MEANING_MARGIN (agent_brain/playbooks.match_by_meaning): a complaint picks a
  common problem only when it is this close in meaning and this far ahead of the runner-up.
- VECTOR_MIN_SIMILARITY (learning/vectors.py): how close two complaints must be to count as the same past case.

A wrong pick is worse than none (without a pick the general checks still run), so the recommendation is the
setting with the fewest wrong picks, then the most right ones, then the stricter numbers. Embeddings are made by
the same local Ollama as in the app (EMBEDDING_MODEL); no text leaves the server and the database is not touched.
Re-run it after changing the embedding model: every model has its own scale.
"""

import argparse
import json
import sys

from ..agent_brain.playbooks import MEANING_CANDIDATES, meaning_text
from . import vectors

# (complaint, expected playbook id). Mostly other words than the playbook keywords, in English and Roman Urdu,
# because that is when the meaning match is used.
LABELLED = [
    ("net nahi chal raha", "no_internet"),
    ("websites open nahi ho rahi", "no_internet"),
    ("can't browse anything, pages keep loading forever", "no_internet"),
    ("wifi bar bar disconnect ho jata hai", "wifi_drops"),
    ("the wireless keeps cutting out every few minutes", "wifi_drops"),
    ("signal bohot weak hai, connection girta rehta hai", "wifi_drops"),
    ("computer bohot slow hai", "slow_pc"),
    ("laptop atak jata hai, kuch bhi kholo to ruk jata hai", "slow_pc"),
    ("everything takes ages to open and the mouse lags", "slow_pc"),
    ("storage bhar gayi hai, jagah nahi bachi", "disk_full"),
    ("C drive is red, no room left to save files", "disk_full"),
    ("fan bohot shor kar raha hai aur processor 100 pe hai", "high_usage"),
    ("something is eating all my memory", "high_usage"),
    ("printer se kagaz nahi nikal raha", "printer"),
    ("documents sit in the print queue and never come out", "printer"),
    ("update install nahi ho raha, bar bar fail", "windows_update"),
    ("the patch download is stuck at 0 percent", "windows_update"),
    ("neeli screen aa jati hai aur pc khud restart ho jata hai", "crashes"),
    ("apps suddenly close by themselves", "crashes"),
    ("battery jaldi khatam ho jati hai", "battery"),
    ("laptop only lasts an hour unplugged", "battery"),
    ("awaaz nahi aa rahi", "audio"),
    ("speakers are silent and nobody hears me on calls", "audio"),
    ("lagta hai virus aa gaya hai, ajeeb popups aa rahe hain", "security"),
    ("I think someone broke into this machine", "security"),
    ("laptop bohot garam ho jata hai", "hardware"),
    ("the hard drive is making clicking noises", "hardware"),
    ("system services fail ho rahi hain aur errors aa rahe hain", "os_health"),
]
# Complaints that are not one of the common problems: a pick here is wrong.
UNRELATED = [
    "please help",
    "mera computer theek nahi",
    "excel formula galat answer de raha hai",
    "how do I change my desktop wallpaper",
    "I need a new mouse",
    "meeting ka link bhej do",
]
# Pairs of complaints for VECTOR_MIN_SIMILARITY: the same problem in other words, and different problems.
SAME = [
    ("net nahi chal raha", "no internet connection"),
    ("awaaz nahi aa rahi", "no sound from the speakers"),
    ("printer print nahi kar raha", "the printer is not printing"),
    ("computer bohot slow hai", "my PC is very slow"),
    ("battery jaldi khatam ho jati hai", "battery drains fast"),
    ("blue screen aa rahi hai", "getting a BSOD crash"),
    ("wifi bar bar disconnect hota hai", "wifi keeps dropping"),
    ("disk full ho gayi hai", "no space left on the drive"),
]
DIFFERENT = [
    ("net nahi chal raha", "awaaz nahi aa rahi"),
    ("the printer is not printing", "battery drains fast"),
    ("my PC is very slow", "wifi keeps dropping"),
    ("getting a BSOD crash", "no space left on the drive"),
    ("no sound from the speakers", "no internet connection"),
    ("update is stuck", "the fan is very loud"),
    ("virus popups on screen", "battery is not charging"),
    ("printer print nahi kar raha", "computer bohot slow hai"),
]
MIN_GRID = [round(0.40 + step / 100, 2) for step in range(51)]  # 0.40 .. 0.90
MARGIN_GRID = [round(step / 100, 2) for step in range(11)]  # 0.00 .. 0.10
SIMILARITY_GRID = [round(0.50 + step / 100, 2) for step in range(50)]  # 0.50 .. 0.99
BATCH = 16


def _embed_all(texts):
    """{text: vector} for every distinct text, in small batches; None when the embedding model is unavailable."""
    unique = list(dict.fromkeys(texts))
    found = {}
    for start in range(0, len(unique), BATCH):
        chunk = unique[start:start + BATCH]
        embedded = vectors.embed(chunk)
        if not embedded:
            return None
        found.update(zip(chunk, embedded))
    return found


def _ranked(vector, playbook_vectors):
    return sorted(((item["id"], vectors.cosine(vector, other)) for item, other in playbook_vectors), key=lambda pair: pair[1], reverse=True)


def pick(ranked, minimum, margin):
    """The playbook id match_by_meaning would pick for these scores, or None (same rule)."""
    if not ranked:
        return None
    (best, top), runner_up = ranked[0], (ranked[1][1] if len(ranked) > 1 else 0.0)
    return best if top >= minimum and top - runner_up >= margin else None


def tune_playbooks(rows):
    """rows: [(expected id or None, ranked scores)]. Every (min, margin) on the grid with its right/wrong/none counts,
    and the recommended one: fewest wrong, then most right, then stricter numbers."""
    grid = []
    for minimum in MIN_GRID:
        for margin in MARGIN_GRID:
            right = wrong = none = 0
            for expected, ranked in rows:
                chosen = pick(ranked, minimum, margin)
                if chosen is None:
                    none += 1
                elif chosen == expected:
                    right += 1
                else:
                    wrong += 1
            grid.append({"min": minimum, "margin": margin, "right": right, "wrong": wrong, "none": none})
    best = min(grid, key=lambda row: (row["wrong"], -row["right"], -row["min"], -row["margin"]))
    return best, grid


def tune_similarity(same, different):
    """The lowest threshold that no different-problem pair reaches, with how many same-problem pairs pass it."""
    for threshold in SIMILARITY_GRID:
        if all(score < threshold for score in different):
            return {"threshold": threshold, "same_pass": sum(score >= threshold for score in same), "same_total": len(same),
                    "different_pass": 0, "different_total": len(different)}
    return {"threshold": SIMILARITY_GRID[-1], "same_pass": sum(score >= SIMILARITY_GRID[-1] for score in same), "same_total": len(same),
            "different_pass": sum(score >= SIMILARITY_GRID[-1] for score in different), "different_total": len(different)}


def run():
    texts = ([meaning_text(item) for item in MEANING_CANDIDATES] + [text for text, _ in LABELLED] + UNRELATED
             + [text for pair in SAME + DIFFERENT for text in pair])
    found = _embed_all(texts)
    if found is None:
        return {"ok": False, "model": vectors.model(),
                "error": vectors._state.get("last_error") or "the embedding model is unavailable (is the local Ollama running?)"}
    playbook_vectors = [(item, found[meaning_text(item)]) for item in MEANING_CANDIDATES]
    rows = [(expected, _ranked(found[text], playbook_vectors)) for text, expected in LABELLED]
    rows += [(None, _ranked(found[text], playbook_vectors)) for text in UNRELATED]
    best, _grid = tune_playbooks(rows)
    same = [vectors.cosine(found[first], found[second]) for first, second in SAME]
    different = [vectors.cosine(found[first], found[second]) for first, second in DIFFERENT]
    similarity = tune_similarity(same, different)
    complaints = [{"complaint": text, "expected": expected, "best": ranked[0][0], "score": round(ranked[0][1], 4),
                   "runner_up": round(ranked[1][1], 4), "picked": pick(ranked, best["min"], best["margin"])}
                  for (text, _), (expected, ranked) in zip(LABELLED + [(text, None) for text in UNRELATED], rows)]
    return {"ok": True, "model": vectors.model(), "playbook": best, "similarity": similarity, "complaints": complaints,
            "env": {"PLAYBOOK_MEANING_MIN": best["min"], "PLAYBOOK_MEANING_MARGIN": best["margin"],
                    "VECTOR_MIN_SIMILARITY": similarity["threshold"]}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json-out", help="also write the full result to this file")
    args = parser.parse_args(argv)
    result = run()
    if not result["ok"]:
        print(f"Cannot measure: {result['error']}", file=sys.stderr)
        return 1
    for row in result["complaints"]:
        mark = "ok" if row["picked"] == row["expected"] else ("none" if row["picked"] is None else "WRONG")
        print(f"{mark:5} {row['score']:.3f} (next {row['runner_up']:.3f}) {row['expected'] or '-':15} {row['complaint']}")
    playbook, similarity = result["playbook"], result["similarity"]
    print(f"\nModel {result['model']}: playbook pick right {playbook['right']}, wrong {playbook['wrong']}, none {playbook['none']} "
          f"of {len(result['complaints'])}; same-problem pairs above the case threshold {similarity['same_pass']}/{similarity['same_total']}, "
          f"different-problem pairs {similarity['different_pass']}/{similarity['different_total']}.")
    print("Suggested settings: " + " ".join(f"{name}={value}" for name, value in result["env"].items()))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
