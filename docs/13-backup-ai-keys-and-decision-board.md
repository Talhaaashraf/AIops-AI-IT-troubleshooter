# 13. Backup AI keys (Ollama, Hugging Face) and the troubleshooting decision board

Status: P1, P2, P3 and the P5 tie-breaker are built and running in Docker (2026-12-22, see section 6). P0 and P4 wait
for the local Ollama (the laptop's C: drive is too full to download it); the HF private-repo backup is not built (it
needs the owner's approval for each push).

## 1. What the keys can do today (tested live, values never printed)

| Key | Valid? | What works now | What is blocked | Why |
|---|---|---|---|---|
| `ollama_key` (Ollama cloud) | Yes (wrong or no key gives 401, this key does not) | Model list (29 cloud models) | Chat: **402** "Add usage credits or subscribe" (ollama.com/plans). Embeddings: 401 (not offered to this key) | No credits or plan on the account |
| `Huggingface` (HF token, fine-grained) | Yes (`whoami` 200) | **Hub downloads** (model files, model info: 200) | All hosted inference (chat, embeddings, classification): **402** "Add a card and verify it with 3D Secure to get $0.10 in monthly credits" | No billing on the account |
| Groq | Yes | Chat (the current backup) | Rate limits | Already in use |
| Gemini | Yes | Model list | Chat: Google 503 "high demand" lately | External |

Other facts:
- The app already has its own brain: `docker-compose.yml` defines an `ollama` service and a `model-init` job that pulls `qwen3:4b` and `qwen3-embedding:0.6b`. Right now that container is not running and the `ollama_data` volume is empty, so every answer goes to Groq.
- The Docker VM has 7.9 GB of RAM and 12 CPUs. `qwen3:4b` needs about 4 GB and `qwen3-embedding:0.6b` about 0.6 GB, so both fit.
- No app code reads `ollama_key` or `Huggingface` yet.

**Conclusion:** without spending money, the most useful step is the local Ollama brain, with the HF token used to download models. Once credits are added, Ollama cloud is the strongest backup.

## 2. Target AI chain

```
Rules + playbooks (always, instant, no AI)
  -> Local Ollama brain (free, private, nothing leaves the server)
  -> Ollama cloud (big models, same API; only with credits)
  -> Groq (free tier, fast)
  -> Gemini (slow lately, also the second-opinion reviewer)
  -> Rules-only report with a clear reason ("AI off")
```

Every cloud step keeps today's protections:
- device names, users, IP and MAC addresses, and e-mail addresses are masked first;
- answers are saved for training (Gemini output stays excluded by default);
- nothing runs on a device without a person's approval.

### What each key is used for

| Use | Provider | Cost | Privacy | Priority |
|---|---|---|---|---|
| Main diagnosis brain | Local Ollama `qwen3:4b` (or `qwen3:8b` when RAM allows) | Free | Stays on the server | **P1** |
| Meaning search over past cases (vector phases 2 and 3) | Local `qwen3-embedding:0.6b` | Free | Stays on the server | **P1** |
| Model sourcing: GGUF models from the Hub (`ollama pull hf.co/<repo>`), gated models, eval datasets | HF token | Free | Download only | P2 |
| Backup brain for hard cases (deep mode, low confidence) | Ollama cloud (a large model from its list) | Credits or plan | Masked | P2, after credits |
| Independent second opinion when Gemini is down | Ollama cloud or Groq (always a different provider from the one that answered) | Credits / free | Masked | P2 |
| Complaint → playbook tie-breaker (zero-shot classifier) | Local model first; HF hosted only with consent | Free locally | Local by default | P3 |
| Private backup of the learned `aiops-brain` model and training export | HF private repo (needs write permission on the token) | Free | **Outward-facing: owner must approve each push** | P3, optional |

The rule in `vectors.py` stays: embeddings are made locally only. Hosted HF embeddings would send complaint text out, so they are not part of the plan unless the owner turns them on explicitly.

## 3. Decision board: how one diagnosis is decided

Each gate may only decide what its evidence supports. Confidence can only go **down** when a later gate disagrees, never up on a model's say-so.

```mermaid
flowchart TD
  A[Complaint + device] --> G0{Gate 0: Intake<br/>playbook match by keywords + meaning}
  G0 -- unclear --> Q[Ask: pick up to 3 common problems]
  G0 -- matched --> G1{Gate 1: Evidence<br/>read-only checks}
  G1 -- device offline --> S[Last snapshot, age shown<br/>diagnosis marked 'historical']
  G1 -- evidence ok --> G2{Gate 2: Rules<br/>a finding explains the complaint?}
  G2 -- yes --> H1[Cause from rules<br/>confidence high]
  G2 -- no / partly --> G3{Gate 3: Past cases<br/>verified fix, similarity >= 0.80?}
  H1 --> G4
  G3 --> G4{Gate 4: AI brain<br/>schema answer citing finding ids}
  G4 -- all AI down --> R[Rules-only report + reason]
  G4 --> GR{Grounding<br/>does the cited evidence exist?}
  GR -- no --> C1[Confidence capped to low<br/>show next diagnostic steps]
  GR -- yes --> G5{Gate 5: Second opinion<br/>a different provider}
  G5 -- agree --> F[Final answer]
  G5 -- disagree --> RV[Brain revises once from the same evidence]
  RV -- still disagree --> T[Show both + 'needs technician']
  RV -- agree --> F
  F --> G6{Gate 6: Person approves a fix?}
  G6 -- no --> L[Logged as rejected]
  G6 -- yes --> G7{Gate 7: Re-check<br/>same checks again}
  G7 -- fixed --> G8[Gate 8: Learn<br/>verified case only]
  G7 -- not fixed --> NX[Next solution / escalate]
```

### Decision table

| Situation | Who decides | Max confidence | What the user sees |
|---|---|---|---|
| A rule finding clearly explains the complaint | Rules | High | Cause and fix from rules; AI only writes the wording |
| Rules find something unrelated | AI, grounded | Medium | Main cause plus "Separate problems" |
| A past case has a verified fix (similarity ≥ 0.80) | Past case, then AI checks it | High if re-verified, else medium | "This fixed the same problem before" |
| AI cites evidence that is not in the checks | Grounding | Low | Next 3 diagnostic steps instead of fixes |
| The AI and the second opinion disagree after one revision | Nobody (escalate) | Low | Both views plus "needs technician" |
| All AI is down | Rules | Whatever the rules support | "Rules summary (AI off)" plus the reason |
| Device offline | Last snapshot | Medium at most | Snapshot age, "historical" label |
| A fix would change the device | Person | n/a | Approve / reject buttons; nothing runs automatically |

### When the second opinion runs
- Confidence is medium or low, **or** a solution would change the device, **or** the brain was a cloud backup rather than the local model.
- The reviewer is always a different provider from the one that answered (local → Groq or Ollama cloud; Groq → Gemini or Ollama cloud).
- It is skipped when the rules alone decided with high confidence (saves quota).

## 4. Phases

| Phase | Work | Needs money? |
|---|---|---|
| **P0 (owner decides)** | (a) Start the local brain: `docker compose up -d ollama model-init`, then rebuild sentinel normally (about 3 GB of downloads). (b) Add Ollama credits or a plan? (c) Add a card on HF for $0.10/month of hosted inference? (b) and (c) are optional. | b, c only |
| **P1 Decision board in code** | Store a `decision_board` record per diagnosis (each gate: result, source, confidence before and after) using today's rules, grounding, past cases and second opinion; show a "How this was decided" panel in Troubleshoot; log it to the decisions folder. Second-opinion triggers and different-provider reviewer as above. | No |
| **P2 Keys in the vault** | Move `ollama_key` and `Huggingface` into encrypted Settings (like threat-intel keys), with Test buttons. Add an `ollama_cloud` backup (OllamaProvider with host `https://ollama.com` and the key) into `LLM_FALLBACK`. It turns itself off on 402 with the message "no credits" instead of failing every call. Model sourcing via `hf.co/` in the model switcher. | No (cloud calls only with credits) |
| **P3 AI Brain panel** | Provider list (up / resting / no credits / down and why), who answered the last diagnosis, plus the Groq "available while all keys are resting" fix. | No |
| **P4 Measure** | Run `backend.agent_brain.evaluate` for each provider on the fixed cases; set the chain order and the 0.80 vector threshold from the scores, not guesses. | No |
| P5 optional | HF private repo backup of the learned model; HF zero-shot tie-breaker. | No / consent |

Tests for every phase: the provider order, 402 / 401 / 429 handling, masking before every cloud call, gates capping confidence, a reviewer that differs from the answerer, and the rules-only path when all AI is down.

## 5. Open decisions for the owner
1. Run the local Ollama brain in Docker (recommended: free and private, about 2 minutes per answer on this CPU)?
2. Buy Ollama cloud credits for hard cases (optional)?
3. Allow pushing the learned model to a private HF repo (optional, outward-facing)?

## 6. What was built (2026-12-22)

| Phase | Where | State |
|---|---|---|
| P1 Decision board | `backend/agent_brain/decision_board.py`: gates 0-5 stored in `report["decision_board"]` and the decisions folder. Gates 6-8 (approval, re-check, learn) come from the live session in the dashboard ("How this was decided"). Evidence gate: every check failed → low, most failed → medium at most. Review trigger (`review_reason`): confidence not high, a fix would change the device, or a backup wrote it. A reviewer that still disagrees → low plus "a technician should decide". | Live: 2 diagnoses show every gate |
| P2 Keys | `ollama_cloud` and `huggingface` are vault accounts in `intelligence.py` (encrypted key, recorded permission, budget, never files). HTTP 402 = "no credits": skipped for an hour, never treated as a bad key. `llm/ollama_cloud_provider.py` (default `gpt-oss:120b`) is first in `LLM_FALLBACK`. Stand-in reviewers in `ai_verifier.py` (`SECOND_OPINION_STANDINS`, default `ollama_cloud,groq`), never the author, 90 s cap. `hf.co/<owner>/<repo>[:quant]` in the model menu is checked on the Hub (public, ungated, has a .gguf, licence) before Ollama downloads it. | Live: keys loaded; Ollama cloud: key accepted, no credits; HF: token accepted, Hub checks pass and refuse correctly |
| P3 AI brain panel | `GET /api/ai/brain` and the panel in the model menu: each provider's state and why, who answers now, the last answer, reviewers, meaning search. Groq reports unavailable while every key rests. | Live |
| P4 Measure | `backend/learning/vector_eval.py` measures `PLAYBOOK_MEANING_MIN` / `PLAYBOOK_MEANING_MARGIN` and `VECTOR_MIN_SIMILARITY` on labelled English and Roman Urdu complaints, with local embeddings only. | Not run: needs the local Ollama with `qwen3-embedding:0.6b`. Until then 0.62 / 0.03 / 0.80 are placeholders |
| P5 Tie-breaker | Intake by meaning (`playbooks.match_by_meaning`) with the local embedding model instead of HF hosted zero-shot: nothing leaves the server. | Built; inactive until the embedding model is pulled |

To finish P0 and P4: free about 8 GB on C: (or compact Docker's `docker_data.vhdx`), then `docker compose up -d ollama`,
`docker compose up model-init` with `OLLAMA_MODEL=qwen3:4b`, then run
`docker compose exec -T sentinel python -m backend.learning.vector_eval` and `python -m backend.agent_brain.evaluate`.

## 7. DeepSeek: reviewer and backup brain (2026-12-22)

Why: every diagnosis showed "Second opinion: unavailable". Groq writes the answers and never reviews its own, Gemini
answers 503 and Ollama cloud has no credits. DeepSeek is a different vendor and model family from Groq (gpt-oss) and
the local Qwen, so its review is independent. The owner chose reviewer + backup, masked data only (hosted in China).

| Job | Model (editable in its settings card) | How |
|---|---|---|
| Second opinion: the first stand-in reviewer when Gemini cannot answer or wrote the answer | `deepseek-v4-pro`, thinking on | `ai_verifier.STANDINS = ("deepseek", "ollama_cloud", "groq")`, `SECOND_OPINION_STANDINS` default `deepseek,ollama_cloud,groq`. About $0.01 per review |
| Backup brain after Groq | `deepseek-flash`, thinking off with tools | `LLM_FALLBACK` default `ollama_cloud,groq,deepseek,gemini`. About $0.002 per diagnosis |
| Training export | not used | Its answers stay out of `cloud_answers.TRAINABLE` until its licence and terms are checked |

- Key vault: `deepseek` is an AI account in `intelligence.py` (encrypted key, recorded permission, 20/min and 500/day per
  key, never files). HTTP 402 = no balance: skipped for an hour. "Test connection" calls the free `GET /user/balance`.
- Provider: `backend/llm/deepseek_provider.py` (`role="review"` or `"backup"`). API rules checked on
  api-docs.deepseek.com: with tools the API needs `reasoning_content` sent back on every later turn, so tool requests
  run without thinking. JSON mode needs the word "json" in the prompt and may return blank content (retried once
  without it).
- UI: "DeepSeek (reviewer + backup AI)" card in Threat Intelligence settings (two model ids); DeepSeek in the AI brain
  chain, the reviewer names and the backup label. Assets `20261222c`.
- Tests: 9 in `tests/test_deepseek.py`; the order lists in `tests/test_backup_ai.py` and `tests/test_backup_ai_keys.py`.
- Live check needs the owner first: rotate the key (it was shown once in a chat), top up the balance, enter the new key
  in the DeepSeek card (not `.env`), then press Test connection.
