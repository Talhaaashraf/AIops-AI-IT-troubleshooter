# AIops task tracker

AI-driven troubleshooting web app: the Ollama brain diagnoses PC software and hardware issues with deep
thinking, suggests 3-4 ranked fixes, and **never changes anything on its own**: every action is approved
by a person. Served from Docker behind nginx, published with ngrok.

Status: `[ ]` todo · `[~]` implemented with verification outstanding · `[x]` verified as described in the relevant entry. Earlier phases used the `aiops-reviewer` subagent; later entries name their actual checks.
Plan: see the approved plan (phases 0-6). Update this file as work lands.

Historical deployment: phases 0-6 ran in Docker. Later phases below supersede their settings and verification status. As of the local review on 2026-11-04, server deployment and device versions have not been rechecked. See [the current project review](docs/09-sentinel-review-and-alignment.md).

## Phase 0: Tracking and review

- [x] `task.md` tracker (this file)
- [x] `aiops-reviewer` subagent (`.claude/agents/aiops-reviewer.md`, read-only)
- [x] End-to-end checks committed: `tests/e2e/api_check.py`, `tests/e2e/browser_check.py`, `tests/e2e/README.md`
- [~] QA team (read-only): `qa-functional`, `qa-performance`, `qa-security`, `qa-e2e` in `.claude/agents/`, run together with `/qa` (`.claude/skills/qa/SKILL.md`)
- [~] Threat-intelligence review fixes (2026-11-16): provider queue starvation, submission state sync, check-file after submit, alerts never blocked by hash recording, stale results after key change, upload lock scope, worker off the event loop, Hybrid Analysis object responses, budget-only settings changes, lock-free bounded agent hashing. Regression tests in `tests/test_intelligence.py`, `tests/test_threats_agent.py`, `tests/test_threat_api.py`
- [~] QA-round fixes (2026-11-17): an upload uses only the key it was approved with (`key_generation`), the signature check passes the file path through an environment variable instead of the PowerShell text, and `threat_scan` uses only the SHA-256 the antivirus reported (it never opens a flagged file). The deploy workflow creates `SENTINEL_INTELLIGENCE_MASTER_KEY` once in `/home/aiops/app-config/.env`, so saved provider keys survive restarts
- [x] Unit tests all green on the dev laptop (2026-11-17): 359 passed. The 10 long-standing failures came from the `isolated_decisions` fixture lost from `tests/conftest.py` in commit `6452ffa`; it is restored, and the caller list (performance stress test, sample transfer) and the Roman Urdu chat test match the current suggest-only rules. Test records that had leaked into `decisions/2026-11-16` and `2026-11-17` were moved out of the project
- [~] Startup crash fixed (2026-11-19): with the pinned `fastapi==0.143.0`, the threat-intelligence and security routers (added 2026-11-16) appear in `app.routes` without a `.path`. The route log in `start_monitor` raised `AttributeError` and stopped the app at startup, so every build since then could not start. `route_lines()` handles them; there is a regression test, and an in-process run of the real app passed 19/19 checks (login, page, assets, AI Chat, approval, records). Asset versions were bumped (`style.css` had changed without a new `?v=`). On the server (user): deploy, then check `docker compose ps` and the `sentinel` logs
- [x] One `.env` only: the stale copy in the old export package (`dist/aiops-deploy/.env`, 2026-10-19) was removed; the project `.env` and the `.env.example` template remain

## Phase 1: Hosting (Docker + nginx + ngrok)

- [x] nginx reverse proxy (`deploy/nginx/aiops.conf`): WebSockets, 3600 s timeouts for AI calls, login rate limit
- [~] `docker-compose.yml`: `nginx` on port 80, `ngrok` service (port 8000 stays open until agents are reinstalled)
- [x] Proxy headers in uvicorn so the app sees the https ngrok host
- [~] Public URL discovered from the ngrok API and shown in Add Agent
- [~] Install scripts and agent send `ngrok-skip-browser-warning`
- [x] Public hardening: token enrollment (`OPEN_ENROLLMENT=false`), secure cookie on https
- [x] `.env.example` documents `NGROK_AUTHTOKEN`, `PUBLIC_URL_FROM_NGROK`, `DECISIONS_DIR`

## Phase 2: Decisions folder

- [x] `backend/decision_log.py` writes `decisions/YYYY-MM-DD/*.json` + `index.md`
- [x] Every AI decision and every approval/rejection is recorded
- [x] `./decisions` mounted in Docker, ignored by git
- [x] `GET /api/decisions` and a read-only Decisions tab

## Phase 3: AI brain (deep thinking, suggest-only, 3-4 fixes)

- [x] `aiops-brain` model: best-effort, suggest-only system prompt + learned examples
- [x] Report returns 3-4 ranked `solutions` (AI knowledge + evidence; tool-backed ones can be run after approval)
- [x] Deep thinking for diagnoses, per-call `think`, "Think deeper" toggle elsewhere
- [x] Live reasoning stream in the session view
- [x] Auto-fix removed; test proves no action runs without approval
- [x] Solution cards: Approve & run / Mark as done / Reject, all recorded

## Phase 4: Software full removal

- [x] Agent `find_leftovers`, `quarantine_leftovers`, `restore_quarantine`, `list_quarantine`, 7-day purge
- [x] Server jobs + endpoints, audited and recorded
- [x] UI: Remove completely → leftover preview → quarantine → restore
- [x] Tested on a dummy program ("Contoso TestApp": the agent refuses names containing "aiops"), never on real software: `tests/e2e/leftover_dummy_check.py`
- [x] Agent re-checks every `winget|…` id and Linux package name against a fresh inventory before acting (review finding #14)
- [x] Review fixes: no cross-drive moves through junctions, low-confidence matches only beside a confident one, winget table parsed, restore never merges into a recreated key, agent folder always protected

## Phase 5: Performance tab (per device)

- [x] Device picker + "Run full test" job (read-only checks in 3 phases, cards fill in live, rule findings per card; offline devices refused)
- [x] OS performance, boot/startup (`boot_performance`), hardware, disks, battery
- [x] `input_devices` tool + in-browser keyboard (stuck/double-typing keys) and mouse (buttons, double-click, scroll, trail, worn-switch) testers
- [x] OS updates (`os_updates`, `install_os_updates`: high risk, only ids a fresh search still offers, never restarts) + app updates with Update / Update all
- [x] Deep AI analysis with 3-4 suggestions: a `performance` playbook diagnosis that starts from the test results (no re-run), recorded as `performance_analysis`
- [x] Review fixes: one change at a time per device (409), approvals recorded before long installs, installs always name their updates (empty list refused), boot judged on desktop-ready time, input devices grouped (touchpad collections, Intel hotkey filter), no install buttons for the server container, hidden tools never promoted to one-click fixes, stronger AST guard
- [~] Live run of the new checks on the laptop: every read-only check of toolkit 1.5.0 ran for real on the dev laptop on 2026-10-20 (24 of 25 OK; `find_leftovers` correctly refused a program that was never uninstalled). The *installed* agent there is still 1.3.0 until it is reinstalled

## Phase 6: Rebuild, reinstall, review

- [x] Agent exe rebuilt (toolkit 1.4.0), `docker compose up -d --build`
- [ ] Agent reinstalled (user, Administrator PowerShell): do it on the new PC after the move ([docs/07](docs/07-moving-to-another-pc.md)); the new installer also locks the agent folder. On the old laptop the agent's folder keeps its old permissions until the agent is reinstalled or uninstalled there
- [x] `aiops-reviewer`: a final whole-project review plus four focused re-checks. Every finding was fixed; the last round's fixes were verified with scripted race, junction and corrupt-manifest tests (installer) and unit tests
- [x] README and docs updated: README rewritten, docs/03-06 brought up to date, docs/07 (moving to another PC), docs/08 (the replan)
- [x] Review fixes:
  - the Windows agent folder is created under a random name, locked to SYSTEM and Administrators, checked, then renamed into place (the install stops if another process interferes). An existing folder is moved aside and never walked, and only agent-written quarantine batches are carried over;
  - the agent trusts only scans and quarantine manifests it wrote, and sees every reparse point as a link;
  - approvals and results are recorded even across server restarts, with an unknown outcome when a result never arrives;
  - one change at a time, also checked against the task table;
  - interrupted fixes are no longer stuck;
  - restored leftovers keep their own permissions (nothing walks or resets them), and uninstallers keep the quarantine;
  - the download button works, and last-seen uses the server clock;
  - dead code removed, versions pinned
- [x] The Adobe Acrobat uninstall at 09:29 UTC (a dashboard click) lost its record in a server restart: backfilled from the task log and labelled "recorded afterwards"

## Phase 7: Accurate, faster AI, the real server, Add Agent without an admin key

Why: the real decision records showed wrong causes with high confidence (a 90% full disk with 23 GB free blamed for hangs while
RAM was 93%), 11-13 minutes per answer, rule fallbacks, a dashboard stuck on "Waiting", and container diagnoses mistaken for
the PC. The app now deploys to an Ubuntu server (GitHub Actions, self-hosted runner, 16 GB, no GPU): **nothing runs on the dev
laptop**. Code and unit tests are checked there; live checks run on the server, done by the user (`[~]` until then).

### Push 1: dashboard, real server, Add Agent, evaluation

- [~] AI work on its own thread pool, queued diagnoses wait without holding threads (`backend/workers.py`); live monitor on its own pool with a cached snapshot; errors logged and shown instead of swallowed
- [~] "This server" is the AIops agent on the host (`backend/server_identity.py`, `AIOPS_SERVER_HOSTNAME` written by the deploy workflow); in Docker the container is no longer offered as a device to diagnose
- [~] Dashboard footer says "connected" only once data arrives, names the source, and offers "Install the agent on this server"
- [~] Add Agent: no admin key; a one-time token is created when the page opens (dashboard login is the gate); expired and surplus tokens purged; odd input gives 401, not 500
- [~] WSL/Docker VM, Ollama and the agent itself can never be closed by a fix (toolkit 1.5.0); agent reports uptime; `cpu_freq` failures no longer break reports
- [~] Default model qwen3:4b (fits a 16 GB CPU server)
- [~] Evaluation: `python -m backend.agent_brain.evaluate` scores 8 real-ticket scenarios (baseline before Push 2)
- [~] Learned-case cleanup CLI: `python -m backend.learning.admin` (remove case 32 and test tickets)

### Push 2: diagnosis accuracy and speed

- [~] Fast mode: one non-thinking call with a JSON schema (plain JSON if Ollama refuses it); Qwen3 sampling; partial-JSON recovery; deep mode thinks within a budget, then writes up
- [~] Findings split into "can explain the complaint" and "separate problems" (`playbooks.RELATED_FINDINGS`); the AI names the finding it blames; a finding that cannot cause the complaint is replaced; confidence follows the evidence
- [~] Disk severity by free space (shared by findings, alerts and health); memory culprits grouped per program with OS-specific tips; fast-mode evidence names startup items, programs and a device profile (no hostname)
- [~] Solutions: the cause first, at most one for a separate problem, tips for the device's OS; whole-word playbook matching; one retry when Ollama drops the connection; the decision record says why the AI fell back
- [~] Decision records written in the same millisecond no longer overwrite each other (an approval could vanish)
- Offline evaluation, rules only (instant): cause 8/8, not wrongly blamed 8/8, confidence 8/8, OS-appropriate steps 8/8, first solution on the cause 8/8 (was 7/8 on four checks). The model's numbers come from the server run.

### Verification on the dev laptop, 2026-10-20 (no Docker, no server, nothing listening on a port)

- Unit tests: 164 passed.
- In-process end-to-end (`verify_app.py` in the session scratchpad): the real app with a throw-away database; a simulated agent enrolled
  with a one-time token, sent a real report of the laptop and served the server's tasks. Read-only tools ran for real; every
  device-changing task (fix, update, uninstall, quarantine, restore, OS update) was approved first and only simulated, never run.
  The AI was a scripted stand-in, so this checks plumbing, grounding and records, not the model's wording. Result: 102/102.
- Dashboard UI in headless Chromium against the same in-process app (`verify_ui.py`): login, dashboard, Add Agent, Agents,
  instant and AI diagnoses, Performance full test, Software scan, Ask Technician, every other tab, phone width, no JS errors: 25/25.
- Bugs found and fixed by these runs: an agent's poll looked its token up on the event loop (a locked database could stall the
  server for 5 s); the enrollment-token cap could delete the newest token when several were made in one clock tick; the first
  CPU reading was always 0%; the keyboard tester widened the Performance tab on phones; the UI still said fast mode "thinks
  deeply"; solution cards for a separate problem now say so.
- Still to check on the server (the user): the real qwen3:4b answers and timings (`evaluate --mode fast`), Ollama accepting the
  JSON schema with thinking, nginx/ngrok, the host agent install, and the cleanup of case 32.

### Add Agent: open and install

- [~] No token step by default (`OPEN_ENROLLMENT` defaults to true): the same install command works on every Windows, Linux and macOS
  device, each device makes its own secret, and a re-install keeps the device. `OPEN_ENROLLMENT=false` brings back one-time tokens
  for a public address

### Production on the Ubuntu server (2026-10-23)

- [x] Server settings filled in (`~/app-config/.env` was empty, so the dashboard had no login and Add Agent could not work); model `qwen3:4b` (the server has 7.1 GB RAM); Windows agent exe in `agent_builds/windows/`
- [x] Install commands go through nginx on port 80 (`SENTINEL_PUBLIC_URL=http://10.164.68.170`); model kept loaded for 2 h
- [x] Daily backup at 02:30 (`deploy/backup.sh` as `~/bin/aiops-backup.sh`, 14 days, `~/backups/aiops/`), tested once
- [x] Old copies removed after a backup (`~/backups/aiops-old-copies-20261023.tar.gz`); the repo rename to `AIops-AI-IT-troubleshooter` moved the deploy folder
- [~] Log rotation (3 x 10 MB per container) and port 8000 only on the server: applied by the next deploy
- [~] Real-model evaluation (`evaluate --mode fast`) on the server

## Phase 8: two devices at once, Live Troubleshooting, Endpoint Threat Detection

Checked on the dev laptop (unit tests, a read-only scan of its real logs, the browser checks). Live checks on the Ubuntu
server are done by the user after the push.

### Push A: two devices at once, Live Troubleshooting

- [x] At most 2 diagnoses at once across the server (`MAX_CONCURRENT_DIAGNOSES`); more wait in line as "queued"
- [x] What's the issue? diagnoses up to 2 ticked devices, one session each, with a switcher between them
- [x] Live Troubleshooting tab: every device being diagnosed, fixed or re-checked, what it is doing now, and the last hour
- [ ] On the server: 2 devices plus a Performance analysis show 2 running and 1 "#1 in line"

### Push B: Endpoint Threat Detection

- [x] Agent `threat_scan` (toolkit 1.6.0, read-only): Kaspersky Endpoint Security, Kaspersky Network Agent, Defender, Windows
  Security / System / PowerShell; Linux sshd, sudo, user changes, ClamAV; macOS sshd and sudo. Detections grouped by file
- [x] An unreadable log says so (the Security log without admin rights read as "no events" before the probe)
- [x] Seven categories, each finding with its proof, path, suggested action path and approvable actions
- [x] Actions after approval only: rescan (report-only), quarantine (restorable 7 days), end the process, delete (file name typed);
  the server sends a scan id and an item id, the agent takes the path from its own scan file
- [x] Action chat: proposes an approval card, never runs anything; names and addresses hidden from a cloud AI
- [x] Attack words matched in Python, never inside the PowerShell script: in it, they made Kaspersky block the AIops processes
- [ ] On the server: Windows agents updated to 1.6.0 (re-run the install command; rebuild `DeviceHealthAgent.exe`)
- [ ] On the server: Scan now on the laptop, Rescan, then Quarantine and Restore on an EICAR test file

## Phase 9: Microsoft Removal tab (complete removal incl. registry, + install-blocker fix)

Checked on the dev laptop (unit tests, a read-only listing of its real Microsoft products). The destructive paths
are covered by mocked tests only; live removal on the server is the user's call.

- [x] Agent `microsoft_products` (read-only): Office/365, Store (Appx) apps, other Microsoft programs, and whether a new install is blocked
- [x] `remove_microsoft` (high): Office via Microsoft's scrubber (GetHelpCmd/SaRAcmd) when present, else Microsoft's documented manual cleanup (service, tasks, folders, registry); Store apps via Remove-AppxPackage -AllUsers + deprovision; other programs via their silent uninstaller
- [x] Every registry key and folder removed is exported/moved to the Software-tab quarantine first (restore for 7 days); scrubber path backs up the registry (program files are reinstalled, not restored)
- [x] `fix_install_blocker` (medium): clears the stale `Installer\InProgress` marker (backed up) and restarts the Windows Installer and Click-to-Run services (error 1618)
- [x] New "Microsoft Removal" tab: list with filters, per-product Remove with an approval dialog naming the registry + backup, and the install-blocker banner with a Fix button
- [x] Attack-safe: ids validated on the server; paths/keys/package names resolved on the device, never from the server; the AST guard lists the two new endpoints
- [ ] On the server: list Microsoft products on a device; remove a harmless Microsoft program and restore it from Quarantine; (optional) drop Microsoft's GetHelpCmd.exe in the agent's tools folder for the scrubber path

### Push 3: learning hygiene

- [~] Recall: common-inflection stemming, similarity threshold, same OS and playbook, container/ambiguous legacy-local exclusion, no global Modelfile lessons or MESSAGE examples. Implemented in the 2026-11-04 alignment pass; regression tests cover migration, recall, exports, and model-policy refresh. Real-model server evaluation remains outstanding.

### Push 4: Groq as an optional, clearly labelled cloud choice; docs

- [ ] Groq selectable in the model switcher after a cloud warning; local stays the default
- [ ] README, docs/04, docs/05, .env.example

## Phase 10: Troubleshooting Intelligence (senior-engineer reasoning)

Deepen the AI brain's reasoning without redesigning the app or weakening suggest-only. Full plan:
[docs/TROUBLESHOOTING_INTELLIGENCE_PLAN.md](docs/TROUBLESHOOTING_INTELLIGENCE_PLAN.md). Server/rules build the
structure; the CPU model only supplies the judgement a rule cannot. Phases I1-I6 and I8 are server-only (no
agent reinstall); I7 adds device tools (reinstall).

- [~] I1: Reasoning contract + hypotheses (server-only). `enrich_report` adds affected component, hypotheses
  (likely/possible/ruled-out), eliminated causes, tests performed, verification plan, remaining uncertainty;
  fact-vs-hypothesis clause in the brain principles; "What we considered" + verification-plan UI. Model output
  surface unchanged (cause/why/confidence/solutions). Unit tests green (222 passed, `tests/test_reasoning_contract.py`).
  On the server (user): browser render of the new report sections; `evaluate --mode fast` accuracy/timing not regressed.
- [~] I2: Knowledge package + budgeted retriever (`backend/agent_brain/knowledge/`): investigation map (§8),
  16 domain cards (§9-24), tool-knowledge (§42); `retrieve()` injects one selective, budget-capped domain card
  into the report prompt and a tool hint into deep-mode investigate. Keyed off playbook else issue keywords.
  Unit tests green (230 passed, `tests/test_knowledge.py`). Server (user): confirm `evaluate` timings hold.
- [~] I3: Error-code / Event-ID / BSOD knowledge engines. `knowledge/{error_codes,event_ids,bugchecks}.py` + a
  `detect_codes`/`retrieve_codes` that scans the issue text and evidence and injects ONLY the codes present
  (1618, Office 3001x/3018x, 0x8024/0x800F, 0xC000xxxx; Kernel-Power 41, BugCheck 1001, WHEA 17-19/47, SCM
  7000/7001, disk/Ntfs, App Error 1000/1002, benign DCOM 10016; bugchecks 0x1A/0x50/0xD1/0x0A/0x7E/0x9F/0xEF/0x139),
  each teaching how to investigate and what NOT to conclude. NTFS-filesystem false positive guarded. Unit tests
  green (236 passed, `tests/test_knowledge.py`).
- [~] I4: Playbook engine upgrade. `knowledge/playbook_extras.py` adds per-domain clarifying questions, decision
  points (rendered into deep-mode investigate), escalate-when and rollback; generic questions for unknown problems.
- [~] I5: Unknown-handling + clarifying questions + escalation. `enrich_report` adds `clarifying_questions` when no
  cause is pinned and a fact-based `escalation` note (failing disk / WHEA / crash / incomplete evidence); shown on the
  report card and recorded. §39 holds (no auto-repeat).
- [~] I6: Reasoning-based evaluation + learning upgrade. 2 new eval cases (bsod/audio), eval `hypotheses` check
  (weighed + verification plan), and curated bad->good exemplars exported to training_data.jsonl (no live-prompt cost).
- [~] I7: New read-only agent tools. `test_tcp_port` (printer 9100/515/631 + generic L4) and `driver_inventory`
  (unsigned/recent drivers on Windows; modules on Linux/macOS) in diagnostics.py; wired into the knowledge layer.
  TOOLKIT_VERSION 1.7.0->1.8.0. Bugcheck extraction not needed (codes engine reads it from crash text). Unit tests
  green (256 passed). USER: rebuild the agent + re-run install so devices get the current toolkit (now 1.10.0, see Phase 11; I1-I6 work without it).
- [~] I8: Fleet-wide correlation. `backend/fleet_correlation.py` groups recent learned cases by playbook across
  distinct devices; adds a 'seen on N devices' note to a diagnosis (FLEET_MIN_DEVICES=3) and `GET /api/fleet`.
  Shown on the report card, recorded in the decision log. Unit tests green (`tests/test_fleet.py`).

## Phase 11: Automatic threat detection and Threat Intelligence ([docs/10](docs/10-threat-behavior-analysis-plan.md))

Built 2026-11-05 to 2026-11-17 (commits `6452ffa`, `9d35ab0`, `6cfa5b3`, `239ad67`). Checked on the dev laptop with unit tests and
mocked providers only. No real provider key, upload or live device scan has been tested; all of that is on the server.

- [~] P1: a security baseline job is created once per device and policy on the first report (`security_store.job_create(kind="baseline")`); `security_agent.loop()` runs it with read-only tools
- [~] P2: agent tools `security_capabilities`, `security_events` (incremental cursors, offline spool, ACK after the server stores a batch), `security_processes`, `security_persistence`, `security_hashes` (toolkit 1.10.0)
- [~] P3: `security_agent.correlate` plus the threat rules; findings keep their evidence and provenance
- [~] P4: Threat Intelligence panel on the Threat Detection tab: VirusTotal and Hybrid Analysis settings, Test, hash lookups through a shared, deduplicated queue with budgets and `Retry-After` (`backend/intelligence.py`, `intelligence_jobs.py`). Keys are Fernet-encrypted (`intelligence_secrets.py`); stored in the database only when `SENTINEL_INTELLIGENCE_MASTER_KEY` is set, otherwise kept in memory
- [~] P5: sample upload only after a separate, provider-specific, single-use approval; transfer from the agent bound to a scan item and SHA-256; submission states with `outcome_unknown`, no blind retry (`security_samples.py`, `security_api.py`)
- [ ] P6: search and coverage exist (`GET /api/security/{device}/findings`); the behaviour timeline and process tree are not built
- [ ] P7: pilot on one device per OS with measured CPU/RAM; then rebuild the agents and re-run the install command so devices get toolkit 1.10.0
- [ ] On the server: re-enter the VirusTotal and Hybrid Analysis keys once after the first deploy that creates the master key; check that the worker logs show no errors; look up one known hash
- [ ] E2E: no Threat Intelligence check in `tests/e2e/api_check.py` yet (`tests/e2e/intelligence_browser.cjs` covers the UI)
- Known limit: Defender detections carry no SHA-256, so they get no provider lookup; the scan result says so

## Phase 12: Specialist troubleshooting agents (2026-11-17)

One brain, several specialists: Hardware, Operating system and Network, plus the General technician for everything else.
Each uses the same selected AI model (`aiops-brain` on Ollama by default) with its own instructions and read-only checks.

- [~] `backend/agent_brain/specialists.py`: routing by playbook, so the model never picks the specialist (hardware, battery, audio and printer go to Hardware; OS health, updates, crashes, slow PC, high usage, disk full and performance go to OS; no internet and Wi-Fi drops go to Network; security, full check-up and unmatched complaints go to General)
- [~] The specialist's instructions open the user message of the investigate, report and verify calls. The system prompt stays shared, so Ollama's prompt cache still works
- [~] Deep-mode investigation offers only the specialist's read-only checks (plus system overview, event logs and service status); the knowledge hints never point outside them
- [~] Report badge in the session view, `specialist` in the decision record, `GET /api/troubleshoot/specialists`
- Local validation: 383 unit tests passed (24 new in `tests/test_specialists.py`); offline Instant evaluation 10/10 on all seven checks. Not checked yet: the browser render of the badge, and real-model accuracy and timing on the server (`python -m backend.agent_brain.evaluate --mode fast`, then `--mode deep`)

## Phase 13: AI Chat, a chatbot with tools (2026-11-17)

Ask Technician becomes **AI Chat**: the user describes a problem in plain words, and the AI runs read-only checks and answers.

- [~] `backend/chat_agent.py`: one chat turn runs in the background. The model picks read-only checks of the specialist's area (2 rounds normally, 4 with Think deeper, at most 3 checks per round and 6 per message), the device runs them, and the model writes the answer from the results. A greeting or general question needs no check. An offline device is answered from its last snapshot without checks
- [~] Fix card: only when checks ran, only a fix tool relevant to the matched problem, with arguments the checks actually saw (`validate_fixes` + `known_items`). It is single use and expires after 10 minutes
- [~] Approve: refused while another change runs on the device. The card is marked running before anything is sent, so a double click cannot run it twice. It is recorded (`fix_approved`, audit row, `fix_result`), and the checks that showed the problem run again (rules, no AI). Reject is recorded and runs nothing. The AST guard pins `chat_agent.apply_proposal` to the approve endpoint
- [~] API: `POST /api/chat`, `GET /api/chat/turns/{id}`, `POST /api/chat/turns/{id}/approve|reject`. `/api/agent/chat` is kept for compatibility
- [~] UI: the "AI Chat" tab shows live progress (the specialist, its phase, each check), the checks it ran, and the fix card with Approve & run / Reject
- [~] E2E: `tests/e2e/api_check.py` step `aichat` (never approves the card)
- Local validation: 393 unit tests passed (10 new in `tests/test_chat_agent.py`). The JavaScript was not syntax-checked by a tool on the laptop (no working Node), so the browser render is unchecked. Server (user): `api_check.py <password> <device> aichat`, open AI Chat and ask "internet is slow, check it", time the answer on the CPU server

## Phase 14: Several API keys per provider (2026-11-19)

- [~] VirusTotal and Hybrid Analysis: up to 5 keys each, saved as one encrypted list (`intelligence_secrets.get_all/put_all`; a key saved in the old one-key format still reads). Settings accept `api_key` (replace all), `api_keys`, `add_api_key` and `remove_key`. Status lists keys by number, readiness and usage only, never key text
- [~] Each key has its own budget and its own backoff. A lookup takes the first ready key within budget. A 429 or 401 makes that key rest, and the request moves on to the next key; a lone key reports its own error. Uploads and polls stay on key 1 (the approved account). Only a new key 1 rotates the configuration generation; extra keys can be added or removed without cancelling approvals, submissions or cached reports
- [~] Groq: `GROQ_API_KEYS` (comma-separated) alongside `GROQ_API_KEY`; a 429 or 401 key rests and the next answers (`backend/llm/groq_provider.py`)
- [~] UI: Add as extra key, a per-key list with Remove (confirmation for key 1), per-key budget labels; e2e browser mock updated
- Local validation: 20 new tests (`tests/test_intelligence_keys.py`, `tests/test_groq_keys.py`), all intelligence tests green. Not checked: the browser render, and real provider keys (server, user)

## Phase 15: New login page (2026-11-19)

- [~] `frontend/login.html`: full-screen animated neural-mesh canvas (large neon nodes cycling through RGB colours, glowing links, data packets travelling along links, lines to the cursor), a glass card titled "AIops / AI IT Troubleshooter" in plain text colours, a status pill, a password field with show/hide, Forgot credentials, and a gradient button with a loading state. It is self-contained (no CDN, so it works on a LAN server without internet). The animation pauses in background tabs and honours reduced motion
- [~] Kept honest: the backend has one dashboard password, so there is no Operator ID field and no SSO/SAML button. "Forgot credentials" explains where the password is set, and the status pill states only what is true
- [~] No Remember session option (removed on request): sign-in always lasts 30 days, as before. Test in `tests/test_chat_agent.py`
- Not checked: the look in a real browser (no browser on the laptop)

## Phase 16: Second opinion with Gemini, and a file-verdict cross-check (2026-11-20)

- [~] `backend/ai_verifier.py`: Gemini judges a local AI answer against the same evidence (agree / partly / disagree, confidence, reason, concerns). Off until enabled in Threat Intelligence settings (key, recorded permission, budget, model id; default `gemini-3.8-flash`). It reuses the multi-key vault, per-key budgets and 429/401 rotation (`intelligence.VERIFIERS`). Model ids are validated, so the request path cannot be steered. It never receives files and is refused as a file-reputation provider (lookups, uploads, transfers return 404)
- [~] Masking before sending: device name and id, Windows/Linux user folders, IP and MAC addresses, e-mail addresses. The answer being judged is sent whole; only the evidence is trimmed to fit
- [~] Wired into: diagnoses (`planner._second_opinion`, before the report is shown since the review loop, AI reports only, recorded as decision kind `second_opinion`), AI Chat turns, threat analysis (`/api/threats/{id}/explain`) and hash explanations. A badge only: it never gates, runs or approves a fix, and a Gemini failure leaves the local answer untouched
- [~] Hash explanation: the local AI now gives its own verdict, compared with VirusTotal / Hybrid Analysis (`match`, `mismatch`, `no_evidence`; provider "unknown" is never proof of clean). UI shows MISMATCH in red
- [~] Agreement score (2026-11-20): every second opinion stores one label row (`second_opinions`: kind, specialist, verdict, model; kept a year). `ai_verifier.agreement_stats()` (agree = 1, partly = 0.5) overall, per specialist and per kind, with the weakest specialist (3+ judged answers); in `/api/learning/stats` and the Learning tab's "Local AI vs Gemini" panel. Gemini verdicts never feed learning or training
- [~] Budget defaults 5/minute and 20/day (Gemini 3.8 Flash free tier, as reported by developers; check AI Studio). On the free tier only about 20 answers a day get a second opinion
- [~] UI: Gemini settings card (model id, no file-submission option), shared `secondOpinionHtml` badge; asset versions bumped to `20261120`
- [~] Review loop (2026-12-08): when Gemini disagrees (or partly agrees with concerns), the local AI writes the answer once more with Gemini's points (`ai_verifier.needs_revision` / `review_note`) and Gemini checks it again (kind `<kind>_revised`, kept out of the first-answer agreement score, shown as `after_revision`). Diagnoses: `planner._second_opinion(..., revise)` runs before the report is saved as diagnosed, and the revision goes through the same grounding (`complete`). Chat: `chat_agent._second_opinion`; a failed revision keeps the first answer and its card. Threats: `main._reviewed_threat_explanation`. UI: `reviewHtml` ("Revised after review"); assets `20261208`
- Local validation: 13 new tests (`tests/test_ai_verifier.py`), full suite 428 passed. Not checked: a real Gemini key, the model with a real call (`gemini-3.8-flash`, GA per Google docs checked 2026-11-20; still editable in settings), the browser render, the server
- [~] Backup brain (2026-12-19): with `LLM_PROVIDER=ollama`, `llm.backup.BackupProvider` wraps Ollama. While Ollama is unavailable (not running, model missing, or a call fails other than a timeout or disconnect), Groq answers, then Gemini (`llm/gemini_provider.py`: tool calls with thought signatures, JSON mode, the Threat Intelligence key, permission and budget). Order and off switch: `LLM_FALLBACK` (default `groq,gemini`). Messages are masked first (`ai_verifier.redact` with every known device name); threat findings hide people (`ai_technician._cloud_ai`). The report, chat turn and decision record say who answered (`ai.provider`, `backup_for`, `answered_by`); Gemini does not review an answer it wrote
- [~] Training data: every backup answer is saved masked (`learning/cloud_answers.py`, table `backup_ai_answers`, newest 5000). Export `GET /api/learning/backup-dataset` (chat JSONL; Gemini's answers only with `?include_gemini=true`, because Gemini's terms restrict training on its output); the rebuild also writes `models/aiops-brain/backup_ai_answers.jsonl`. Learning tab: "Backup AI answers" card and export button; assets `20261219`. Nothing trains automatically
- Local validation: 12 new tests (`tests/test_backup_ai.py`), full suite 467 passed. Not checked: real Groq or Gemini calls, Gemini function calling with a live key, the browser render, the server
- Groq checked live on the laptop's Docker (2026-12-21): a real call through `BackupProvider` answered (`openai/gpt-oss-20b`)
- [~] Vector search, phase 1 (2026-12-21): `learning/vectors.py`. sqlite-vec 0.1.9 in the existing SQLite (table `case_embeddings`: session_id, model, text hash, dims, float32 blob) and `vec_distance_cosine`; embeddings from Ollama `/api/embed` (`EMBEDDING_MODEL`, default `qwen3-embedding:0.6b`), local only. Only the complaint is embedded, lazily (up to 32 per lookup) and again when the model or text changes. `store.find_similar` is hybrid: keyword match as before, or meaning at least `VECTOR_MIN_SIMILARITY` (0.80), same OS/playbook filters, rank = mean of both; results carry `match`, `keyword_score`, `meaning_score`. A failed embedding call rests 60 s and recall falls back to keywords. Compose: `OLLAMA_MAX_LOADED_MODELS=2`, model-init pulls the embedding model (non-fatal). Learning tab line; `/api/learning/stats` → `vector_search`; assets `20261221`
- Local validation: 7 new tests (`tests/test_vector_search.py`), sqlite-vec loads in the Docker image. Not checked: the real embedding model, the 0.80 floor on real tickets (measure with Roman Urdu and English cases before trusting it), the browser render, the server
- [x] API test of all routes (146 checks) and its fixes (2026-12-21):
  - Groq JSON reports: gpt-oss thinks at low effort, JSON gets at least 2048 tokens and is retried once without JSON mode on `json_validate_failed`; a refused request no longer says "check GROQ_MODEL".
  - Gemini keys in Google's new `AQ.` format are accepted.
  - Hybrid Analysis address is now `https://hybrid-analysis.com/api/v2` (www. answers 301).
  - `SENTINEL_INTELLIGENCE_MASTER_KEY` set in `.env`, so threat-intel keys survive a restart (encrypted in the database).
  - Validation: 477 tests pass. Live: VirusTotal and Hybrid Analysis connected; the 3 Groq report routes answer. Gemini key is valid, but every Gemini model answered 503 "high demand" at test time.
- [x] Pick several common problems (up to 3) for one diagnosis (2026-12-21): the chips toggle; the API takes `playbook_ids`
  (`playbook_id` still works) and stores them "+"-joined. The checks of every problem run once each. Fixes, related
  findings and tips are the union of the problems picked; a check-up in the mix allows everything. The specialist is used
  only when one specialist owns every problem picked, otherwise the general technician.
  - Validation: 482 tests pass (5 new in `tests/test_multi_playbook.py`). Live: printer + no internet ran printer_status, check_internet and wifi_status in one session.
- [x] OWASP Top 10 security pass (2026-12-21):
  - Checked: pip-audit (no known vulnerable packages), bandit (SQL and agent warnings reviewed: placeholders/allow-lists, no injection), auth on every route, agent tokens, WebSockets.
  - Fixed: sessions are signed with their issue time and expire after 7 days (a new password ends all); login locks an address for 15 min after 5 wrong passwords, and logs failures; cross-site POST/PUT/PATCH/DELETE and WebSockets are refused (Origin / Sec-Fetch-Site); CSP with `script-src 'self'` (inline scripts moved to `login.js`, `theme.js`), X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, HSTS on https, `no-store` on the API; nginx sends only the real client address and hides its version; `no-new-privileges` on sentinel and nginx; `OPEN_ENROLLMENT=false` in this `.env`.
  - Validation: 487 tests (5 new in `tests/test_web_security.py`); live through nginx, 13 of 13 checks pass. `test_parallel_phase_runs_tools_concurrently` is timing-based and can fail on a busy laptop (passes alone).
  - Still open: HTTPS on the LAN (agents send their token over http there; ngrok is https), the container runs as root, and the dashboard password is short (10 characters).
- [~] Vector search, phase 2: playbook routing by meaning when keywords find no playbook (built with docs/13 below; inactive until the embedding model is pulled). [ ] Phase 3: backup AI answers and event logs
- [~] Backup AI keys and the decision board ([docs/13](docs/13-backup-ai-keys-and-decision-board.md), 2026-12-22):
  - Keys: `ollama_cloud` and `huggingface` are vault accounts (encrypted key, recorded permission, budget, never files), with Test buttons. HTTP 402 means "no credits": skipped for an hour, never a bad key.
  - Chain: rules → local Ollama → Ollama cloud (`gpt-oss:120b`) → Groq → Gemini (`LLM_FALLBACK`). Groq reports unavailable while every key rests.
  - Second opinion: stand-in reviewers (`SECOND_OPINION_STANDINS`, default `ollama_cloud,groq`) when Gemini fails or wrote the answer. The author never reviews itself; a stand-in gets at most 90 s.
  - Decision board (`agent_brain/decision_board.py`): gates 0-5 stored in the report and the decisions folder; gates 6-8 come from the live session in the UI. Confidence only goes down (evidence gate, a disagreeing reviewer → low + technician). Review runs only when it matters.
  - Model menu: `hf.co/<owner>/<repo>[:quant]` checked on the Hub (public, ungated, has a .gguf, licence) before Ollama downloads it. AI brain chain panel (`GET /api/ai/brain`). `learning/vector_eval.py` measures the meaning thresholds. Assets `20261222`.
  - Validation: 508 tests pass (21 in `tests/test_backup_ai_keys.py`). Live in Docker: keys loaded (Ollama cloud: key accepted, no credits; HF: token accepted); brain chain; 2 read-only diagnoses show the board (Groq answered and was left out as reviewer, Gemini 503 → "unavailable"); Hub checks; auth, CSRF and no key in any response, log or data file.
  - Browser (Playwright, headless Chromium through nginx): 21 of 21 checks pass for login, the AI brain chain, the HF form (malformed name, missing repo, repo without GGUF), the Ollama cloud and HF settings cards, the HF Test button and the 10-gate board of a real session. No JS errors; screenshots checked by eye. The AI account cards no longer mention uploads (assets `20261222b`).
  - Not done: local Ollama and the embedding model (C: drive full), so P4 (`vector_eval`, `evaluate`) has not run and 0.62 / 0.03 / 0.80 are placeholders. HF private-repo backup not built (outward-facing).
- [~] Empty Recycle Bin failed on Windows (2026-12-22): "Clear-RecycleBin: The system cannot find the path specified" twice on talhaashraf-it. The agent runs as a SYSTEM task, and Clear-RecycleBin empties only the bin of the account running it (SYSTEM's own, empty), while `cleanup_candidates` measured every user's bin (111 MB, none of it the signed-in user's). Now the agent deletes the items in each user's `<fixed drive>\$Recycle.Bin\<SID>` folder itself (keeps `desktop.ini`; read-only items too; an already-empty bin is a success; without admin rights the other users' bins are reported). Links and junctions are removed, never followed (a junction planted on a second drive could otherwise point SYSTEM at C:\Windows). Toolkit 1.10.1. 4 tests (`tests/test_recycle_bin.py`, one with a real junction), 512 pass. USER: the served `agent_builds/windows/DeviceHealthAgent.exe` is from 2026-10-19: rebuild it (`agent/build_windows.ps1`) and re-run the install command on the laptop, then approve the fix again.
- [~] DeepSeek as reviewer + backup brain (2026-12-22, docs/13 section 7): vault account `deepseek` (key, permission, budget, 402 = no balance for an hour, Test = free balance call), `llm/deepseek_provider.py` (reviewer `deepseek-v4-pro` with thinking, backup `deepseek-flash`; tool requests without thinking; JSON retry). First stand-in reviewer (`deepseek,ollama_cloud,groq`), backup after Groq (`ollama_cloud,groq,deepseek,gemini`), masked data only. UI card and names, assets `20261222c`. 9 tests (`tests/test_deepseek.py`), 521 pass. USER: rotate the key, top up the balance, enter the key in the DeepSeek card; then the live check.
- [x] Login form refused in Chrome (2026-12-22): `Referrer-Policy: no-referrer` (OWASP pass) makes browsers send `Origin: null` on the login form's POST, and the cross-site check refused it (403). Now `same-origin` (other sites still get no referrer), and `Origin: null` passes only with the browser's own `Sec-Fetch-Site: same-origin`. 1 test extended (`tests/test_web_security.py`); live: headless Chromium logs in through nginx.

## Phase 17: Recheck button after a diagnosis (2026-11-20)

- [~] `planner.recheck` / `compare_recheck` and `POST /api/troubleshoot/{id}/recheck`: re-runs the diagnosis's read-only checks (deduplicated, no benchmark, at most 6) as verify steps and compares findings with the diagnosis. Only findings whose check ran again are compared; a failed check is "not confirmed", never "cleared". Reports the main cause as cleared / still detected / not rechecked, plus cleared, remaining and new findings. Refused while the session is busy or the device is offline. Recorded as decision kind `recheck`. The session outcome is left as it was, so learning still trusts only approved fixes with their own re-check
- [~] UI: a Recheck panel under each finished diagnosis (button, then the result and "Recheck again"); asset versions `20261122`
- Local validation: 5 new tests (`tests/test_recheck.py`), full suite 433 passed. Not checked: the browser render, a real device

## Alignment review (2026-11-04)

- Reviewed the root task tracker, historical plans, reachable Git history, current backend paths, all 14 local decision JSON records, and local database/model metadata. The local database has no saved sessions, learned cases, tasks, or remediation audit rows; it does not establish the Ubuntu server's current state.
- Implemented scoped learning and persistent target origin, excluded container cases from fleet counts, and kept historical records intact. Legacy local cases with unknown origin are retained but not learned from.
- Removed globally embedded ticket examples and lessons; they remain available as eligible exports and selective recall. A build-policy fingerprint refreshes the old brain at startup when Ollama is available.
- Verification now leaves missing/failed checks unconfirmed and accepts only actual JSON booleans from AI verification, preventing false successful outcomes from entering learning.
- Aligned the Learning tab, README, model documentation, concurrency explanation, and historical-plan status with the current implementation.
- Validation: 276 tests passed (baseline 256); the 10-scenario offline Instant evaluation passed all seven scoring checks. Browser rendering and real-model Fast/Deep evaluation remain outstanding. Full details are in [docs/09-sentinel-review-and-alignment.md](docs/09-sentinel-review-and-alignment.md). No live device actions or server deployment were performed by this review.

## Ask Technician conversation fixes (2026-11-05)

- [~] Separate conversational prompt: answer the actual question in English only, use optional technical detail, ask for missing evidence, and distinguish historical snapshots from current observations. Per the user's language preference, shared AI principles and threat chat also require English answers regardless of the input language. Relevant existing domain/error-code guidance is included as reference knowledge, not device evidence.
- [~] Use the browser's conversation history; retain previous recommendations for follow-ups. Legacy API session ids remain stable and device-scoped; new sessions no longer share a default history. Bound and normalize history and reject privileged roles.
- [~] Supply snapshot age, device status and source to the model and decision record. Missing agent telemetry never falls back to another machine's data; general questions still work without a snapshot.
- [~] Clear the visible conversation when switching devices, prevent overlapping submissions, show a pending answer, and label snapshot timestamps. General answers no longer display an invented "Unknown" root cause.
- Local validation: 292 unit tests passed (16 added), JavaScript syntax passed, and isolated frontend logic checks passed for history, device switching, pending/error cleanup and historical labels. Browser rendering and real-model answer quality have not been checked. These changes are not yet deployed to the app at `http://10.164.48.204`; live validation remains outstanding.
