# AIops: the whole application on one page

Status: written 22 December 2026 from the source tree, `docker-compose.yml` and the project docs. Counts (routes, tools,
tests, tables) were checked in the code that day. For setup steps, see the top-level [README](../../README.md).

## 1. What AIops is

AIops (first named Sentinel) is an AI IT troubleshooter for Windows, Linux and macOS computers. A small agent runs on
each computer and reports its health. A person describes a problem ("the laptop keeps hanging"). AIops runs read-only
checks on that computer, turns the results into findings with rules, asks an AI for the root cause and ranked
solutions, and shows them as cards.

The golden rule: **the AI only suggests.** Nothing changes on a computer until a person clicks **Approve & run**.
After a fix, the same checks run again. Every AI decision, approval and rejection is saved as JSON in `decisions/`.

## 2. Big picture

```mermaid
flowchart LR
    Browser[Operator's browser] --> Nginx
    Agents[Device agents on Windows, Linux, macOS] --> Nginx
    Ngrok[ngrok public https URL, optional] --> Nginx
    Nginx[nginx :80 reverse proxy, login rate limit] --> App
    App[sentinel: FastAPI app, one uvicorn worker]
    App --> DB[(SQLite /data/sentinel.db)]
    App --> Decisions[decisions/ JSON audit trail]
    App --> Ollama[Local Ollama: aiops-brain model]
    App --> Cloud[Cloud AIs, optional: Ollama cloud, Groq, DeepSeek, Gemini]
    App --> TI[VirusTotal, Hybrid Analysis, optional]
    HostIP[hostip helper] --> App
```

- Browsers and agents always come in through nginx on port 80. LAN users use `http://<server IP>`; outside users use
  the ngrok URL.
- The app talks to the agents only through tasks the agents poll for. The server never opens a connection to a device.
- The AIs never touch a device. They read evidence and write advice.

## 3. Docker services

Defined in [docker-compose.yml](../../docker-compose.yml) (project name `sentinel`).

| Service | Image | What it does | Ports |
| --- | --- | --- | --- |
| `ollama` | `ollama/ollama` | Local AI. CPU settings: one request at a time, 2 models loaded, flash attention, 8-bit KV cache | internal 11434 |
| `model-init` | `ollama/ollama` | One shot: loads the base model (`qwen3:4b` by default) from `./models/` or pulls it, plus the embedding model `qwen3-embedding:0.6b`, then exits | none |
| `sentinel` | built from [Dockerfile](../../Dockerfile) (`python:3.12-slim`) | The FastAPI app: dashboard, API, agent endpoints, AI brain | `127.0.0.1:8000` (server only) |
| `hostip` | `alpine` | Writes the server's LAN IP every 30 s, so install commands follow a DHCP change | none (host network) |
| `nginx` | `nginx:1.27-alpine` | Reverse proxy with [aiops.conf](../../deploy/nginx/aiops.conf): login rate limit, WebSockets, trusted forwarding headers only from ngrok | `80` |
| `ngrok` | `ngrok/ngrok` | Public https URL when `NGROK_AUTHTOKEN` is set; waits quietly without it | `127.0.0.1:4040` |

Volumes: `ollama_data` (models), `sentinel_data` (the database), `hostinfo` (LAN IP). Bind mounts: `./models`,
`./decisions`, `./agent_builds` (read-only). An `edge` network with fixed addresses links nginx (`172.28.5.2`) and
ngrok (`172.28.5.10`).

The app runs **one worker on purpose**: live session events and agent task wake-ups are kept in memory.

## 4. Folder map

| Folder | What is in it | Key files |
| --- | --- | --- |
| [backend/](../../backend/) | The FastAPI server and all logic | `main.py` (routes), `config.py`, `auth.py` |
| [backend/agent_brain/](../../backend/agent_brain/) | The troubleshooting loop | `planner.py`, `findings.py`, `playbooks.py`, `specialists.py`, `decision_board.py`, `executor.py`, `session_store.py`, `knowledge/` |
| [backend/llm/](../../backend/llm/) | AI providers and the backup chain | `ollama_provider.py`, `backup.py`, `groq_provider.py`, `ollama_cloud_provider.py`, `deepseek_provider.py`, `gemini_provider.py`, `brain.py`, `catalog.py` |
| [backend/learning/](../../backend/learning/) | Learning from solved tickets | `store.py`, `vectors.py`, `model_builder.py`, `cloud_answers.py`, `admin.py`, `vector_eval.py` |
| [backend/install_templates/](../../backend/install_templates/) | Agent install and uninstall scripts per OS | `windows.ps1`, `linux.sh`, `macos.sh` |
| [frontend/](../../frontend/) | The dashboard (plain HTML, CSS, JavaScript) | `index.html`, `app.js`, `workbench.js`, `threat_intelligence.js`, `login.html`, `style.css` |
| [agent/](../../agent/) | The device agent and its builds | `monitor_agent.py`, `toolkit/`, `build_windows.ps1`, `install_windows.ps1` |
| [deploy/](../../deploy/) | Deployment helpers | `nginx/aiops.conf`, `deploy.md`, `backup.sh`, `export.*`, `import.*` |
| `models/` | Base model folders and the generated `aiops-brain` Modelfile | `migrate_model.py` |
| `decisions/` | Every AI decision and approval as JSON, with a daily index (gitignored) | |
| `agent_builds/` | The agent executables the server hands out (gitignored) | `windows/DeviceHealthAgent.exe` |
| [tests/](../../tests/) | Unit tests (pytest) and end-to-end checks | `conftest.py`, `e2e/` |
| [docs/](../) | Design notes, plans and this overview | `README.md`, `01`-`14` |
| [.claude/](../../.claude/) | Claude Code reviewer and QA agents, `/qa` skill | `agents/`, `skills/qa/` |
| [.github/workflows/](../../.github/workflows/) | Auto-deploy on push to `main` (self-hosted runner) | `deploy.yml` |

Root files: [README.md](../../README.md), [task.md](../../task.md) (task tracker), [requirements.txt](../../requirements.txt),
`.env.example` (setting names), [docker-compose.yml](../../docker-compose.yml), [Dockerfile](../../Dockerfile).

## 5. Backend modules by job

| Job | Files | What they do |
| --- | --- | --- |
| Web core | `main.py`, `auth.py`, `config.py`, `public_url.py`, `server_identity.py` | Routes, security headers, same-origin check, session login, settings, the server's public URL, "This server" device |
| Devices and tasks | `device_store.py`, `task_queue.py`, `task_signals.py`, `collectors.py`, `health_report.py`, `fleet_correlation.py` | Enrolled devices and their reports, the task queue agents poll, wake-ups, AI health reports, fleet view |
| Troubleshooting brain | `agent_brain/` | Playbooks (14 common problems), specialists (hardware, OS, network, general), checks, rule findings, the AI report, grounding, decision board, fixes, rechecks |
| AI providers | `llm/` | Local Ollama, the backup chain with masking, model catalog and switching, the `aiops-brain` prompt |
| Second opinion | `ai_verifier.py` | A different AI checks the answer: agree, partly or disagree |
| Learning | `learning/` | Learned cases, meaning search (sqlite-vec), building `aiops-brain`, saved cloud answers for training |
| Chat | `chat_agent.py`, `ai_technician.py` | AI Chat: the specialist runs read-only checks and answers; fix cards need approval |
| Security and threats | `security_agent.py`, `security_api.py`, `security_checks.py`, `security_chat.py`, `security_samples.py`, `security_store.py`, `threat_rules.py`, `threat_store.py` | Security posture, threat scans, behaviour findings, approved responses, sample transfers |
| Threat intelligence | `intelligence.py`, `intelligence_jobs.py`, `intelligence_secrets.py`, `virustotal.py` | Encrypted key vault (up to 5 keys per provider), budgets, hash lookups, approved file submissions, AI accounts |
| Alerts | `rules_engine.py`, `alert_store.py` | Dashboard alert rules (CPU, RAM, disk) and stored alerts |
| Other | `software_store.py`, `event_logs.py`, `decision_log.py`, `settings_store.py`, `workers.py`, `text.py` | Software inventory, grouped event-log errors, the decisions folder, saved settings, thread pools and the diagnosis limit (2 at once) |

## 6. One diagnosis from start to end

1. **Complaint.** The operator picks a device and a problem on **What's the issue?** (or types it). `POST /api/troubleshoot`.
2. **Intake.** The complaint is matched to up to 3 playbooks (picked, by words, or by meaning) and routed to a specialist.
3. **Checks.** The playbook's read-only checks are queued as agent tasks and run in parallel on the device.
4. **Instant findings.** Rules in `findings.py` turn the results into concrete problems within seconds, without AI.
   Mode `instant` stops here.
5. **AI report.** The answering AI writes the root cause and 3-4 ranked solutions as JSON. Mode `fast` (default)
   answers directly. Mode `deep` first lets the AI call more read-only tools, then thinks (streamed live).
6. **Grounding.** The server checks the AI's cause against the findings and sets the confidence from the evidence.
7. **Decision board.** Gates 0-5 are stored with the report: intake, evidence, rules, past cases, AI brain and grounding,
   review. Confidence can only go down, never up on an AI's say-so.
8. **Second opinion.** Only when it matters (confidence not high, a fix would change the device, or a backup AI wrote
   it). Disagreement lowers the confidence and asks for a technician.
9. **Solution cards.** **Approve & run**, **Mark as done** or **Reject**. A runnable card names an allow-listed tool.
10. **Fix and recheck.** Only after approval: the agent runs the tool, then the same checks run again (gates 6-7).
11. **Learn.** Only a verified fix becomes a trusted learned case (gate 8). Everything is written to `decisions/`.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant App as AIops server
    participant Ag as Device agent
    participant AI as AI chain
    Op->>App: complaint + device
    App->>Ag: read-only check tasks
    Ag-->>App: results
    App->>App: rule findings
    App->>AI: masked evidence + findings
    AI-->>App: root cause + ranked solutions
    App->>App: grounding, decision board, second opinion
    App-->>Op: solution cards
    Op->>App: Approve & run
    App->>Ag: approved fix task
    Ag-->>App: fix result
    App->>Ag: same checks again
    App-->>Op: verified or not, then learn
```

Live progress reaches the browser over the WebSocket `/ws/troubleshoot/{session_id}`.

## 7. The AI chain

| Order | Who | When it answers |
| --- | --- | --- |
| 0 | Rules (`findings.py`) | Always first, no AI |
| 1 | Local Ollama, model `aiops-brain` (built on `qwen3:4b`) | The normal brain; private, nothing leaves the server |
| 2 | Ollama cloud (`gpt-oss:120b`) | Local Ollama is unavailable |
| 3 | Groq | Ollama cloud is unavailable or has no credits |
| 4 | DeepSeek (`deepseek-flash`) | Groq's keys are all resting |
| 5 | Gemini | Last backup |

- Order setting: `LLM_FALLBACK` (default `ollama_cloud,groq,deepseek,gemini`). A slow Ollama is not replaced, only a
  missing one.
- **Masking:** device names, users, IP and MAC addresses and e-mail addresses are masked before any cloud call.
- **Second-opinion reviewers:** Gemini first, then the stand-ins DeepSeek (`deepseek-v4-pro`), Ollama cloud and Groq
  (`SECOND_OPINION_STANDINS`). The AI that wrote an answer never reviews it.
- **Keys:** cloud AI keys live in the encrypted key vault (Threat Intelligence settings), with recorded permission and a
  request budget. HTTP 402 (no credits) skips that AI for one hour. Groq keys come from `GROQ_API_KEY(S)`.
- **Learning from backups:** every backup answer is saved with its masked messages (`cloud_answers`); only Groq's go
  into the training export by default.
- The **AI model menu** shows the chain live (`GET /api/ai/brain`), switches the local model, and checks Hugging Face
  models (`hf.co/...`) before Ollama downloads them.

## 8. The device agent

- [agent/monitor_agent.py](../../agent/monitor_agent.py) reports health every 10 seconds by default and polls for tasks.
  A full performance snapshot is refreshed every 30 minutes.
- [agent/toolkit/](../../agent/toolkit/) (version 1.10.1) holds **63 allow-listed tools**. 11 are high risk, 12 medium,
  7 low and the rest read-only. Each tool has a fixed id, a typed parameter schema, a risk level and the operating systems
  it supports. Nothing outside this registry can run.
- Install: **Add Agent** shows one command per OS (for Windows, `irm http://SERVER/install/windows.ps1 | iex` as
  administrator). On Windows the agent runs as the SYSTEM scheduled task "Sentinel Agent"; its folder is limited to
  SYSTEM and Administrators.
- Agent endpoints: `/api/agents/hello`, `register`, `report`, `tasks/next`, `tasks/{id}/result`, `security/events`.
  The agent signs in with its own enrollment token.
- Builds: `agent/build_windows.ps1`, `build_linux.sh`, `build_macos.sh` (PyInstaller) write to `agent_builds/`.

## 9. Dashboard tabs

All tabs are in [frontend/index.html](../../frontend/index.html). Logic is in `app.js`; the security workbench,
component tests and file reputation in `workbench.js`; the Threat Intelligence panel in `threat_intelligence.js`.

| Tab | What it does | Main API |
| --- | --- | --- |
| Dashboard | Live monitoring of the selected device | `/ws/monitor`, `/api/agents` |
| What's the issue? | Start a diagnosis, see live reasoning, decision board and solution cards | `/api/troubleshoot` |
| Performance | Full performance test, OS and app updates, AI speed-ups, keyboard and mouse tester | `/api/agents/{id}/performance` |
| Software | Installed programs, update, uninstall, complete removal with a 7-day quarantine | `/api/agents/{id}/software` |
| Agents | Enrolled devices, AI health report (0-100), onboarding check-up | `/api/agents/{id}/health-report` |
| Alerts | Alert rules and triggered alerts | `/api/alerts` |
| Security | Firewall, antivirus, encryption, updates, open ports | `/api/agents/{id}/security` |
| Event Logs | Grouped event-log errors with AI explanation | `/api/agents/{id}/logs` |
| AI Chat | Chat with the specialist; it runs read-only checks; fix cards need approval | `/api/chat` |
| Learning | Learned cases, lessons, dataset export, rebuild | `/api/learning` |
| Live Troubleshooting | Running and queued diagnoses, fixes and rechecks across devices | `/api/troubleshoot/active` |
| Threat Detection | Threat scans, approved responses, Threat Intelligence (keys, hash lookups, submissions) | `/api/threats`, `/api/threat-intelligence` |
| Microsoft Removal | Microsoft product inventory, approved removal, installer repair (Windows) | `/api/microsoft` |
| Decisions | The audit trail of every AI decision and approval | `/api/decisions` |
| Add Agent | One-line install commands per OS | `/api/agents/enrollment`, `/install/{script}` |

## 10. API map

About **122 routes**: 97 in `main.py` and 25 in four routers. Every operator route needs the dashboard session; agent
routes need the agent's token.

| Prefix | Routes | Used for |
| --- | --- | --- |
| `/api/agents` | 38 | Agent enrollment, reports, tasks, plus per-device software, performance, logs, security, onboarding |
| `/api/troubleshoot` | 13 | Diagnoses, sessions, solutions, apply fix, recheck, feedback, playbooks, tools |
| `/api/threats` | 8 | Threat scans, proposals, approved actions, explanations |
| `/api/threat-intelligence` | 12 | Key vault settings and tests, hash lookups, uploads, analyses (`intelligence.py`, `security_samples.py`) |
| `/api/virustotal` | 7 | Older VirusTotal routes |
| `/api/security` | 6 | Investigations and behaviour findings |
| `/api/learning` | 6 | Cases, lessons, datasets, rebuild |
| `/api/ai` | 5 | AI status, brain chain, model list, pull, select |
| `/api/diagnostics` | 5 | Server-side diagnostics and logs |
| `/api/chat`, `/api/agent` | 7 | AI Chat turns, approve and reject |
| `/api/microsoft` | 4 | Microsoft inventory, removal, installer repair |
| Pages and others | rest | `/`, `/login`, `/logout`, `/install/{script}`, `/api/decisions`, `/api/fleet`, `/api/alerts`, `/api/server/identity` |
| WebSockets | 2 | `/ws/monitor`, `/ws/troubleshoot/{session_id}` |

## 11. Data and storage

**One SQLite database** (`/data/sentinel.db` in the `sentinel_data` volume) holds 29 tables:

| Store module | Tables |
| --- | --- |
| `device_store.py` | `devices`, `device_reports` (last 20 per device), `pending_agent_tokens` |
| `task_queue.py` | `agent_tasks` |
| `agent_brain/session_store.py` | `troubleshoot_sessions`, `troubleshoot_steps`, `remediation_audit` |
| `learning/store.py`, `vectors.py`, `cloud_answers.py` | `learned_cases`, `case_embeddings`, `backup_ai_answers` |
| `security_store.py` | `security_jobs`, `security_batches`, `security_events`, `security_findings`, `security_state`, `security_approvals`, `intelligence_jobs`, `intelligence_usage`, `intelligence_credentials`, `intelligence_observations`, `intelligence_audit`, `intelligence_submissions`, `second_opinions` |
| `threat_store.py` | `threat_scans`, `threat_marks` |
| `software_store.py`, `alert_store.py`, `settings_store.py` | `software_inventory`, `alerts`, `settings` |

Outside the database:

- `decisions/`: every diagnosis, approval and rejection as JSON, with a daily index.
- `models/aiops-brain/`: the generated Modelfile, `knowledge.json` and `training_data.jsonl`.
- Provider keys: encrypted in `intelligence_credentials` with `SENTINEL_INTELLIGENCE_MASTER_KEY`. Without that key,
  provider keys live only in memory.
- `agent_builds/`: the agent executables the install commands download.

## 12. Security model

- **Login:** one shared dashboard password (`DASHBOARD_PASSWORD`) gives a signed session cookie. nginx limits login
  attempts (10 per minute, burst 5).
- **Cross-site requests:** POSTs and WebSockets from another website are refused (`same_origin` in `main.py`).
  `Referrer-Policy: same-origin`.
- **Agents:** each device enrolls and gets its own token; the admin API key (`ADMIN_API_KEY`) is separate.
- **Suggest-only:** fixes, quarantines, deletions and file submissions each need their own explicit approval. The AI
  only ever sees read-risk tools while it investigates.
- **Privacy:** private data is masked before any cloud AI call. Keys are entered in authenticated settings, never in
  chat; key text is never returned by the API.
- **Container:** `no-new-privileges`; port 8000 answers only on the server itself.

## 13. Configuration

Settings come from `.env` (template: `.env.example`). Names only, by group:

| Group | Variables |
| --- | --- |
| Local AI | `LLM_PROVIDER`, `OLLAMA_HOST`, `OLLAMA_MODEL`, `OLLAMA_NUM_CTX`, `OLLAMA_TIMEOUT_SECONDS`, `OLLAMA_THINK`, `OLLAMA_MAX_THINKING_CHARS`, `OLLAMA_SAMPLING`, `OLLAMA_KEEP_ALIVE`, `OLLAMA_MAX_PARALLEL` |
| Cloud AI | `GROQ_API_KEY`, `GROQ_API_KEYS`, `GROQ_MODEL`, `LLM_FALLBACK` (other AI keys go in the vault) |
| Meaning search | `VECTOR_SEARCH`, `EMBEDDING_MODEL`, `VECTOR_MIN_SIMILARITY` |
| Diagnosis | `DIAGNOSIS_MODE`, `AGENT_MAX_STEPS`, `DIAGNOSIS_THINKING`, `AGENT_AI_TIMEOUT_SECONDS`, `AGENT_AI_TIMEOUT_SECONDS_DEEP`, `MAX_CONCURRENT_DIAGNOSES` |
| Access | `DASHBOARD_PASSWORD`, `ADMIN_API_KEY`, `SENTINEL_INTELLIGENCE_MASTER_KEY`, `OPEN_ENROLLMENT` |
| Devices | `ONBOARDING_CHECK`, `THREAT_SCAN_MINUTES`, `SENTINEL_PUBLIC_URL`, `AIOPS_SERVER_HOSTNAME`, `AIOPS_SERVER_DEVICE_ID` |
| Workers and learning | `AI_WORKER_THREADS`, `DEFAULT_WORKER_THREADS`, `LEARNED_MODEL_NAME`, `LEARNING_USE_MODEL`, `LEARNING_REBUILD_EVERY`, `DECISIONS_DIR` |
| Public URL | `NGROK_AUTHTOKEN`, `PUBLIC_URL_FROM_NGROK` |

## 14. Run and deploy

| Task | Command or place |
| --- | --- |
| Start everything | `docker compose up -d --build`, then open `http://localhost` |
| Rebuild only the app | `docker compose up -d --build --no-deps sentinel`; if port 80 gives an empty reply, `docker compose up -d --force-recreate --no-deps nginx` |
| Logs | `docker compose logs -f sentinel` |
| Auto-deploy | Push to `main` runs [deploy.yml](../../.github/workflows/deploy.yml) on the self-hosted server: copies the kept `.env`, then builds and restarts |
| Public URL | Set `NGROK_AUTHTOKEN` and restart; free URLs change on every ngrok restart |
| Backup and move | `deploy/backup.sh`, `deploy/export.*`, `deploy/import.*`; see [07-moving-to-another-pc.md](../07-moving-to-another-pc.md) and [deploy.md](../../deploy/deploy.md) |

## 15. Tests and quality checks

- **Unit tests:** 521 pytest tests in 46 files under [tests/](../../tests/), all passing on 22 December 2026. Run them
  with the project venv: `C:\Users\talhaashraf\Documents\AiOps\Scripts\python.exe -m pytest -q -p no:cacheprovider`.
- **End to end:** [tests/e2e/](../../tests/e2e/) has API and browser checks. A Playwright run through nginx passed 21
  of 21 UI checks (login, AI brain panel, Hugging Face form, settings cards, decision board).
- **Accuracy:** `python -m backend.agent_brain.evaluate` scores the brain on fixed cases; `backend/learning/vector_eval.py`
  measures the meaning-search thresholds (needs the local embedding model).
- **Review helpers:** `.claude/agents/` (reviewer and QA agents) and the `/qa` skill.

## 16. Status today (22 December 2026)

| Area | State |
| --- | --- |
| App, dashboard, agents, decision board | Built and tested; Docker Desktop on the laptop is currently stopped |
| Local Ollama brain | Not running: the laptop's drive was too full to download the model. Diagnoses fall back to cloud AIs |
| Cloud AIs | Groq answers. Gemini returned 503. Ollama cloud has no credits. DeepSeek is wired in but needs a new key and a balance top-up |
| Second opinion | DeepSeek is the planned reviewer; until it has a balance, reviews mostly show "unavailable" |
| Windows agent | The Recycle Bin fix (toolkit 1.10.1) needs a rebuilt `DeviceHealthAgent.exe` and a reinstall on each laptop |
| Meaning search | Built; inactive until the embedding model is pulled |
| 500+ laptop design | [docs/14](../14-ai-decision-board-and-device-history-plan.md) is a proposal: PostgreSQL, serial-number history, reports. Not built |
| Known limits | One API worker; one shared password (no named users yet); device reports keep only the last 20 per device |

## 17. Where to read more

| Document | Read it for |
| --- | --- |
| [README.md](../../README.md) | Setup, tabs, adding devices |
| [docs/README.md](../README.md) | Index of all design documents |
| [09-sentinel-review-and-alignment.md](../09-sentinel-review-and-alignment.md) | Purpose, architecture, history |
| [13-backup-ai-keys-and-decision-board.md](../13-backup-ai-keys-and-decision-board.md) | Backup AIs, keys, decision board, DeepSeek |
| [14-ai-decision-board-and-device-history-plan.md](../14-ai-decision-board-and-device-history-plan.md) | The plan for 500+ laptops |
| [task.md](../../task.md) | What was built, phase by phase, and what is still open |
