# AIops: AI IT troubleshooter

Originally named Sentinel. For its purpose, development history, decision review, and current implementation status, see [the project review](docs/09-sentinel-review-and-alignment.md).

AIops monitors Windows, Linux and macOS computers and troubleshoots their software and hardware problems with a **local AI** (Ollama). You describe a problem, such as "internet is slow" or "the laptop keeps hanging". AIops then:

1. runs diagnostic checks on the chosen device, in parallel;
2. turns the results into concrete findings within seconds, using rules and no AI;
3. lets the AI think the evidence through and suggest **3-4 ranked solutions**, best first;
4. runs a solution **only after you approve it**, then checks the device again to confirm the fix.

**The AI never changes a computer by itself.** It only suggests. Every action is a button a person clicks and confirms. Every AI decision and every approval is saved in the `decisions/` folder.

## What is in the dashboard

| Tab | What it does |
| --- | --- |
| **What's the issue?** | Describe a problem or pick a common one: slow PC, no internet, Wi-Fi drops, disk full, high CPU/RAM, printer, stuck updates, crashes, battery, sound, security, hardware, OS health, performance test or full check-up. The AI's reasoning streams live, and the solutions come as cards with **Approve & run**, **Mark as done** and **Reject**. |
| **Performance** | One full test per device: live load, the busiest programs, a CPU/disk/network benchmark, start-up time and what slows it, hardware, disk health, battery, and keyboard/mouse/touchpad status. Every waiting OS and app update is listed with **Update** buttons. **Analyse with AI** asks for 3-4 ranked speed-ups. The tab also has a keyboard and mouse tester for the computer you browse from: it flags stuck keys, double-typing keys and worn mouse switches. |
| **Software** | Every installed program with its version, size and available update. **Update** uses winget, apt or dnf. **Uninstall** runs the program's own silent uninstaller. **Remove completely** also finds the folders, shortcuts and registry keys it left behind and moves the ones you tick to a quarantine you can restore for 7 days. |
| **Agents** | Enrolled devices with an **AI health report**: a 0-100 score, every detected issue and full system details. Each new device gets an automatic onboarding check-up. |
| **Dashboard, Alerts, Security, Event Logs** | Live monitoring, alert rules, the security posture (firewall, antivirus, encryption, updates, open ports) and grouped event-log errors. These work without any AI. |
| **AI Chat** (was Ask Technician) | Chat with the local AI in your own words, e.g. "internet is slow, check it". The specialist for the problem picks read-only checks, the device runs them, and the AI answers from the results. That is 2 rounds of checks normally and 4 with **Think deeper**, at most 6 checks per message. If a fix tool would solve what it found, the answer carries a card: nothing runs until you click **Approve & run**. The approved change is recorded and checked again. General questions are answered without any check. |
| **Learning** | Past tickets and the lessons the AI learned from them. |
| **Live Troubleshooting** | Running and queued diagnoses, approved fixes, and re-checks across devices. Two diagnoses can run at once by default. |
| **Threat Detection** | Read-only threat scans with evidence and separately approved response actions (rescan, quarantine, end process, delete). Its **Threat Intelligence** panel looks up file hashes on VirusTotal and Hybrid Analysis with your own keys. Sending a file to a provider needs a separate approval naming the provider and the file. |
| **Microsoft Removal** | Microsoft product inventory, approved removal, and installation-blocker repair on Windows. |
| **Decisions** | The audit trail of every AI decision and every approval or rejection. |
| **Add Agent** | A one-line install command for each OS. |

## Quick start (Docker)

You need Docker Desktop on Windows (WSL 2) or Docker Engine on Linux.

```powershell
git clone https://github.com/Talhaaashraf/Sentinel-LOCAL-DEVICE-AGENT.git
cd Sentinel-LOCAL-DEVICE-AGENT
Copy-Item .env.example .env
```

Edit `.env`:

- `DASHBOARD_PASSWORD` and `ADMIN_API_KEY`: two different long random values.
- `OLLAMA_MODEL`: `qwen3:4b` (default for the CPU server); choose `qwen3:8b` only when enough memory is available and you have checked its accuracy and response time on your hardware.
- `SENTINEL_PUBLIC_URL=auto`: install commands use this server's LAN IP, detected by the `hostip` service (a DHCP change is followed). Or set a fixed `http://<LAN IP>`; Add Agent warns when that IP is no longer the server's.

Then start everything:

```powershell
docker compose up -d --build
docker compose ps
```

- Open **<http://localhost>** and sign in with `DASHBOARD_PASSWORD`.
- The first start downloads the model (2.5-5 GB) and builds the `aiops-brain` model from it, so give it a few minutes.
- When it is ready, every service is healthy and `model-init` shows `Exited (0)`.

| Service | Role |
| --- | --- |
| `nginx` | Reverse proxy on **port 80**: the address for the browser and for new agents. |
| `sentinel` | The FastAPI app. Its database lives in the `sentinel_data` volume. Port 8000 answers only on the server itself (`127.0.0.1`); devices and browsers use nginx on port 80. |
| `ollama` | The local AI. Models live in the `ollama_data` volume. |
| `model-init` | Loads the base model once at startup, then exits. |
| `ngrok` | Optional: publishes nginx on a public https URL when `NGROK_AUTHTOKEN` is set. |

To reach the dashboard from outside your network, put your token from <https://dashboard.ngrok.com> into `NGROK_AUTHTOKEN` and run `docker compose up -d` again. Add Agent then shows the https URL. Free ngrok URLs change whenever ngrok restarts.

More detail: [docs/04-docker.md](docs/04-docker.md). Moving to another PC: [docs/07-moving-to-another-pc.md](docs/07-moving-to-another-pc.md). Deploying on a PC that has only Docker (no source code, Intel or ARM): [deploy/deploy.md](deploy/deploy.md).

## Add devices (agents)

1. Open **Add Agent**. Check the server address: `http://<server IP>` on the LAN, or the ngrok https URL.
2. Copy the command for the device's system and run it there. No token is needed: the same command works on every device, each
   device becomes its own entry, and running it again on a device keeps that device.

   ```powershell
   # Windows: PowerShell as Administrator
   irm "http://SERVER/install/windows.ps1" | iex
   ```

   ```bash
   # Linux / macOS
   curl -fsSL "http://SERVER/install/linux.sh" | sudo bash
   curl -fsSL "http://SERVER/install/macos.sh" | sudo bash
   ```

   With `OPEN_ENROLLMENT=false` the page adds a one-time token (single use, 24 hours) to the command instead.

The script installs the agent from `agent_builds/` when a prebuilt binary exists, otherwise from the Python bundle. It runs as SYSTEM on Windows (a Scheduled Task), as a systemd unit on Linux and as a LaunchDaemon on macOS. The page waits until the device connects.

Agents only make outbound connections: they send reports and long-poll for work. No port is opened on the device, so devices behind NAT work too. When the server's toolkit gains new checks, some features say "needs the newer agent": re-run the install command on that device.

Optional per-device limits in the agent's `agent_config.json`:

```json
{ "allow_remediation": true, "max_risk": "high" }
```

`"allow_remediation": false` allows diagnostics only. `"max_risk": "low"` or `"medium"` refuses riskier actions. The device enforces these limits itself, whatever the server asks.

## The AI brain

- **Models.** Click the AI chip at the top right to switch models. **Download** pulls a model with a progress bar, and **Switch** frees the old one first. The choice survives restarts.

  | Model | Download | Free RAM | License | Typical answer on a laptop CPU |
  | --- | --- | --- | --- | --- |
  | `qwen3:4b` (default) | 2.5 GB | 4 GB | Apache 2.0 | about 2 min |
  | `qwen3:8b` | 5.2 GB | 7 GB | Apache 2.0 | about 3-5 min |
  | `qwen2.5:3b` | 1.9 GB | 3 GB | Qwen Research, no commercial use | about 1-1.5 min |

- **`aiops-brain`.** At startup AIops builds its own model on top of the selected one with troubleshooting principles: evidence first, suggest only, 3-4 solutions, and honest uncertainty. Relevant trusted tickets are retrieved separately for the same OS and playbook; old tickets are not embedded as global examples. This does not retrain the model's weights. The Learning tab exports a dataset for possible future fine-tuning. See [docs/05-self-improving-model.md](docs/05-self-improving-model.md).
- **Meaning search for past cases (sqlite-vec).** Similar past tickets are found by words and by meaning, so "net nahi chal raha" can recall a solved "No internet connection" case. Each complaint gets an embedding from a small local model in the same Ollama (`EMBEDDING_MODEL`, default `qwen3-embedding:0.6b`, multilingual, about 0.6 GB; `model-init` pulls it). Embeddings live in the existing SQLite database (table `case_embeddings`) and are compared with the sqlite-vec extension: no new server, and nothing leaves the server. The same OS and playbook filters apply. A case counts when its words match as before, or its meaning is at least `VECTOR_MIN_SIMILARITY` (default 0.80; tune it per model). When the embedding model or Ollama is missing, recall uses the keyword match alone. The Learning tab shows the state. Ollama keeps two models loaded (`OLLAMA_MAX_LOADED_MODELS=2`), so recall never unloads the chat model.
- **Specialist agents.** Each diagnosis is handed to one specialist, chosen by rules from the matched problem type, never by the model:

  | Specialist | Problem types | Deep-mode checks it may run |
  | --- | --- | --- |
  | **Hardware** | hardware check, battery, sound, printer | hardware health, disk SMART, battery, input devices, drivers, printer and port tests |
  | **Operating system** | OS health, updates, crashes, slow PC, high CPU/RAM, disk full, performance | processes, start-up and boot time, services, updates, crashes, cleanup, drivers |
  | **Network** | no internet, Wi-Fi drops | internet stages, ping, DNS, port tests, Wi-Fi, network drivers, firewall |
  | **General technician** | security, full check-up, anything else | every read-only check |

  All of them use the same brain, the selected AI model (`aiops-brain` on Ollama by default). A specialist adds its own instructions: what to focus on and what not to conclude. It may run only the read-only checks of its own area. The report shows which specialist handled it, and so does the decision record. `GET /api/troubleshoot/specialists` lists them.
- **Reasoning support.** Selective domain and error-code knowledge supports the diagnosis. The report includes considered hypotheses, ruled-out causes, verification steps, uncertainty, and escalation guidance. Recent similar problems across devices can produce a fleet correlation note; this is a clue, not proof of a shared cause.
- **Deep thinking** in deep mode: the model reasons before writing the diagnosis (`DIAGNOSIS_THINKING=true`, within `OLLAMA_MAX_THINKING_CHARS`), and the reasoning streams live in the session view. Fast mode answers directly. Chat, summaries and log analysis answer directly unless you tick **Think deeper**.
- **Checked answers.** The findings are split into those that can explain the complaint and separate problems. The AI names the one it blames (its answer must follow a JSON schema), and the server checks it: a finding that cannot cause the complaint is never reported as the cause, and "high" confidence needs a severe finding that can. Measure it with `python -m backend.agent_brain.evaluate` (inside the container).
- **Speed modes** on the What's the issue? tab:

  | Mode | What runs | Typical time on a laptop CPU |
  | --- | --- | --- |
  | **Instant** | Parallel checks and rules, no AI. Also used automatically when the AI is offline or too slow. | 5-15 s |
  | **Fast** (default) | Checks, rules and one direct AI report. | about 1-3 min (expected; measure with the evaluation) |
  | **Deep** | The AI also runs extra read-only checks before reporting. | 5-15 min |

  Up to two diagnosis sessions run at once (`MAX_CONCURRENT_DIAGNOSES=2`); further sessions queue. Model generation remains one call at a time by default (`OLLAMA_MAX_PARALLEL=1`), so their diagnostic checks can overlap while AI calls wait their turn.
- **Cloud option.** Set `LLM_PROVIDER=groq` and `GROQ_API_KEY` to use Groq instead of the local model.
- **Backup brain when Ollama is down.** With the local model (`LLM_PROVIDER=ollama`), when Ollama is not running or its model is missing, the AI still answers: first Groq (when `GROQ_API_KEY` is set), then Gemini (when it is turned on in Threat Intelligence Settings; its budget applies). Device names, users, IP and MAC addresses and e-mail addresses are masked before anything is sent. A slow Ollama is not replaced, only a missing one. The report and chat show "Answered by Groq (backup: Ollama unavailable)", and Gemini does not review an answer it wrote itself. Set the order or turn it off with `LLM_FALLBACK` (default `groq,gemini`; `off`). Nothing runs on a device without a person's approval.
- **Backup answers are saved for training.** Every backup answer is stored, masked: the messages sent and the reply (newest 5000). The Learning tab counts them, and **Export backup AI answers** downloads them as chat JSONL for a later fine-tune of the local model (the rebuild also writes `models/aiops-brain/backup_ai_answers.jsonl`). Gemini's answers are kept but left out of the export, because Gemini's terms restrict using its output to build other models; add `?include_gemini=true` only if that is allowed for you. Nothing trains automatically.
- **Second opinion (Gemini, optional, off by default).** Gemini checks the local AI's answers against the same evidence and shows **Gemini agrees / partly agrees / disagrees** with its reason. It covers diagnoses, AI Chat answers, threat analyses and file-reputation explanations. **Review loop:** when Gemini disagrees (or partly agrees and names concerns) with a diagnosis, chat answer or threat analysis, the local AI reads Gemini's points, re-examines the same evidence and writes its answer once more, and Gemini checks that one. The local AI stays the brain (the evidence decides, not Gemini), at most one revision per answer, and the dashboard shows "Revised after review" with Gemini's first reason. A diagnosis is reviewed before it is shown, so an approved fix always matches the report on screen; with Gemini on, a diagnosis takes a little longer. Turn it on in Threat Detection > Threat Intelligence Settings > **Gemini (second opinion)**: API key(s), the recorded permission, a budget and the model id (default `gemini-3.8-flash`; change it if Google retires it). Device names, users, IP and MAC addresses and e-mail addresses are masked before anything is sent. It never receives files, and it never runs, approves or blocks a fix: a person still approves every fix.
- **Agreement score.** The Learning tab shows how often the local AI and Gemini agreed over the last 30 days, per specialist (Hardware, OS, Network, General, Security), and names the weakest area. The score counts the local AI's first answers; checks of revised answers are shown apart ("after revision"). Only labels are stored (kind, specialist, verdict, model), never questions or answers. Agreement is a signal, not proof: Gemini's verdict never trains the local model; only fixes that worked count as correct. The Gemini budget defaults to 5 requests/minute and 20/day, the free tier's reported limits for Gemini 3.8 Flash, so not every answer is checked on the free tier.
- **File verdict cross-check.** **Explain provider evidence with AI** now also gives the local AI's own verdict (malicious, suspicious, clean, unknown) and compares it with VirusTotal / Hybrid Analysis: **match**, **MISMATCH** (review the file by hand), or not enough evidence. A provider's "unknown" or zero detections never counts as proof that a file is clean.

## Security model

- **Suggest-only.**
  - While investigating, the AI sees only read-only tools.
  - A solution can run only if it names a registered fix tool, the arguments pass validation, and a person clicks **Approve & run** and confirms.
  - There is no auto-fix setting, and tools meant only for people, such as installing OS updates, are never offered by the AI.
  - A test pins every code path that can change a device.
- **No arbitrary commands.**
  - The server only sends tool ids and validated arguments: inventory ids, update ids, scan ids.
  - The agent looks everything up again on the device and runs commands as argument lists, never through a shell.
  - Service restarts use an allow-list, and process kills need the exact PID and name.
- **One change at a time.** A device runs one approved change at a time, and a second one is refused until the first finishes, even across a server restart.
- **The agent's folder is locked.**
  - On Windows the installer creates the folder under a random name, with only SYSTEM and Administrators allowed, checks it, then renames it into place. A standard user can neither plant code for the SYSTEM agent nor read its token. If another process interferes, the install stops instead.
  - An existing folder is moved aside, never walked. Some items are carried over, each into fresh locked files: the agent's identity, its remembered uninstalls, and the quarantine batches it wrote. That happens only when SYSTEM or an administrator owns them.
  - The agent only trusts scans and quarantine manifests it wrote itself.
  - Agents installed before 1.4.0 kept their token where every user could read it. Reinstall them with a new token from Add Agent.
- **Reversible removals.**
  - Leftovers of uninstalled programs go to a quarantine for 7 days, with registry keys exported first.
  - The agent's own folder, Windows and shared folders are never offered for removal.
  - Items that contain a link or junction are left for a person to remove.
- **Updates.** OS and app updates install only after you tick them and confirm. AIops never restarts a computer; it tells you when a restart is needed.
- **Threat Intelligence keys and samples.**
  - Provider keys are entered in the dashboard, never in chat. They are encrypted, never shown again, and never sent to agents.
  - Each provider (VirusTotal, Hybrid Analysis, Gemini) can hold up to 5 keys (**Add as extra key**). The budget (requests per minute and per day) applies to each key. A lookup uses the first key that is within its budget. A key that gets a rate limit (429) or is rejected (401) rests, and the request moves on to the next key. Uploads and their status checks always use key 1, the account the approval was given for. Adding or removing an extra key keeps approvals and cached reports; replacing key 1 counts as a new account.
  - With `SENTINEL_INTELLIGENCE_MASTER_KEY` set, the encrypted keys are kept in the database and survive restarts. The deploy workflow creates this key once on the server. Never change it, or the saved keys become unreadable and must be entered again.
  - Only hashes are looked up automatically. A file is uploaded only after a single-use approval for that provider and that file, and the agent never opens a file the antivirus flagged in order to hash it.
- **Records.**
  - `decisions/` holds every AI decision, approval, rejection and result as JSON, with a daily `index.md`.
  - A change is recorded twice: when it is approved, and when the device's result arrives. Both survive a server restart. If a result never arrives, the change is recorded with an unknown outcome.
  - The remediation audit log is at `GET /api/troubleshoot/audit`.
  - `decisions/` holds device data, so it is git-ignored.
- **Access.**
  - The dashboard, its API and WebSockets need the `DASHBOARD_PASSWORD` login.
  - Agents use their own secret, which the install script generates on the device. By default anyone who can reach the server's
    address can add a device (`OPEN_ENROLLMENT=true`); set it to `false` for one-time tokens when the address is public (ngrok).
  - Behind ngrok the session cookie is `Secure`, and nginx rate-limits login attempts.
  - Never publish port 8000 to the internet.

## Configuration (`.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `LLM_PROVIDER` | `ollama` | `ollama` or `groq` |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Ollama address (Docker sets `http://ollama:11434`) |
| `OLLAMA_MODEL` | `qwen3:4b` | Base model, until one is picked in the model switcher |
| `MAX_CONCURRENT_DIAGNOSES` | `2` | Diagnosis sessions admitted at once; additional sessions queue |
| `OLLAMA_NUM_CTX` | `8192` | Context window |
| `OLLAMA_TIMEOUT_SECONDS` | `600` | Per-call timeout |
| `OLLAMA_KEEP_ALIVE` | `10m` (`.env.example`: `30m`) | How long the model stays in RAM (reloading costs 10-30 s) |
| `OLLAMA_MAX_PARALLEL` | `1` | AI calls that run at the same time; more than one crawls on a laptop CPU |
| `OLLAMA_THINK` | `false` | Thinking for calls that do not choose for themselves |
| `GROQ_API_KEY`, `GROQ_MODEL` | none | Optional cloud provider, and the first backup while Ollama is down |
| `LLM_FALLBACK` | `groq,gemini` | Backup AI order while Ollama is unavailable; `off` turns the backup off |
| `VECTOR_SEARCH` | `on` | Meaning search for past cases (sqlite-vec); `off` = keyword match only |
| `EMBEDDING_MODEL` | `qwen3-embedding:0.6b` | Local Ollama embedding model for meaning search |
| `VECTOR_MIN_SIMILARITY` | `0.80` | How close in meaning a past complaint must be to count on its own (0.5-0.99) |
| `GROQ_API_KEYS` | empty | More Groq keys, comma-separated; a rate-limited or rejected key rests and the next one answers |
| `DIAGNOSIS_MODE` | `fast` | Default speed: `instant`, `fast` or `deep` |
| `DIAGNOSIS_THINKING` | `true` | Deep thinking for diagnosis reports in deep mode (fast mode answers directly) |
| `OLLAMA_MAX_THINKING_CHARS` | `6000` | Thinking stops here and the answer is written from the reasoning so far |
| `OLLAMA_SAMPLING` | `qwen` | Qwen3's recommended sampling; `legacy` (temperature 0.2) to compare in the evaluation |
| `AGENT_MAX_STEPS` | `3` | Extra AI investigation rounds in deep mode |
| `AGENT_AI_TIMEOUT_SECONDS` | `300` | Longest one AI call may take. Past it the rule-based diagnosis is shown. Calls with thinking use `AGENT_AI_TIMEOUT_SECONDS_DEEP` (900). |
| `ADMIN_API_KEY` | none | `X-Admin-Key` for `DELETE /api/agents/{id}`; also the login password when `DASHBOARD_PASSWORD` is empty |
| `DASHBOARD_PASSWORD` | none | Turns on the dashboard login |
| `SENTINEL_INTELLIGENCE_MASTER_KEY` | empty (the deploy workflow creates one on the server) | Encrypts saved VirusTotal / Hybrid Analysis / Gemini keys; without it they live only in memory |
| `ONBOARDING_CHECK` | `true` | AI check-up the first time a device reports |
| `THREAT_SCAN_MINUTES` | `60` | How often every online device gets a read-only threat scan; `0` means only on **Scan now** |
| `OPEN_ENROLLMENT` | `true` | Install commands need no token; `false` asks for one-time tokens (use it with a public address) |
| `SENTINEL_PUBLIC_URL` | ngrok URL, else detected LAN IP | Server address in install commands; `auto` = detected LAN IP |
| `AIOPS_SERVER_HOSTNAME` | written by the deploy workflow | The host's name: its AIops agent is shown as "This server" instead of the container |
| `AIOPS_SERVER_DEVICE_ID` | empty | Pins "This server" to one agent when several have the host's name |
| `AI_WORKER_THREADS`, `DEFAULT_WORKER_THREADS` | `4`, `16` | Thread pools for AI work and for everything else, kept apart so a slow model never stalls the dashboard |
| `NGROK_AUTHTOKEN` | empty | Turns on the public https URL |
| `PUBLIC_URL_FROM_NGROK` | `true` | Use the live ngrok URL in install commands |
| `LEARNED_MODEL_NAME` | `aiops-brain` | Name of AIops' own model in Ollama |
| `LEARNING_USE_MODEL` | `true` | Use that model instead of the plain base model |
| `LEARNING_REBUILD_EVERY` | `3` | Rebuild it after this many new lessons |
| `DECISIONS_DIR` | `decisions` | Where decision records are written |

## Run without Docker (development)

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env          # then edit it as above, with OLLAMA_HOST=http://127.0.0.1:11434
winget install Ollama.Ollama
ollama pull qwen3:4b
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. In this mode, "this server" in the device lists is your own computer. In Docker it is only the container: diagnose your PC by installing the agent on it.

## API overview

All routes need the dashboard login, except the agent and enrollment routes.

- **Monitoring:**
  - `GET /api/diagnostics`, `/api/diagnostics/health|security|logs`
  - `POST /api/diagnostics/logs/diagnose`
  - `GET /api/alerts`
  - WebSocket `/ws/monitor`
- **Troubleshooting:**
  - `POST /api/troubleshoot` `{issue, device_id, playbook_id?, mode?}`
  - `GET /api/troubleshoot/{id}`
  - `POST /api/troubleshoot/{id}/fixes/{index}/apply`
  - `POST /api/troubleshoot/{id}/solutions/{index}/decision` `{decision: done|rejected}`
  - `POST /api/troubleshoot/{id}/recheck`: after a finished diagnosis, run its read-only checks again (up to 6, no AI) and compare the findings: cause cleared / still detected, what cleared, what is new. A failed check is never counted as cleared. Nothing changes on the device, and the session's outcome is not changed (only an approved fix and its own re-check mark it resolved). The **Recheck** button sits under the diagnosis
  - WebSocket `/ws/troubleshoot/{id}`
  - `GET /api/troubleshoot/playbooks|specialists|targets|sessions|audit`
- **Performance:**
  - `POST /api/agents/{id}/performance/test`
  - `GET /api/performance/jobs/{job_id}`
  - `GET /api/agents/{id}/performance/latest`
  - `POST /api/agents/{id}/performance/analyse`
  - `POST /api/agents/{id}/os-updates/install` `{update_ids: [...]}`
- **Software:**
  - `GET /api/agents/{id}/software`
  - `POST /api/agents/{id}/software/scan|uninstall|update|leftovers|quarantine|restore|quarantine-list|leftovers/review`
  - `GET /api/software/jobs/{job_id}`
- **AI:**
  - `GET /api/ai/status`, `GET /api/ai/models`
  - `POST /api/ai/models/select|pull`
  - `POST /api/chat` `{message, device_id, think?, conversation_history?}` starts an AI Chat turn; `GET /api/chat/turns/{id}` shows its progress and answer; `POST /api/chat/turns/{id}/approve|reject` `{proposal_id}` decides its fix card
  - `GET|POST /api/agent/chat` (older one-shot chat from the snapshot, kept for compatibility)
  - `GET /api/decisions`
  - `GET /api/learning/stats|cases|lessons`, `POST /api/learning/rebuild`
- **Threats and Threat Intelligence:**
  - `GET /api/threats`, `GET /api/threats/{id}`, `POST /api/threats/{id}/scan|actions|proposal|marks|explain|chat`
  - `GET|POST /api/threat-intelligence/{provider}/settings`, `POST /api/threat-intelligence/{provider}/test` (provider: `virustotal`, `hybrid_analysis` or `gemini`), `GET /api/threat-intelligence/{provider}/files/{sha256}` (file providers only)
  - `POST /api/threat-intelligence/{provider}/check-file`, `POST|DELETE /api/threat-intelligence/{provider}/uploads/{token}`, `GET /api/threat-intelligence/{provider}/analyses/{token}`
  - `POST /api/security/investigations`, `GET /api/security/{id}/findings`, `POST /api/security/{id}/sample-transfer`
- **Fleet:**
  - `GET /api/agents`, `/api/agents/{id}/diagnostics|security|logs|alerts|tasks|health-report|onboarding`
  - `DELETE /api/agents/{id}` (also needs the `X-Admin-Key` header)
  - `POST /api/agents/generate-token`
  - `GET /api/server/identity`
- **Agent channel** (agent token):
  - `POST /api/agents/register`, `POST /api/agents/report`
  - `GET /api/agents/tasks/next`, `POST /api/agents/tasks/{task_id}/result`
- **Enrollment** (enrollment token):
  - `GET /install/{windows.ps1|linux.sh|macos.sh}?token=`
  - `GET /api/agents/bundle?token=`
  - `GET /api/agents/binary/{windows|linux|mac}?token=`

## Tests

```powershell
pip install -r requirements.txt pytest
python -m pytest -q
```

[tests/e2e/](tests/e2e/README.md) has live checks against the running stack: API flows, a headless-browser check of every tab, and a full-removal test on a dummy program.

## Building the agent

Build on each target OS, because PyInstaller does not cross-compile. On Windows run `powershell -ExecutionPolicy Bypass -File agent\build_windows.ps1`. Outputs go to `agent_builds/`, and install scripts use them automatically. See [agent/README.md](agent/README.md).

## Project notes

The plan, decisions and implementation log are in [docs/](docs/README.md), and [task.md](task.md) tracks the work phase by phase.
