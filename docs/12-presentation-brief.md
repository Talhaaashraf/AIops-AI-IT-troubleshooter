# AIops: AI IT Troubleshooter (Presentation Brief)

Status as of 18 December 2026. Each `##` section below is one slide. Paste the whole file into any slide tool (Gamma, Canva, PowerPoint Copilot, Google Slides) and ask it to build one slide per section.

---

## 1. What AIops Is

- An AI technician for office computers: Windows, Linux and macOS
- A small agent on each device sends health data to one central server
- The server finds the problem, explains it in plain words and suggests fixes
- **A person approves every change.** The AI never changes a device on its own
- Runs on our own server with a local AI model (Ollama), so device data stays in-house

**Tagline:** Rules find the facts, AI gives the judgement, a person approves the change.

---

## 2. The Problem We Set Out to Solve

- IT staff spend a lot of time on repeated issues: slow PCs, no internet, full disks, printers, updates
- Diagnosis is manual: remote in, run checks, guess, try a fix
- Security signals (suspicious files, risky settings) are scattered and easy to miss
- There is no record of why a fix was chosen, so nothing is learned for next time

---

## 3. The Plan

| Step | Goal |
| --- | --- |
| 1. Monitor | Agents on every device report health, software and security status |
| 2. Diagnose | Rules and the AI find the root cause from real evidence |
| 3. Suggest | 3–4 ranked fixes, each with its reason and risk |
| 4. Approve | A technician approves or rejects every fix; nothing runs automatically |
| 5. Verify | After a fix, AIops re-checks the device to confirm the problem is gone |
| 6. Learn | Fixes that worked are remembered and used for similar cases |
| 7. Protect | Threat detection, plus file reputation checks with VirusTotal and Hybrid Analysis |

The project grew from a simple health monitor (Sentinel) into a full AI troubleshooter. We kept and extended the old code instead of rewriting it.

---

## 4. What Was Built

- **Device agents:** one-line install for Windows, Linux and macOS
- **AI diagnosis:** three speeds: Instant (rules), Fast and Deep (AI)
- **Specialist agents:** Hardware, Operating System, Network, General and Security
- **AI Chat:** ask in plain language; the AI runs read-only checks and answers
- **Approved fixes:** fix cards with Approve or Reject, then an automatic re-check
- **Software management:** inventory, updates, uninstall with quarantine and restore
- **Performance tab:** CPU, memory, disk and startup analysis per device
- **Threat detection:** suspicious files and processes, with VirusTotal and Hybrid Analysis lookups
- **Gemini review:** Gemini checks the local AI's answers; when it disagrees, the local AI re-examines the evidence and revises its answer
- **Audit trail:** every AI answer and every human decision is recorded
- **Learning:** the local model improves from fixes that were verified to work

---

## 5. Dashboard Features (15 Tabs)

| Tab | What it does |
| --- | --- |
| Dashboard | Fleet overview: devices online, health and open alerts |
| Live | Real-time device metrics |
| Agents / Add Agent | Device list, plus one-line install commands for Windows, Linux and macOS |
| Alerts | Health and security alerts from all devices |
| Logs | Device event logs in one place |
| Troubleshoot | Describe a problem, choose a playbook and speed, and get a diagnosis with ranked fixes |
| AI Technician | Chat with the AI about any device |
| Performance | CPU, memory, disk, startup and performance tests |
| Software | Inventory, updates, uninstall with quarantine and restore |
| Microsoft | Microsoft product inventory, approved removal and installation-blocker repair (Windows) |
| Security | Security settings checks and the security chat |
| Threats | Suspicious files and processes, with VirusTotal and Hybrid Analysis lookups |
| Decisions | Audit trail: every AI answer and every human decision |
| Learning | Past tickets, lessons learned, and the Gemini agreement score |

---

## 6. AI Skills of the App

- **15 troubleshooting playbooks:** slow PC, no or slow internet, Wi-Fi dropping, disk full, high CPU or RAM, printer, stuck updates, crashes and blue screens, battery drain, no sound, security check, hardware check, OS health, performance test, and a full health check-up
- **5 specialist agents:** Hardware, Operating System, Network, General and Security. Each one focuses on its own area and can only run that area's read-only checks
- **3 diagnosis speeds:** Instant (rules only, in seconds), Fast (AI), Deep (AI with a full investigation)
- **Built-in knowledge base:** Windows event IDs, blue-screen (bugcheck) codes and common error codes, so the AI explains real codes correctly
- **Evidence first:** the answer must quote real facts from the device; unsupported claims are corrected
- **Self-check with Gemini:** a second AI reviews the answer, and the local AI revises it if a real flaw is found
- **Fleet awareness:** spots when the same problem hits several devices at once
- **Learning from results:** only fixes that were verified to work are reused for similar cases
- **Own AI model (`aiops-brain`):** built on the local model with fixed rules: evidence first, suggest only, 3–4 solutions, and honest about uncertainty

---

## 7. Technology Used

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, FastAPI, Uvicorn, WebSockets |
| Local AI | Ollama running `qwen3:4b`, extended into our own `aiops-brain` model |
| Optional cloud AI | Groq (instead of the local model), Google Gemini (second-opinion reviewer) |
| Threat intelligence | VirusTotal, Hybrid Analysis |
| Device agent | Python and psutil, packaged with PyInstaller for Windows, Linux and macOS |
| Data storage | SQLite (devices, alerts, sessions, software, threats, learning) |
| Frontend | HTML, CSS and JavaScript dashboard |
| Security | Login with sessions, encrypted API keys (cryptography), masking of private data |
| Hosting | Docker Compose: app, Ollama, nginx (port 80), optional ngrok (public https) |
| Deployment | GitHub Actions with a self-hosted runner on the Ubuntu server |
| Testing | pytest: 455 automated tests, plus end-to-end API and browser checks |

---

## 8. How It Works

```text
Device agent  →  Server (FastAPI)  →  Rules + local AI (Ollama)  →  Dashboard
     ↑                                         ↓
     └──── approved fix runs ←── Technician approves ←── Gemini reviews the answer
```

1. The agent collects evidence from the device
2. Rules turn it into facts (for example, "disk 97% full")
3. The local AI reasons over the facts and writes a diagnosis
4. Gemini checks the diagnosis; if it disagrees, the AI revises it
5. The technician sees ranked fixes and approves one
6. The fix runs, AIops re-checks the device, and the result is recorded

---

## 9. Safety by Design

- **Suggest-only:** no fix runs without a person's approval
- **Allow-list:** only 64 known, registered tools can run; no free-form commands
- **One change at a time**, and each change is re-checked afterwards
- **Reversible:** removed software goes to quarantine and can be restored
- **Privacy:** device names, users, IP and e-mail addresses are masked before anything goes to an outside AI
- **Protected secrets:** API keys are stored encrypted, and the dashboard requires a login

---

## 10. How We Built and Tested It

The app was built with **Claude Code** (an AI coding assistant), using a custom QA team set up in the project:

| Tool | Type | Job |
| --- | --- | --- |
| `/qa` | Skill (one command) | Runs all four QA agents at once and merges their results into one PASS/FAIL report |
| qa-functional | Agent | Runs the unit tests and looks for logic bugs and untested code |
| qa-performance | Agent | Finds slow code, blocking calls and locking problems |
| qa-security | Agent | Checks logins, secrets, injection and the "person approves every fix" rule |
| qa-e2e | Agent | Checks the full API and browser flows end to end |
| aiops-reviewer | Agent | Reviews each finished phase and checks the running app (Docker, nginx, ngrok) |

- All QA agents are **read-only:** they report problems and never change code
- A person reviews every change before it is committed
- Every push to GitHub deploys automatically to the server

---

## 11. Work Completed Recently

- **Gemini review loop:** the local AI now corrects itself when Gemini finds a flaw
- **Agents follow the server:** when the server's IP changes, agents find it again by themselves, and only the real server can claim it
- **Install commands use the current IP:** an outdated address in the settings is no longer given to new agents
- **Copy button** fixed for dashboards opened over plain http
- **Security:** the Docker image is rebuilt on the newest base image at every deploy, so vulnerability fixes reach the server

---

## 12. Current Condition

| Area | Status |
| --- | --- |
| Source code (all features above) | Complete |
| Automated tests | 455 passing |
| Code on GitHub | Up to date ("Fixing agent") |
| Live server | **Down:** not reachable at its last address (10.164.68.168) |
| Latest deployment | **Not deployed:** the deploy was cancelled because the server's GitHub runner was offline |
| Version running on the server | 2.1.1 (older, from before the latest fixes) |
| Agents on devices | Not connected; the old install pointed at a dead IP |
| Real-world AI quality check | Still to do on the live server |

**In one line:** the code is ready and tested; the live server must be started and the latest version deployed.

---

## 13. Main Risks and Open Issues

- **Server IP keeps changing** (.170 → .153 → .168). Fixed in code; a fixed IP (DHCP reservation) on the router is still recommended
- **Deployment depends on one machine:** if its runner is offline, nothing deploys
- **AI speed:** on a CPU-only server, a Deep diagnosis can take minutes
- **Gemini free tier:** about 20 checks a day, so not every answer is reviewed
- **Not yet proven live:** threat detection pilot, Linux and macOS agents at scale, and real AI accuracy

---

## 14. Next Steps

1. Start the server, check its IP, and run `docker compose up -d`
2. Start the GitHub runner and re-run the cancelled deploy
3. Set the server address to `auto` so it always uses its current IP
4. Reinstall the agent on each device once
5. Test live: one diagnosis, one chat, one threat scan, one approved fix
6. Reserve a fixed IP for the server on the router

---

## 15. Expected Impact

| Area | Impact |
| --- | --- |
| Time | Diagnosis in seconds to minutes instead of a manual remote session |
| Consistency | Every device is checked the same way, using the same evidence |
| Safety | No uncontrolled changes; every action is approved, reversible and recorded |
| Security | Threats and risky settings are spotted early across all devices |
| Knowledge | Fixes that worked are remembered; new staff benefit from past cases |
| Cost and privacy | The local AI has no per-request fees, and device data stays on our server |
| Audit | Full history of who approved what and why |

**What to measure after go-live:** average time to diagnose, the share of fixes that solved the problem, the number of tickets handled without a remote session, and threats caught.

---

## 16. Summary

- **Plan:** an AI technician that diagnoses, suggests and learns, with a person in control
- **Built:** monitoring, AI diagnosis, chat, approved fixes, software, performance, threat detection, Gemini review, audit, learning
- **Skills:** 15 playbooks, 5 specialist agents, 3 diagnosis speeds, a built-in knowledge base
- **Stack:** FastAPI, Ollama, Docker, nginx, SQLite, GitHub Actions; quality checked by the `/qa` skill and 5 QA agents
- **Now:** code complete and tested (455 tests); the live server needs restarting and redeploying
- **Impact:** faster, safer and more consistent IT support, with every decision recorded
