# AIops project notes

This folder holds the design discussion and decisions behind turning AIops from a read-only monitor into an AI troubleshooter that suggests fixes and lets a person approve them.

| File | What it covers |
| --- | --- |
| [app/APP-OVERVIEW.md](app/APP-OVERVIEW.md) | The whole application on one page: services, folders, modules, diagnosis flow, AI chain, agent, tabs, API, data, security, settings, deploy, tests and current status |
| [01-workspace-summary.md](01-workspace-summary.md) | What the project was before the AI work started |
| [02-agentic-ai-plan.md](02-agentic-ai-plan.md) | The first approved plan, kept verbatim (its auto-fix option was later removed) |
| [03-implementation-log.md](03-implementation-log.md) | What was built, bugs found, test results, and deviations from the plan |
| [04-docker.md](04-docker.md) | How to run the whole stack in Docker |
| [05-self-improving-model.md](05-self-improving-model.md) | The `aiops-brain` model: its principles, how it is built, and how it learns from resolved tickets |
| [06-models-and-licensing.md](06-models-and-licensing.md) | The model folder, migration, and license constraints |
| [07-moving-to-another-pc.md](07-moving-to-another-pc.md) | Moving AIops to another PC: code from GitHub, private data (`.env`, database, decisions) by a private zip |
| [08-ai-driven-replan.md](08-ai-driven-replan.md) | The second approved plan, kept verbatim: suggest-only AI with deep thinking, decisions folder, full removal, Performance tab, nginx + ngrok |
| [09-sentinel-review-and-alignment.md](09-sentinel-review-and-alignment.md) | Current purpose, architecture, Git history, decision evidence, alignment changes, and remaining live verification |
| [10-threat-behavior-analysis-plan.md](10-threat-behavior-analysis-plan.md) | Automatic installation scans and behaviour monitoring for Windows, Linux and macOS, with VirusTotal/Hybrid Analysis lookup and approved submissions. P1-P5 built (unit tests only), P6 partly, P7 pilot pending; status in `task.md` Phase 11 |
| [14-ai-decision-board-and-device-history-plan.md](14-ai-decision-board-and-device-history-plan.md) | Proposed IT/security decision board for 500+ laptops: evidence-based root causes, one primary fix plan, verified outcomes, serial-number history, automatic reports, PostgreSQL design, migration, and rollout |
| [TROUBLESHOOTING_INTELLIGENCE_PLAN.md](TROUBLESHOOTING_INTELLIGENCE_PLAN.md) | Historical reasoning upgrade design; implementation and verification status are tracked in `task.md` |

The day-to-day setup guide is the top-level [README.md](../README.md).
