# AIops: IT + Security Decision Board, Verified Fixes, and Laptop History

Date: 22 December 2026. Status: proposed implementation plan; no application changes or migration are performed by this document. Confirmed requirement: **more than 500 laptops**. Initial engineering benchmark: 1,000 enrolled laptops, with a 2,000-device burst/reconnection test. These are test targets, not measured capacity.

Revision 2, reviewed 22 December 2026: the architecture and PostgreSQL choice remain appropriate. This review corrected execution recovery, lifecycle definitions, evidence-collector dependencies, fleet traffic estimates, and shared AI limits. It is an implementation blueprint; deployment readiness and model accuracy still require the acceptance tests below. Review findings are recorded in section 20.

Aap ka maqsad: har laptop ka IT aur security angle se check ho, evidence se asal wajah samajh aaye, aik best supported fix mile, approval ke baad us ka result verify ho, aur report usi laptop ke serial number ki history mein save ho. Is plan mein PostgreSQL central database hoga. Jahan exact cause prove na ho, system saaf batayega ke mazeed kis check ki zaroorat hai.

**1. Product outcome.** Build on the existing AIops application. The result should be a dependable technician workflow that handles a complaint such as “my laptop hangs during work; could this be a security problem?” across performance, OS, hardware, and security evidence.

Every investigation must produce:

- The correct physical laptop, its serial number, asset ID, and current agent installation.
- The complaint, incident time, affected workload, and a reproducible definition of success.
- A diagnosis plan with IT and security coverage, including unavailable checks.
- A root-cause assessment: **confirmed**, **probable**, or **not established**.
- One **primary recommended plan**, its evidence, expected benefit, risk, and verification method. Alternatives remain secondary.
- Explicit approval before any change; a recorded execution result and a separate verification result.
- A versioned report, including incomplete or failed investigations, attached to the laptop's lifetime timeline.

“One best solution” means one justified primary plan. It may contain dependent steps when the actual cause requires them. A single invented cause must never hide two proven contributing causes. When evidence is insufficient, the primary recommendation is the next useful diagnostic step instead of an unsupported fix.

No model can guarantee the exact root cause of every intermittent hang from a snapshot. The product promise is traceable evidence, useful diagnosis, bounded uncertainty, and verified outcomes. A successful command, agreement between models, or a healthy snapshot alone does not prove causality.

**2. What already exists and what must change.** This assessment is based on the source tree reviewed for this plan, including existing uncommitted provider changes. It does not establish what is currently deployed on every laptop.

| Area | Existing foundation | Required extension |
| --- | --- | --- |
| Decision board | [decision_board.py](../backend/agent_brain/decision_board.py) records intake, evidence, rules, cases, AI, grounding, and review | Persist the complete investigation lifecycle and combine IT/security conclusions |
| Diagnosis | [planner.py](../backend/agent_brain/planner.py), playbooks, findings, grounding, and rechecks | Multi-domain hypothesis comparison, evidence requirements, and one primary plan |
| Specialists | [specialists.py](../backend/agent_brain/specialists.py) routes to hardware, OS, network, or general | Add a security assessment and explicitly combine relevant domains in one investigation |
| Security | [security_agent.py](../backend/security_agent.py), threat tools, security APIs and storage | Correlate security observations with the complaint's process, device, and time window |
| Device identity | [device_store.py](../backend/device_store.py) uses agent device IDs and enrollment credentials | Introduce persistent physical assets, serial identities, and enrollment history |
| Telemetry history | save_report currently retains only the most recent 20 device_reports per device | Separate short-lived telemetry from durable investigation evidence and reports |
| Solutions | Shared prompts request 3–4 solutions; planner/UI normalize solution lists | Introduce primary_recommendation_id; stop forcing filler solutions; adapt approval APIs |
| Approvals | Registered tools, argument checks, agent policy, audit records | Bind approval to an immutable plan version, target asset/enrollment, and named operator |
| Learning | SQLite cases and optional sqlite-vec retrieval | Migrate eligible cases; record verification quality, recurrence, and evidence links |
| Runtime | Several live queues/events/locks are in process; Docker intentionally runs one API worker | Durable scheduling, task claims, and replayable progress before enabling multiple API processes |
| AI coordination | workers.py and Ollama use local semaphores; Groq cooldown state is local to its provider object | Shared inference admission, provider quota reservations, cooldowns, and policy invalidation across processes |
| Agent delivery | Security observations already have a bounded SQLite spool and matching batch acknowledgement; general task results use finite retries | Reuse the security delivery pattern for durable action journals/results and general evidence, with explicit acknowledgement/reconciliation |
| Authentication | Dashboard currently uses a shared password | Named users and roles for accountable approvals across a 500+ device fleet |

Already-pruned telemetry cannot be reconstructed by a database migration. Import available records, preserve their provenance, and mark the start of reliable history collection. Existing production records must not be rewritten to appear newly verified.

**3. Operator experience.** The main page begins with a serial-number/asset search, selected laptop, and complaint. The same laptop remains selected throughout diagnosis, approval, verification, and report download.

The decision board displays these panels:

| Panel | Information shown |
| --- | --- |
| Device identity | Serial, asset tag, manufacturer/model, OS, current enrollment, last seen, identity conflicts |
| Investigation | Complaint, incident window, progress, checks planned/completed/failed, cancellation |
| IT assessment | CPU/memory/I/O, storage, drivers, crashes, temperature where available, relevant changes |
| Security assessment | Protection status, detections, suspicious behavior, coverage gaps, containment need |
| Cause | Primary cause, contributors, evidence references, contradicting observations, certainty label |
| Recommended plan | Why selected, exact supported actions, prerequisites, impact, rollback/compensation, verification |
| Approval | Named approver, plan version, affected device, individual approved actions |
| Result | Executed/failed/unknown, before-and-after measurements, observed symptom, remaining risks |
| Report and history | Current report, earlier report versions, previous incidents, repairs, recurrence, downloads |

Show a concise explanation supported by observable facts, rule IDs, and evidence references. Do not depend on exposing a model's private chain of thought. IT condition, security risk, evidence coverage, and root-cause certainty are separate fields; a single health score must not conceal a serious security finding.

**4. Architecture for more than 500 laptops.** Use the existing Python/FastAPI and device toolkit, with PostgreSQL as the authoritative central store. Separate API traffic, diagnostic coordination, AI inference, and report rendering so slow model calls cannot block telemetry or approvals.

```mermaid
flowchart TD
    Device[Device agents: identity, telemetry, registered tools] --> API[Authenticated FastAPI ingestion and operator API]
    UI[Dashboard: serial search, decision board, reports] --> API
    API --> DB[(PostgreSQL: assets, evidence, cases, jobs, approvals)]
    DB --> Workers[Durable investigation workers]
    Workers --> Checks[Bounded read-only checks through agents]
    Checks --> Evidence[Normalized evidence and deterministic findings]
    Evidence --> Assess[IT and security assessments]
    Memory[Relevant verified past cases] --> Assess
    Assess --> Judge[Evidence validation and primary plan selection]
    Judge --> Approval[Human approval of specific plan version]
    Approval --> Execute[Registered action on the bound device]
    Execute --> Verify[Fresh measurements and symptom verification]
    Verify --> Reports[Versioned report and asset timeline]
    Reports --> DB
    Reports --> Files[Private report and evidence artifact storage]
    DB --> Memory
```

Start with a PostgreSQL-backed job queue and transactional outbox. Workers use atomic claims, leases, heartbeats, bounded retries, and idempotency keys. Dashboard events are persisted and replayable by cursor; database notification/wakeup signals are only an optimization. Polling remains a recovery path. Add a broker only if measured delivery load justifies another service.

Claim queue rows in short transactions, for example with FOR UPDATE SKIP LOCKED, then commit before calling an agent or model. PostgreSQL documents this locking option for competing queue consumers; it is not a consistent general-purpose query view. [PostgreSQL SELECT locking](https://www.postgresql.org/docs/current/sql-select.html). Use notifications only to announce durable record IDs; reconnecting consumers rescan the stored queue/cursor. Notifications are delivered to listening sessions, and their delivery follows transaction completion. [PostgreSQL NOTIFY](https://www.postgresql.org/docs/current/sql-notify.html).

Persist per-asset dispatch ownership with an expiry and fencing generation, and enforce it at dispatch and the agent. A stale generation cannot start a new action. **Lease expiry does not prove that an already-started device action stopped.** Keep a separate durable mutation reservation until that execution has a reconciled terminal result. If the device disappears, retain outcome_unknown and block further changes on the asset, including through a replacement enrollment, until the actual execution state is established. A new owner may reconcile; it may not assume the previous operation never ran.

Treat endpoint execution as at-least-once delivery with application deduplication, not an exactly-once guarantee. If an agent executed a non-idempotent action but lost its acknowledgement, reconcile its local action journal and actual state; do not blindly retry.

The agent persists an accepted action before execution and its result afterward. Delete an outgoing result only after an authenticated acknowledgement naming the same action/result ID and confirming durable server acceptance. A generic HTTP 2xx or 4xx is not sufficient. Conflicting duplicates require reconciliation. Cancelling a queued action prevents dispatch; cancelling an executing action is only a stop request when the tool supports it, not proof of termination. Rollback/compensation is a device change and needs its own approval or an explicitly approved rollback scope.

**5. The AI decision board.** Board roles are logical responsibilities, not a requirement to deploy five models. Evidence and policies determine decisions; model voting does not establish truth.

| Role | Responsibility | Required output |
| --- | --- | --- |
| Coordinator | Scope complaint, choose checks, manage budgets and lifecycle | Structured plan, required evidence, timeouts, next action |
| IT assessor | Explain workload, OS, network, storage, and hardware observations | Candidate causes with supporting/contradicting evidence IDs |
| Security assessor | Assess detections, behavior, protection health, and security/performance interactions | Security findings, coverage, relevance to hang, containment requirement |
| Evidence validator | Reject missing citations, wrong-device data, stale evidence, unsupported confidence, invalid tools | Validation failures, certainty caps, allowed next steps |
| Plan selector | Choose a supported primary plan and verification contract | Primary plan, rejected alternatives with short reasons, escalation if needed |
| Independent reviewer | Challenge high-impact, ambiguous, or cloud-generated recommendations | Agree/partly/disagree, evidence-based concerns, missing checks |

Implementation order: deterministic coordination and validation first; one model can initially produce both domain assessments under a structured schema. Use separate domain calls when evaluation shows they improve complex cases. These are different perspectives, not independent witnesses. An optional reviewer may use a different approved provider; it still sees only the permitted evidence.

Local Ollama is the intended private-processing option when installed and healthy; its availability must be measured, not assumed from the code. Existing cloud-provider adapters remain optional fallbacks under configured permissions and budgets. Provider choice must be based on a fixed evaluation set covering actual laptop problems, tool-call correctness, latency, and refusal to invent causes. Do not select a provider solely because its model is larger.

Do not call AI for every heartbeat. A completed scheduled check can produce a deterministic report. Escalate anomalous checks and user complaints to the decision board. Every check receives a report even if AI is unavailable or its queue budget expires.

Allow at most two targeted investigation rounds and one review/revision cycle initially. Deduplicate checks across roles. Set a per-case model-call/token/time budget and expose queue delay separately from processing time. With limited CPU inference, preserve the current single model-generation limit until benchmarks justify more concurrency.

Enforce those limits across all API and worker processes. Route model calls through one durable inference-admission service initially, or implement equivalent shared atomic capacity/quota reservations. Share per-provider/key cooldowns, retry budgets, credential/policy versions, and model-switch ownership. A process-local semaphore cannot enforce a fleet-wide limit, and a new worker must not reset exhausted cloud quotas. Reconcile calls with uncertain completion before releasing their capacity; cover chat, reviews, embeddings, and background model work as well as diagnoses.

**6. Decision gates and state transitions.** Each gate records its version, input evidence IDs, structured result, public explanation, timestamp, actor/provider, and policy version. A later report revision adds a new record; it does not erase the earlier decision.

| Gate | Decision | Required behavior |
| --- | --- | --- |
| G0: Identity | Is this the intended physical laptop? | Conflicts allow collection into a provisional record but block remediation/history merge |
| G1: Intake | What happened, when, and what would success look like? | Preserve the original complaint; ask focused questions only when needed |
| G2: Coverage and safety | Which checks are supported, and is there urgent security risk? | Choose baseline and targeted checks; identify unavailable permissions/tools |
| G3: Evidence | Are fresh observations adequate? | Record failures and age; no-data is not healthy; pause or report incomplete when necessary |
| G4: Correlation | Which IT and security events relate to the same symptom? | Align times, process identity, boot/session, and device; correlation is not yet causation |
| G5: Hypotheses | Which candidate explains the complaint and its timing? | Record evidence for/against each; identify the next discriminating check |
| G6: Cause | Can a cause be confirmed, supported as probable, or left unresolved? | Apply evidence rules, not a model's self-rated probability |
| G7: Primary plan | Which eligible action best addresses that cause? | Validate scope, risk, prerequisites, tool availability, and verification contract |
| G8: Review | Are there unresolved material concerns? | Revise once; unresolved conflict triggers further evidence or technician escalation |
| G9: Approval | Did an authorized person approve this exact plan version? | No executable change without a current, scoped approval |
| G10: Execute | Did the approved action run on the bound enrollment? | Persist dispatch/result; distinguish failure from unknown outcome |
| G11: Verify | Did the symptom and causal indicator improve without new harm? | Compare agreed measurements; follow up for intermittent issues |
| G12: Report and learn | What is established and worth reusing? | Publish report revision, timeline event, recurrence check, and eligible learning record |

Keep separate state fields instead of one combined lifecycle:

| State owner | States and meaning |
| --- | --- |
| Check run | queued, collecting, completed, partial, failed, cancelled, missed_offline; describes this collection run only |
| Case | assessing, needs_evidence, awaiting_approval, executing, verifying, follow_up_pending, escalated, closed |
| Execution | queued, dispatched, running, succeeded, failed, outcome_unknown; cancellation is terminal only when confirmed |
| Report | draft or published revision; artifact pending/ready/failed is a separate field |
| Verification | not_started, passed, failed, incomplete, follow_up_pending |
| Symptom outcome | not_assessed, improved, verified_resolved, unresolved, unknown |

A report is published after the initial check even while the case awaits approval; later results append revisions. Only a valid approval permits awaiting_approval → executing. A report-ready event does not grant execution permission. Root-cause certainty and security-risk status remain independent of all these states. Backend transitions use version checks; invalid or stale transitions fail explicitly.

A review failure or provider outage is recorded as unavailable, never as agreement. For high-impact changes with unresolved security concerns, require technician review. A reviewer does not approve actions and cannot substitute for the operator.

An urgent, credible security finding takes an expedited human escalation path from G2/G3. It need not wait for full IT analysis or model debate before a security operator considers a registered containment action. The same target validation, evidence preservation, approval, and recovery requirements apply. Record the containment separately from the still-unresolved cause of the hang.

**7. Investigation plan for “laptop hanging.”** Ask or infer whether the whole machine freezes, one application stops responding, startup is slow, or only network activity stalls. Capture onset, recurrence, workload, power state, and recent changes. Store the user's observation separately from measured facts.

| Evidence group | Collect when supported | What it helps distinguish |
| --- | --- | --- |
| CPU and memory | Time series, process ownership, working sets, commit/paging, responsiveness | Brief spike versus sustained saturation; application leak versus general memory pressure |
| Storage | Free space, I/O latency and queues, disk errors, health indicators | Capacity problem versus storage contention or potential device failure |
| OS and drivers | Application hangs, crashes, service failures, driver/update timeline | Application defect, driver failure, update regression, service contention |
| Hardware | Thermal/throttling readings, power state, battery, diagnostic errors | Thermal or power limitations; unavailable sensors remain unknown |
| Security protection | Antivirus/EDR status, scan start/end, detections, quarantine/response history | Legitimate security workload versus protection failure or a recorded detection |
| Process behavior | Process start time and executable identity, parentage, observed persistence, network associations | Whether a suspicious process is also consuming the resources linked to the symptom |
| Recent changes | Approved software installs/updates, configuration changes, earlier fixes | Temporal candidates and recurrence after a particular change |
| Device/fleet history | Same laptop's prior incidents; scoped similar devices with same relevant versions | Recurring cause or shared rollout issue; history remains a hint until rechecked |

Use low-cost telemetry continuously and a bounded local ring buffer for recent activity. On a hang complaint or detected spike, retain the relevant pre/post window. A proposed starting point is a 15-minute buffer and a 2–5 minute focused capture, with payload limits and measured device overhead. A completely frozen machine may not report until it recovers; mark the gap instead of filling it with inferred measurements.

This requires additional collection work; the current snapshot tools do not establish every metric in the example. Maintain a versioned capability manifest per enrollment:

| Capability | Source-tree review | Required implementation |
| --- | --- | --- |
| CPU/RAM and top processes | Existing snapshots | Repeated numeric samples with units, sampling interval, and process start identity |
| Process/network security observations | Existing security_processes snapshot; capped and may miss brief activity | Join it to performance observations using stable process identity and compatible time windows |
| Per-process I/O, storage latency, scan overlap | The reviewed basic snapshots do not provide a complete correlated trace | Tested OS/vendor collectors and normalized counters; missing readings remain unsupported |
| Serial/system identity | Not part of the reviewed device enrollment schema | Platform identity collector and validated enrollment capability |
| Hang capture and durable result delivery | Security spooling exists; a general hang buffer/action journal is additional work | Bounded collection, recovery, gap reporting, and matching durable acknowledgements |

Five-minute central metrics cannot resolve a short freeze. Pilot a bounded local capture such as five-second lightweight samples, with finer sampling only during a justified focused capture. Choose the final cadence and buffer size from measured overhead and incident duration. Preserve recent segments durably where feasible; document what a power loss or full disk can destroy. Never fabricate the missing pre-hang window. A throughput benchmark is not evidence of process-level latency during the original incident.

Capture observed_at, received_at, time uncertainty, boot identifier, agent/tool version, OS, privilege/coverage status, and source for every evidence item. Compare only compatible time windows. PID alone is insufficient because operating systems reuse it; use PID plus process start time and executable identity where available.

Avoid heavy benchmarks, repeated full antivirus scans, or memory dumps during a live hang unless specifically justified and approved where needed. They can change the workload being diagnosed. Protect the device's responsiveness with per-tool deadlines, cancellation, output limits, and a per-device check budget.

Security rules must distinguish: protection misconfiguration; legitimate scanner contention; suspicious activity; confirmed detection; and unavailable coverage. An unsigned executable or an unfamiliar connection alone does not prove malware. A clean scan or no reputation result does not prove absence of compromise. If endpoint evidence itself may be unreliable, record that trust limitation and request independent security-tool evidence or technician inspection.

**8. Root-cause and primary-plan rules.** Use explicit certainty labels rather than invented numerical probabilities.

| Label | Minimum interpretation |
| --- | --- |
| Confirmed | Direct, reliable evidence identifies the causal failure, or a controlled approved change removes the causal indicator and the reproduced symptom under comparable conditions |
| Probable | Fresh evidence supports a causal mechanism and timing, but direct confirmation or a sufficiently controlled verification is missing |
| Not established | Evidence is missing, contradictory, stale, unrelated, or the symptom could not be observed |

Represent a causal chain: underlying cause → resource/failure mechanism → observed symptom. Each link has its own evidence and certainty. “High RAM” is a measurement; “paging under application X's workload” may be a supported mechanism; “version Y has a memory leak” needs additional evidence. Symptom improvement after closing X does not prove a leak or malware. Record the deepest cause actually supported and leave the remaining cause unknown.

Use **verified_resolved** only for the specified symptom and verification window. It can coexist with a probable root cause. Do not upgrade cause certainty merely because a multi-action plan, restart, or quarantine was followed by improvement; simultaneous changes can confound attribution. Preserve coverage gaps and new security findings even when performance improves.

The report may say “hang caused by storage contention during a legitimate security scan” only when the I/O evidence, scanner activity, timing, and symptom align. It must not turn “antivirus installed” into the cause. Likewise, a malware detection can be a separate security incident unless its resource use or other behavior explains the hang.

Primary-plan selection is deterministic after candidates are proposed. Apply eligibility gates first: correct device, current evidence, supported OS/tool, validated parameters, appropriate permissions, acceptable risk, explicit prerequisites, and a verifiable objective. Then rank eligible plans by causal fit, supporting evidence, expected benefit, reversibility, disruption, and cost. Use a documented ordinal rubric initially; any later numeric weights must be calibrated against labelled cases and are not success probabilities.

Show one primary recommendation and only genuinely useful alternatives. If two candidates are indistinguishable, recommend the lowest-risk check that separates them. If multiple causes are proven, present one ordered plan with distinct causal targets and stop conditions. Do not run all alternatives to see what happens.

Each proposed action needs a tool ID or an explicit manual procedure, validated arguments, expected outcome, affected component, risk, preconditions, rollback or a clear statement that it is not reversible, and verification criteria. New capabilities such as antivirus scan-policy changes require a separately implemented and tested registered tool; until then, the UI must label them as manual technician actions.

Bind approval to proposal_id, plan_version, asset_id, enrollment_id, action list/arguments, evidence revision, policy version, and expiry. Revalidate the target and current conditions just before dispatch. A revised model answer or changed plan invalidates the earlier approval. Read-only analysis may continue automatically; device changes, file submissions, and destructive responses retain separate explicit approval scopes.

The verification contract must be stored before approval: reproducible workload or observation, baseline duration, metric units, expected direction/threshold, comparable power/network conditions, excluded confounders, security guardrails, follow-up window, and failure/escalation behavior. Use one attributable change at a time where practical. Do not reproduce dangerous activity merely to prove a cause. Missing follow-up evidence produces incomplete verification; an operator confirmation is recorded as human evidence rather than silently converted into measured success.

**9. Worked example: hanging from both IT and security perspectives.** Everything in this example is hypothetical test data, not a diagnosis of the user's laptop.

Device: serial DEMO-LT-001, asset ASSET-DEMO-001. Complaint: “Laptop hangs around 10 a.m. while opening documents.”

Prerequisite: implement and validate the time-series, per-process I/O, and vendor scan-event collectors above. If those capabilities are absent, this example must stop at “cause not established; collect the missing evidence” rather than invent E1–E4.

| Observation | Assessment |
| --- | --- |
| E1: Hangs reproduced while the affected workload runs; storage latency rises to 250 ms | A measurable symptom and storage bottleneck exist |
| E2: CPU is around 35%, memory around 62%; no paging burst | CPU/memory pressure is not supported as the main cause in this captured window |
| E3: Process-level I/O shows two scheduled scanners working on the same storage during the incident | Candidate explanation: overlapping scan workloads |
| E4: Security logs show both are legitimate scheduled jobs; protection remains active; no detection appears in the collected logs | Security workload contention is supported; malware is neither demonstrated nor globally ruled out |
| E5: No storage-error/thermal evidence appears; some hardware sensors are unavailable | No measured support for those alternatives; incomplete hardware coverage is disclosed |

Board output before a change: **probable cause: overlapping scheduled security scans create storage contention during interactive work**. The supported mechanism is the overlap and I/O contention; the board does not claim a defect in the antivirus product.

Primary plan: have the authorized security administrator remove the unnecessary schedule overlap and move the approved full-scan workload outside the affected work period, while retaining required scan frequency and real-time protection. Preserve the prior schedule for rollback. Do not offer an executable button unless a provider-specific registered tool exists and the policy change is allowed; otherwise present a manual procedure and capture the administrator's completion record.

Verification contract: record the same document workload, storage metrics, scan state, and protection state before and after the schedule change. Repeat during the next comparable work periods and confirm that scheduled scanning still completes in its approved window. Example result: latency falls to 12 ms and no hang occurs during three captured work periods. This supports the contention diagnosis; an immediate short test remains “improved, follow-up pending” until the agreed recurrence window is checked.

Final report: one primary plan, the observed causal evidence, the actual measurements, coverage limitations, and either verified_resolved or an explicit unconfirmed/unresolved result. Attach the full report to DEMO-LT-001's asset timeline.

Alternate security branch: if E3 instead identifies a process linked to a credible EDR detection and the same process drives the resource spike, the primary plan changes to an approved security response with evidence preservation, containment where necessary, remediation through registered/provider-supported actions, and performance verification afterward. Resource use alone cannot justify a malware verdict. If isolation would break the agent connection, arrange an approved recovery channel and verification method before dispatch. Permanent deletion is not a default diagnostic experiment.

**10. Laptop identity and complete serial-number history.** Use a server-generated UUID asset_id as the permanent primary key. A serial number is a searchable identity attribute, not an authentication secret and not a universally unique database key.

Maintain these separate concepts:

| Identity | Purpose |
| --- | --- |
| asset_id | Stable physical-asset record throughout its managed lifetime |
| hardware identities | Manufacturer/serial, system UUID, asset tag, with source, validity, and confidence |
| enrollment_id | One installed agent identity and its credential lifecycle |
| legacy_device_id | Compatibility reference to the existing AIops device record |
| hostname, IP, user assignment | Time-varying observations; never the sole basis for merging histories |

On Windows, collect BIOS serial and system-product UUID using supported read-only system APIs. Microsoft documents the serial property in [Win32_BIOS](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-bios) and the UUID in [Win32_ComputerSystemProduct](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct). Add platform-specific adapters for Linux and macOS and explicitly record unavailable identity fields rather than synthesizing a serial.

Preserve the raw identity and a conservative normalized search value. Trim whitespace and apply vendor-aware casing rules; do not remove meaningful punctuation. Reject placeholder identities such as empty strings, all-zero UUIDs, and known manufacturer defaults. Disk serials identify components, not the laptop itself.

Enrollment resolution rules:

1. An authenticated existing enrollment continues to reference its asset; changed hardware identities trigger an audited review when material.
2. A fresh installation with matching hardware identifiers becomes a proposed relink. Hardware matching alone does not authorize access to an existing asset. Require an authorized enrollment/relink workflow, especially with open enrollment or a cloned device image.
3. Unknown or duplicate serials create provisional assets and an identity-conflict task. Keep their reports distinct until an operator resolves the conflict.
4. A renamed laptop retains its asset. A new user assignment adds an event without changing historical ownership records.
5. A motherboard replacement records old/new identifiers, replacement date, and the approving operator. An approved lifecycle decision determines whether it remains the same asset.
6. An asset merge preserves aliases and source records, with an auditable, reversible mapping. A mistaken merge can be split without rewriting original evidence. Reconciliation must handle reports created during the conflict.
7. Decommissioning revokes enrollments and archives the asset; it does not delete its reports. Deletion is a separate retention-controlled operation.

The serial search returns either one resolved asset, multiple candidates requiring selection, or a provisional identity warning. Display the serial and identity snapshot that were current when each report was issued, even if the hardware or assignment later changes.

The timeline contains onboarding, inventory/identity changes, scheduled check results, complaints, findings, report revisions, approvals/rejections, actual actions, verification, recurrence, repairs, agent reinstalls, and decommissioning. Every event carries actor, event time, received time, and links to its original records. “Complete history” means all managed lifecycle records within the declared retention policy; it does not mean retaining every raw metric forever.

**11. Recommended database and why.** Use **PostgreSQL as the central system of record, JSONB for variable evidence, and pgvector only when semantic retrieval is enabled and validated**. Keep large report files and raw evidence artifacts in private file/object storage with PostgreSQL metadata and access control. An optional bounded SQLite spool on an endpoint can support offline delivery.

| Option | Fit for this application | Decision |
| --- | --- | --- |
| PostgreSQL + JSONB | Assets, linked histories, approvals, transactions, jobs, structured and variable evidence | Recommended central database |
| PostgreSQL + pgvector | Adds similar-case retrieval beside the same operational records | Optional extension after embedding evaluation |
| Current SQLite | Simple deployment and useful for local caches/development | Preserve during migration; not the target shared fleet store |
| Document database as the primary store | Would require a different design for this application's asset/case/approval/report relationships | No demonstrated benefit sufficient to justify switching to it |
| Separate vector database | Can serve retrieval, but would leave another store for authoritative histories and actions | Defer until measured search requirements justify it |

The fleet's write concurrency, operational relationships, report history, and recovery requirements drive this recommendation. **500 laptops is not a hard SQLite limit.** SQLite supports many useful server workloads but permits only one writer at a time per database file; its own guidance points toward client/server storage for many concurrent writers. [SQLite usage guidance](https://www.sqlite.org/whentouse.html).

PostgreSQL's MVCC supports concurrent database access and reduces read/write contention. Transactions and row-level coordination fit approval, task dispatch, and report publication. Keep transactions short and do not hold them open during an AI or agent call. [PostgreSQL concurrency documentation](https://www.postgresql.org/docs/current/mvcc-intro.html).

Use primary/foreign keys and uniqueness constraints to prevent orphaned reports, cross-asset links, and duplicate identities where uniqueness has actually been established. The database can reject invalid relationships rather than relying on every API caller to be correct. [PostgreSQL constraints](https://www.postgresql.org/docs/current/ddl-constraints.html).

Store frequently searched fields as typed columns: asset, serial-search key, status, severity, timestamps, tool, provider, and case type. Use JSONB for platform-specific evidence and schema-versioned report details; it supports JSON querying and indexing. Avoid making the entire application one unstructured JSON document. [PostgreSQL JSON types](https://www.postgresql.org/docs/current/datatype-json.html).

pgvector offers exact similarity search and optional approximate indexes. Start with exact retrieval after organization/OS/problem/verification filters. Add an approximate index only after measuring filtered recall and latency; an index can trade retrieval completeness for speed. Record embedding model, dimension, version, and preprocessing, and never compare incompatible embeddings. [pgvector documentation](https://github.com/pgvector/pgvector).

Use base backups plus continuous WAL archiving when the recovery target requires point-in-time restoration. A normal SQL dump is useful but is not a substitute for that setup. Test restore into an isolated environment with report artifacts and required configuration. [PostgreSQL backup and recovery](https://www.postgresql.org/docs/current/continuous-archiving.html).

The tradeoff is operational responsibility: PostgreSQL needs monitored backups, patching, capacity management, and restore practice. Pin a supported server major version and a tested pgvector release; do not deploy an untested latest tag. Keep the database private to the server network. Local disk exhaustion noted in existing project records must be resolved before provisioning models, migration copies, or backups.

**12. Proposed data model.** Add a repository layer using SQLAlchemy and schema migrations using Alembic, or an equivalent explicitly versioned implementation. Introduce it incrementally behind existing service interfaces. Use UTC timestamps with timezone support and immutable UUID identifiers. Do not change every public endpoint at once.

| Table/group | Essential contents |
| --- | --- |
| organizations, users, roles | Data boundary, named actors, permissions, identity-provider mapping |
| assets | asset_id, organization_id, manufacturer/model, lifecycle state, current display identity |
| asset_identities | Raw/normalized serial or UUID, namespace/source, valid-from/to, trust/conflict state |
| asset_identity_events, asset_assignments | Relinks, merges/splits, component replacements, user/site assignments |
| agent_enrollments | Enrollment, asset, legacy device ID, agent version, credential reference, revocation, last seen |
| check_runs | Asset/enrollment, check type, trigger, schedule/request, lifecycle, start/end, completeness |
| telemetry_samples | Selected metrics and observation times; separate retention from case evidence |
| evidence_items | Check run, source/tool, observed/received times, payload/schema, trust/coverage, artifact reference |
| findings | Rule/evidence references, affected component, domain, severity, scope, status |
| cases | Check-run link, complaint, incident window, root-cause status, owner, outcome, related recurrence |
| hypotheses, hypothesis_evidence | Candidate explanation, supporting/contradicting evidence, discriminating checks |
| board_decisions, model_runs | Gate outputs, policy/prompt/model versions, provider, latency, validation, redacted summaries |
| solution_plans, solution_actions | Immutable plan versions, primary choice, dependencies, tools/arguments, preconditions, risk |
| approvals | Actor, decision, plan/action version and scope, expiry, consumption/revocation status |
| executions, execution_events | Task ID, approval link, target enrollment, attempts, lease/fencing state, durable outcomes |
| verifications | Preconditions, before/after evidence, criteria, result, follow-up deadline, human symptom confirmation |
| reports, report_versions | Check/case, immutable structured snapshot, identity snapshot, status, revision, artifact state |
| report_artifacts | Private storage key, format, integrity checksum, size, renderer version, access/retention metadata |
| asset_events, audit_events | Append-only timeline and actor/action records, with entity references and correlation IDs |
| learned_cases, case_embeddings | Eligible verified outcomes, recurrence, provenance, scoped searchable text and vectors |
| jobs, outbox_events | Durable scheduling, delivery/retry state, deduplication, report-generation jobs |
| legacy_import_map | Source database/table/key to new identity, migration batch, provenance and reconciliation state |

Each child must belong to the same organization and asset as its parent. Enforce composite references where appropriate, not just UI filters. Restrict operational users to their assigned scope. A single-organization initial deployment still benefits from explicit ownership fields; it need not expose a multi-tenant product UI.

Identity uniqueness applies to verified claims within their organization/manufacturer/identifier namespace, with conflict records retained separately. Never add a blanket global UNIQUE(serial_number) constraint that rejects legitimate duplicates or forces an unsafe merge.

Use RESTRICT or archival behavior for asset deletion so reports cannot disappear by cascade. Report corrections append versions. Application roles cannot update/delete audit entries; infrastructure administrators still require separate controls and backup/audit monitoring, so do not market an ordinary SQL table as absolutely immutable.

Important initial indexes: normalized identity lookup; asset timeline ordered by event time plus ID; cases by asset/status/time; evidence by check-run; pending jobs by state/next-attempt; report versions by report/revision; approvals by proposal/scope; and a unique execution idempotency key. Use keyset pagination for long histories.

Partition high-volume telemetry by observation period once the measured volume warrants it. Keep investigation evidence and reports outside disposable telemetry partitions. PostgreSQL supports partition pruning and efficient removal of old partitions, but table design and queries must align with the partition key. [PostgreSQL partitioning](https://www.postgresql.org/docs/current/ddl-partitioning.html).

Example application-level report contract; these labels stand in for real UUIDs and this is not an execution request:

```json
{
  "schema_version": "2",
  "report_id": "REPORT-DEMO-001",
  "revision": 2,
  "asset_id": "ASSET-DEMO-001",
  "identity_snapshot": {"serial": "DEMO-LT-001", "manufacturer": "Example"},
  "check_run_id": "CHECK-DEMO-001",
  "case_id": "CASE-DEMO-001",
  "complaint": "Laptop hangs during the morning document workload",
  "root_cause": {
    "status": "probable",
    "summary": "Storage contention during overlapping scheduled scans",
    "evidence_ids": ["E1", "E3", "E4"],
    "contributors": []
  },
  "security_assessment": {
    "status": "no_detection_in_collected_evidence",
    "coverage": "partial",
    "limitations": ["A clean collected log does not establish absence of compromise"]
  },
  "primary_plan_id": "PLAN-DEMO-001",
  "plan_version": 1,
  "outcome": "improved",
  "verification": {"status": "follow_up_pending", "required_evidence_ids": ["E6", "E7"]},
  "limitations": ["Intermittent recurrence window has not completed"]
}
```

**13. Reports after every laptop check.** Define a check as a scheduled or operator-started check run: onboarding, full health check, performance test, security scan, or complaint investigation. Every constituent tool result belongs to the run. A heartbeat updates availability; it does not create a PDF. This avoids thousands of meaningless documents while preserving every actual assessment.

Create a structured report record when a run starts. On completion, failure, cancellation, or timeout, publish a terminal report version even when the result is “incomplete” or “no problem reproduced.” Publish another version after an approved fix, verification, later recurrence, or technician correction. Routine healthy checks use a deterministic template and do not wait for a model.

Every report includes device/serial and identity confidence; run ID and times; trigger and complaint; check coverage; before/after metrics; IT findings; security findings; cause status and evidence; primary plan and alternatives; actual approvals and actions; verification and follow-up; unresolved issues; provider/tool/policy versions; and links to the same asset's previous reports. Historical reports use stored snapshots instead of live mutable dashboard data.

Provide HTML for viewing, PDF for sharing, and JSON for structured export. A serial-history export includes a timeline and an index of report versions, with explicit date/retention bounds. These output formats are future implementation work; this deliverable is the Markdown plan only.

Render from trusted templates with escaped device/log text and no arbitrary remote resource loading. Use a durable report job tied to report_id + revision + format, so retries do not create duplicate versions. Persist structured content first; an artifact failure is visible as “report available, PDF pending.” Store files under IDs rather than serial-derived filesystem paths. Authorize each view/download and audit exports.

Retain the serial snapshot and linked evidence when normal telemetry expires. Pin referenced evidence or copy it into durable case evidence before pruning. Keep original report versions accessible after corrections, with superseded/current labels.

Proposed retention policy, to be configured before rollout:

| Data | Starting policy |
| --- | --- |
| Raw routine telemetry | 30 days, then remove after selected incident windows are preserved |
| Hourly/daily metric summaries | 12 months |
| Routine raw security logs | 30–90 days according to collection scope and storage budget |
| Incident evidence, reports, decisions, approvals, repairs, identity events | Asset managed lifetime plus 12 months after decommissioning; extend for investigation holds |
| Unneeded sensitive payloads and temporary exports | Short explicit expiry and audited cleanup |
| Backups | Rotating recovery windows aligned with the chosen retention and recovery objectives |

These are product defaults to review, not claims about legal retention requirements. Display the oldest available date and gaps in every timeline. A hold prevents relevant pruning; an approved deletion policy must cover replicas, artifacts, exports, and eventual backup expiry.

**14. Fleet capacity and recovery.** Benchmark the real workload before treating the current laptop/Docker setup as a fleet server. PostgreSQL and inference should have separate resource budgets; moving the inference service to another host must not require redesigning device history.

Initial scheduling proposal: a lightweight heartbeat every 60 seconds, persisted routine metrics every 5 minutes, one staggered daily baseline check, and on-demand focused investigation. Apply jitter, retry backoff, ingestion batching, payload limits, and priority queues. Urgent security investigations and user-triggered diagnoses take priority over routine scans. Higher-cost checks use maintenance windows and per-device budgets.

Update the existing offline detector at the same time: device_store currently uses a 30-second threshold, which would misclassify a healthy agent on a 60-second heartbeat. Track per-enrollment negotiated cadence and mark offline only after a configurable number of missed heartbeats, using server receipt time; show stale telemetry separately.

Illustrative 1,000-laptop sizing, before indexes/WAL/backups and assuming the stated average payload sizes:

| Stream | Assumption | Approximate volume |
| --- | --- | --- |
| Heartbeats | 1,000 / 60 seconds | 16.7 requests/second, jittered; update last-seen rather than append full snapshots |
| Routine persisted metrics | One 2 KiB record per device per 5 minutes | 288,000 records/day; 0.55 GiB/day; 16.5 GiB over 30 days |
| Daily report and selected evidence | One 200 KiB bundle per device/day | 0.19 GiB/day; about 70 GiB/year |
| Incident artifacts | Variable; not included above | Measure separately and impose quotas |

Actual payloads may be much larger. Measure the first pilot week, then budget storage for retention, indexes, WAL, report files, backup copies, migration headroom, and growth. Do not interpret these calculations as a disk purchase specification. Use a dedicated, adequately provisioned server and separate backup destination; the recorded near-full development drive is not a production storage plan.

AI throughput is a separate bottleneck. If one model call takes 120 seconds and a complex case needs three calls, 1,000 such cases require 100 serial inference-hours. Daily healthy reports therefore must not require AI. Benchmark the anomaly/complaint rate, call duration, and required SLA; then size inference workers/hardware or approved cloud capacity. Never promise a few-minute AI response for the whole fleet on the current small CPU server.

Load-test gates, proposed rather than measured:

- 1,000 steady agents and a 2,000-agent reconnection burst, including retries and duplicate delivery.
- 20 simultaneous investigations collecting checks, with a separately bounded inference queue and no implicit promise of 20 concurrent model calls.
- Telemetry ingestion p95 under 500 ms and serial/history first-page reads p95 under 1 second at the defined load.
- A deterministic final report version available within 30 seconds after its last required check finishes; PDF rendering can complete asynchronously.
- Restart an API/worker during an approval, device action, and report render: no lost committed report, duplicate destructive retry, or false resolved state.
- Keep device overhead within a measured budget; begin with a target below 2% average agent CPU during routine monitoring and revise per hardware/OS evidence.

Proposed recovery objectives: RPO no more than 15 minutes of central data loss and RTO no more than 2 hours, validated by restore drills. These require monitored backup/WAL delivery and artifact backups; a backup on the same failed disk does not meet the goal. Restore secrets/configuration through a separate protected procedure and reconcile in-flight device actions after recovery.

A single PostgreSQL server with tested backups is not high availability. If the organization requires service continuity through host failure, add a standby/failover design and test it before claiming that capability. Alert on disk headroom, archive lag, queue age, expired leases, enrollment conflicts, stale agents, report failures, model latency, and unexpected fallback usage.

**15. Access, evidence handling, and safe execution.** Implement named operator accounts before fleet-wide remediation. Suggested roles: viewer, technician, security operator, and administrator. Restrict approval rights by site/device group and action risk. Support identity-provider integration where the organization already has it; retain a controlled recovery account.

Treat logs, filenames, software descriptions, and retrieved tickets as untrusted data. They cannot supply system instructions, create a new tool, override a policy, or approve a fix. Validate model outputs against strict schemas and registered tool definitions. Server and agent both validate actions against the actual current target.

Minimize transmitted evidence. Redact known personal/device identifiers before permitted cloud calls; disclose that residual sensitive content may still be present and allow local-only policy. Keep keys in the existing protected vault pattern, separate key-management configuration from ordinary database backups, and never put credentials in reports. A cloud provider's answer receives the same evidence and tool validation as a local answer.

Preserve evidence before a security response when feasible. Keep file reputation lookup, sample submission, quarantine, process termination, and permanent deletion as different operations with their own permissions. Do not disable antivirus/firewall as a generic performance fix. Do not let model-generated text become shell code. A remote approval is valid only for its specified asset, enrollment, proposal version, and action scope.

**16. Migration from today's SQLite application.** Migrate storage deliberately while retaining the existing tool and safety boundaries.

1. Inventory every store, schema, decision directory, provider-credential dependency, and report/artifact location. Introduce versioned migrations outside request handlers; do not continue creating/upgrading production tables on routine reads.
2. Add repository interfaces and PostgreSQL implementations for devices, tasks, sessions, audits, software, security/intelligence, learning, settings, and new asset/report tables. Preserve API compatibility during transition.
3. Implement agent-version negotiation and a bounded durable upload/action-result spool before relying on retries during cutover. Existing agents without this capability need a planned maintenance window and an explicit gap risk.
4. Take a consistent SQLite backup and an artifact/configuration inventory. Restore them into staging; never make the first migration attempt against the only production copy.
5. Import with legacy_import_map. Create provisional assets where historical serials are unavailable. Match historical records only with trustworthy links; no guessed merge by hostname. Preserve timestamps, failed checks, unknown outcomes, rejected actions, and original decision files.
6. Reconcile row counts, relationship integrity, representative timelines, provider credential availability, case eligibility, and artifact references. Preserve existing key material through its protected mechanism; do not print or re-encrypt secrets casually during import.
7. For cutover, pause new changes, drain or explicitly reconcile active tasks, temporarily stop writes, and import the final consistent snapshot. Switch one authoritative store. Resume ingestion and compare representative histories. Avoid uncoordinated SQLite/PostgreSQL dual writes.
8. Keep the old database read-only for recovery. Before PostgreSQL accepts new writes, rollback can use the original deployment. After new writes or actions occur, rollback requires freezing changes and reconciling/exporting the PostgreSQL delta first; simply reopening the old SQLite file would lose history and could repeat actions.
9. Validate a complete backup restore and action-state reconciliation before expanding the pilot. Publish migration provenance and known historical gaps.

**17. Implementation map and proposed API.** These names describe future work, not files already implemented.

| Area | Proposed implementation |
| --- | --- |
| Database foundation | backend/db/, repository adapters, migrations/, updated deployment/backup configuration |
| Physical identity | backend/assets/ and agent/toolkit/identity.py; extend monitor_agent enrollment/report schema |
| Board orchestration | Extend agent_brain/planner.py and decision_board.py; add hypothesis/primary-plan contracts |
| IT/security correlation | Reuse findings and security_agent; add normalized evidence and temporal/entity correlation |
| Approvals and execution | Extend session_store, task_queue, executor, and agent action journaling for scoped durable state |
| Reporting | backend/reporting/ with deterministic templates, revision store, renderer, and artifact service |
| History UI | Asset search/profile and timeline integrated into frontend/app.js/workbench.js |
| Model contract | Update llm/brain.py, schemas, solution normalization, and UI assumptions about 3–4 solutions |
| Learning | Extend learning/store.py and vectors.py with verified outcome/recurrence filters and pgvector adapter |
| Accountable access | Extend auth and user/role administration; authorize every new route and export |

Example versioned API surface, following existing compatibility routes:

| Endpoint | Purpose |
| --- | --- |
| GET /api/v2/assets?serial=... | Scoped search with conflict-aware results |
| GET /api/v2/assets/{asset_id}/timeline?cursor=... | Paginated lifetime history |
| POST /api/v2/assets/{asset_id}/check-runs | Start scheduled/manual check or diagnosis |
| GET /api/v2/check-runs/{run_id} | Progress, coverage, and report reference |
| GET /api/v2/cases/{case_id}/board | Structured gates, evidence, hypotheses, and primary plan |
| POST /api/v2/plans/{plan_id}/approvals | Approve/reject specified version and action scope |
| POST /api/v2/cases/{case_id}/verification-runs | Authorized read-only verification/follow-up |
| GET /api/v2/reports/{report_id}/versions/{revision} | Immutable structured report |
| GET /api/v2/reports/{report_id}/versions/{revision}/download?format=pdf | Authorized artifact download |
| POST /api/v2/assets/{asset_id}/identity-reviews | Authorized relink/merge/split/replacement workflow |

Mutating requests carry idempotency keys. Approvals use optimistic version checks to reject stale browser cards. Long jobs return identifiers and progress rather than holding HTTP requests open through inference. Do not leak asset existence through unauthorized serial lookups.

**18. Delivery phases and acceptance gates.** Deliver reliable identity and reports before adding more model complexity. The overall scope includes a database migration and fleet reliability work; it is larger than a dashboard-only change.

| Phase | Deliverable | Exit condition |
| --- | --- | --- |
| P0: Contracts and measurement | Asset/check/report schemas, named roles, evidence rules, benchmark fixtures, measured baseline | Agreed contracts and staging fixtures; no new inference claims |
| P1: Durable foundation | PostgreSQL repositories/migrations, identities/enrollments, action journal, accounts, recovery | Restore passes; duplicate serial/reinstall cases work; approval/dispatch survive restart |
| P2: Reports and history | Report versions, serial search, timeline, private exports, retention protections | Every terminal check has a report; pruning telemetry cannot break case evidence |
| P3: Combined decision board | IT/security assessments, temporal correlation, hypotheses, cause labels, one primary plan | Labelled hang/security cases pass grounding and primary-plan checks |
| P4: Verified remediation | Scoped approvals, registered actions, manual-action tracking, fresh verification/follow-up | Stale approvals fail; outcomes distinguish resolved/improved/unknown; no duplicate changes |
| P5: Retrieval and review | Scoped past cases, optional vectors, bounded independent review, provider evaluation | Measured retrieval quality; failed/recurrent cases do not become false success examples |
| P6: Fleet qualification | Load, outage, restart, reconnect, backup, security/access and OS compatibility tests | Defined 1,000-device load and recovery gates pass |
| P7: Staged rollout | 20 devices → 100 → 500 → 1,000 benchmark cohort/as needed | Each cohort has reliable reports, identities, approvals, resource use, and recovery evidence |

Start with representative Windows devices and existing tested tools; expand Linux/macOS only after their identity, evidence, permission, and execution coverage passes platform tests. Unsupported checks must be clearly labelled on every platform. Run the first pilot in diagnostics/reporting mode, then enable selected low-risk actions after the end-to-end approval and verification gates pass.

Estimate calendar dates only after repository migration inventory, available engineering capacity, target OS mix, hosting budget, and required uptime are known. Database choice and core design do not depend on those answers; exact provisioning and rollout dates do.

**19. Verification and definition of done.** Use labelled fixture tests first, real read-only checks on consenting pilot devices next, and controlled approved remediation last. Report source-code test results separately from real-model accuracy and field outcomes.

Required diagnosis fixtures include memory pressure, an application leak, storage contention, a driver regression, thermal evidence, a legitimate antivirus workload, an actual security detection with and without symptom correlation, multiple contributors, incomplete permissions, an offline device, no reproduced problem, and misleading/injected log text. Include English and Roman Urdu complaints.

Measure confirmed-cause precision, false cause claims, useful primary-plan selection, unsafe proposal rate, abstention when evidence is missing, verified symptom improvement, recurrence after 24 hours/7 days where appropriate, model latency/cost, report completeness, and identity-merge errors. Use held-out cases and human adjudication; model agreement is not the accuracy metric. Set promotion thresholds before evaluating a candidate model.

Release-blocking acceptance checks:

- Every completed, failed, cancelled, or timed-out check run has an accessible report version, even if AI or PDF generation is unavailable.
- Serial search retrieves the correct asset across rename and reinstall. Duplicate/missing serials and motherboard changes follow the identity workflow without silent merges.
- Every stated cause links to real, correctly scoped evidence; missing/failed checks never become proof of health or successful repair.
- Every displayed executable fix is registered and supported. Unsupported manual plans remain manual. No device change occurs without a valid scoped approval and current agent policy.
- Two operators, duplicate HTTP requests, worker crashes, and lost acknowledgements cannot cause an unapproved or blindly repeated action.
- The primary plan has a measurable objective; action completion and symptom resolution remain distinct. Failed rechecks produce unresolved/unknown outcomes.
- Reports preserve before/after evidence and identity snapshots after telemetry retention cleanup. Corrections append revisions.
- A recurring incident reopens/links the case and reduces its value as a successful precedent. A human “done” click alone does not enter the verified-cause learning set.
- Organization/device-group access checks cover search, reports, artifacts, approvals, and exports. Untrusted evidence cannot override tool policy.
- Migration reconciliation, the defined load tests, and full restore/action-reconciliation drills pass before the 500+ device rollout.

Recommended first implementation slice: **PostgreSQL foundation + stable asset/serial identity + automatic reports/history**, followed by the combined IT/security board and verified primary-plan workflow. This order gives every subsequent AI decision a durable, correctly identified evidence trail.
