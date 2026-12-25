# PatchGuard Sentinel — Autonomous Supply-Chain CVE & Breaking-Change Remediation Agent

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Nebius Token Factory](https://img.shields.io/badge/Inference-Nebius_Token_Factory-F97316?style=flat-square)
![NVIDIA Nemotron](https://img.shields.io/badge/Models-NVIDIA_Nemotron_Dual--Role-76B900?style=flat-square)
![Tavily](https://img.shields.io/badge/Grounding-Tavily_Search%2FExtract%2FCrawl-0284C7?style=flat-square)
![Composio](https://img.shields.io/badge/Actions-Composio_Tool_Router_v3.1-D97706?style=flat-square)
![UI Standard](https://img.shields.io/badge/Web_UI-Hallmark_v2.0.0_0_FAIL-1F2937?style=flat-square)
![Local GPU](https://img.shields.io/badge/Local_Dev-RTX_5080_16GB_%2F_Ollama-15803D?style=flat-square)

**Target Competition:** Nebius AI Builder Hackathon (\$50,000+ Prize Pool: Grand Prize \$20K + Best Use of NVIDIA \$5K + Best Use of Tavily \$5K + Best Use of Composio Pro & \$4K credits)  
**Zero-Key Instant Verification:** Works out-of-the-box with **Mock Fallback Mode** (executing real Python sandbox unit tests and self-healing retries!) and switches seamlessly to **Live HTTP APIs** when keys are set in `.env`.

---

## Architecture

```mermaid
flowchart LR
    Repo["Target Repository<br/>(requirements.txt + Source)"] --> Scan["Dependency CVE Scanner"]
    Scan --> Tavily["Tavily 3-Stage Intelligence<br/>POST /search -> /extract -> /crawl"]
    Tavily -->|"Verified CVE Advisories +<br/>v2.0 Migration Docs"| Plan["Nebius Token Factory<br/>NVIDIA Nemotron-3-Super 120B<br/>(Reasoning Patch Planner)"]
    Plan -->|"Candidate Patch"| Sandbox["Isolated Python Sandbox<br/>(Real Temp Copy + unittest)"]
    Sandbox -->|"Attempt 1 TypeError Traceback<br/>(Self-Healing Feedback Loop)"| Plan
    Sandbox -->|"Attempt 2 GREEN PASS"| Safety["NVIDIA Nemotron-3-Nano 30B<br/>(Safety & Reward Verifier)"]
    Safety -->|"Safety Score >= 0.85 +<br/>Prompt-Injection Neutralized"| HITL["Fail-Closed Slack HITL Gate"]
    HITL -->|"Maintainer Approved"| Composio["Composio Tool Router v3.1<br/>GitHub PR + Linear + Calendar + Slack"]
```

---

## Deep 4-Pillar Integration (Zero Shallow Wrappers)

| Pillar | Live Endpoint / Model | What PatchGuard Sentinel Does |
|---|---|---|
| **Nebius Token Factory** | `https://api.tokenfactory.nebius.com/v1/` (fallback `api.studio.nebius.com/v1/`) | Powers both reasoning patch synthesis and verification with per-call latency & token telemetry. Also supports local **NVIDIA RTX 5080 16GB + Ollama** (`USE_LOCAL_OLLAMA=true`) for offline/air-gapped development! |
| **NVIDIA Nemotron (Dual-Role)** | Planner: `nvidia/nemotron-3-super-120b-a12b`<br/>Verifier: `nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B` | Role 1 synthesizes minimal patches and **self-heals** from real sandbox `TypeError` tracebacks; Role 2 scores safety/hallucination/regression risk and neutralizes web prompt-injection links before HITL review. |
| **Tavily (3-Stage Pipeline)** | `api.tavily.com/search`, `/extract`, `/crawl` | Searches CVE advisories, extracts full-text security bulletins, and crawls breaking-change v2.0 migration guides — attaching clickable URL provenance directly inside the GitHub PR body. |
| **Composio Tool Router v3.1** | `backend.composio.dev/api/v3.1/tools/execute/{slug}` | Orchestrates 4 real developer apps under fail-closed human approval: `SLACK_SEND_MESSAGE` (HITL request & final update), `GITHUB_CREATE_PULL_REQUEST`, `LINEAR_CREATE_ISSUE`, and `GOOGLECALENDAR_CREATE_EVENT`. |

---

## Quick Start (Zero API Keys Required)

```powershell
# 1. Run end-to-end Self-Healing Remediation Demo (real sandbox Attempt 1 FAIL -> Attempt 2 PASS!)
python run_demo.py

# 2. Run the full unit & integration test suite
python -m unittest discover -s tests -v

# 3. Preview the Hallmark v2.0.0 Zero-Key Mission Control Dashboard (open http://127.0.0.1:8082)
python -m http.server 8082 --directory web
```

### Live Cloud or Local RTX 5080 / Ollama Mode

Copy `.env.example` to `.env` and populate `NEBIUS_API_KEY`, `TAVILY_API_KEY`, and `COMPOSIO_API_KEY` for live cloud execution, or set `USE_LOCAL_OLLAMA=true` to route OpenAI-compatible inference to a local **RTX 5080 16GB GPU** running Ollama (`http://localhost:11434/v1/`).

---

## Repository Layout

```text
08_Nebius_AI_Builder_50K/
├── nebius_agent/
│   ├── __init__.py
│   ├── config.py                  # Nebius Token Factory, RTX 5080/Ollama, Tavily, Composio & Mock Fallback config
│   ├── models.py                  # Typed dataclasses for advisories, patches, sandbox results, safety & receipts
│   ├── nemotron_client.py         # Dual-role NVIDIA Nemotron client (Planner + Safety Verifier) + telemetry
│   ├── tavily_adapter.py          # 3-stage Tavily REST adapter (/search, /extract, /crawl)
│   ├── composio_adapter.py        # Composio v3.1 Tool Router (GitHub, Slack, Linear, Google Calendar) + HITL guard
│   ├── sandbox.py                 # Isolated temporary-directory Python unittest verifier
│   └── orchestrator.py            # Self-healing remediation loop & fail-closed pipeline coordinator
├── sample_vulnerable_repo/        # Real mini Python service with CVE-2027-41021 + jwt-lite v2.0 breaking change
├── web/                           # Hallmark v2.0.0 Rim dark theme Zero-Key Mission Control UI (0 FAIL)
├── tests/
│   └── test_nebius_agent.py       # Unit + self-healing E2E + safety-gate test suite
├── run_demo.py                    # 1-command E2E CLI demo
├── DEVPOST_SUBMISSION_PACK.md     # Complete Devpost copy + 4-prize judge pitch pack
├── .env.example
├── requirements.txt
└── README.md
```
