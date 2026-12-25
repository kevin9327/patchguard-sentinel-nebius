# PatchGuard Sentinel — Nebius AI Builder Hackathon (\$50K+) Devpost Submission Pack

## Project Title
**PatchGuard Sentinel: Self-Healing Supply-Chain CVE & Breaking-Change Remediation Agent**

## Tagline
Autonomous CVE discovery (Tavily), self-healing patch synthesis & safety verification (Dual-Role NVIDIA Nemotron on Nebius Token Factory), and human-gated 4-app rollout (Composio Tool Router).

---

## Prize Track Alignment Matrix

1. **Grand Prize (\$20,000 Cash — Nebius Token Factory & AI Cloud):**
   - Runs the entire multi-step reasoning and safety-verification loop on Nebius Token Factory (`https://api.tokenfactory.nebius.com/v1/`), tracking token throughput and latency per attempt, with optional local **RTX 5080 16GB / Ollama** dev parity for air-gapped testing.
2. **Best Use of NVIDIA (\$5,000 Cash — Open-Source NVIDIA Nemotron):**
   - Uses **Dual-Role Nemotron** rather than a single chat call:
     - **Planner:** `nvidia/nemotron-3-super-120b-a12b` parses dependency manifests, synthesizes minimal diffs, and consumes real failing sandbox tracebacks to self-heal breaking API migrations.
     - **Safety/Reward Verifier:** `nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B` audits candidate patches and scraped advisories for prompt-injection traps, hallucinated citations, and unsafe primitives (`verify_exp=False`, `eval`, `shell=True`) before human review.
3. **Best Use of Tavily (\$5,000 Credits):**
   - Uses all three Tavily REST endpoints in runtime sequence: `/search` (discover recent CVE bulletins), `/extract` (pull full-text advisory markdown), and `/crawl` (traverse major-version breaking-change migration guides) — embedding clickable provenance URLs in every GitHub PR.
4. **Best Use of Composio (1 Year Pro + ~\$4,000 Credits):**
   - Uses Composio Tool Router / v3.1 execution slugs across **4 developer apps** behind a fail-closed HITL approval gate:
     1. `SLACK_SEND_MESSAGE` (interactive HITL sign-off request + completion summary)
     2. `GITHUB_CREATE_PULL_REQUEST` (verified patch + Tavily provenance citations)
     3. `LINEAR_CREATE_ISSUE` (priority SLA remediation ticket linked to PR)
     4. `GOOGLECALENDAR_CREATE_EVENT` (canary deployment window booking)

---

## Core Story for Judges (3-Minute Live Demo Flow)

1. **0:00 – 0:30 (The Real Pain):** Dependabot opens blind version-bump PRs that break builds on major-version API changes, leaving critical CVEs unmerged for weeks.
2. **0:30 – 1:15 (Tavily 3-Stage Intelligence + Attack Filtering):** Point PatchGuard Sentinel at `sample_vulnerable_repo/` (`jwt-lite==0.8.4`, vulnerable to `CVE-2027-41021`). Tavily searches advisories, extracts the official CVE bulletin, crawls the `jwt-lite v2.0` migration guide, and surfaces an adversarial forum thread containing a hidden prompt injection.
3. **1:15 – 2:10 (Dual-Role Nemotron + Real Self-Healing Loop):** Nemotron Attempt 1 bumps `jwt-lite==2.0.0` and flips `verify_exp=True`. Our isolated sandbox runs `unittest` and fails with a real `TypeError: decode_token() got an unexpected keyword argument 'verify_exp'`. PatchGuard feeds that exact traceback + Tavily's crawled v2.0 migration guide back to Nemotron → Attempt 2 migrates cleanly to `require_exp=True, algorithms=["HS256"]` → real sandbox tests pass **100% GREEN**. Nemotron Safety Verifier neutralizes the adversarial forum link and awards `safety_score = 0.96`.
4. **2:10 – 2:55 (Fail-Closed HITL + Composio 4-App Dispatch):** Without human sign-off, PatchGuard refuses to touch GitHub (`PAUSED_AWAITING_HITL_APPROVAL`). Once the maintainer approves in Slack, Composio dispatches the GitHub PR, Linear SLA issue, Google Calendar canary window, and Slack confirmation.
5. **2:55 – 3:00 (Instant Reproducibility):** Zero-key `python run_demo.py` + `python -m unittest discover -s tests -v` + Hallmark v2.0.0 Mission Control dashboard (`web/index.html`) let any judge reproduce the full self-healing loop in 5 seconds.
