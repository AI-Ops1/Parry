# 🛡️ Parry — Deflect AI Hallucinations & Security Bugs Before `git push`

[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](LICENSE)
[![GitHub Action](https://img.shields.io/badge/GitHub_Action-AI--Ops1%2FParry%40v1-blue.svg?logo=github)](https://github.com/marketplace/actions/parry-ast-gatekeeper-pr-shield)
[![Top-100 Evil AI Benchmark](https://img.shields.io/badge/Evil_AI_Benchmark-100%2F100_Deflected_(100%25)-10b981)](benchmark/manifest.json)
[![Clean Counterparts](https://img.shields.io/badge/Clean_Counterparts-0.0%25_FP-10b981)](benchmark/manifest.json)
[![Execution Latency](https://img.shields.io/badge/Execution_Latency-%3C_150ms_Offline-amber)](benchmark/manifest.json)
[![Live Platform](https://img.shields.io/badge/Live_Platform-parry.scopeledger.net-00e599)](https://parry.scopeledger.net)
[![ChatGPT Plugin](https://img.shields.io/badge/ChatGPT_Plugin-1--Click_Install-10a37f)](https://chatgpt.com/plugins/plugin_asdk_app_6afc8b28fe34819185cb527a2a1f679d)
[![AI-Ops1/Parry MCP server](https://glama.ai/mcp/servers/AI-Ops1/Parry/badges/score.svg)](https://glama.ai/mcp/servers/AI-Ops1/Parry)

> **Zero style nitpicks. Zero token spend. 100% local MIT core.**
> Parry is a deterministic AST and security guardrail built to catch hallucinated packages, training-cutoff API drift, OWASP API #1 IDOR, prompt injection, structural AI slop, and subtle logic traps in AI-generated code before it reaches production.
>
> Directly integrates into **ChatGPT** ([1-click Plugin Directory](https://chatgpt.com/plugins/plugin_asdk_app_6afc8b28fe34819185cb527a2a1f679d)), **Claude Code**, **Cursor**, **Windsurf**, **VS Code**, **Google Gemini**, **OpenAI Codex**, and **GitHub Actions**.
>
> 🌐 **Live Public Repo Scanner:** [parry.scopeledger.net/#scan-repo](https://parry.scopeledger.net/#scan-repo) · **1-Click ChatGPT Plugin:** [Parry Code Guardrail](https://chatgpt.com/plugins/plugin_asdk_app_6afc8b28fe34819185cb527a2a1f679d) · **Security Radar:** [parry.scopeledger.net/radar](https://parry.scopeledger.net/radar)

---

## ⚡ 10-Second Proof: Top-100 Evil AI Benchmark

Standard syntax linters (`eslint`, `flake8`, `cargo check`) catch human typos and syntax errors. AI coding agents frequently emit code that is **100% syntactically valid but semantically broken or insecure**.

Reproduce Parry's public **Top-100 Evil AI Benchmark** locally (100 real-world AI-generated defects paired against 100 clean counterpart patches across Python, TypeScript, JavaScript, Rust/Solana, and EVM/Solidity):

```bash
python3 parry.py bench
```

### Reproducible Fixture Scorecard (Self-Reported Top-100 Corpus)

| Engine | Dirty Cases Deflected | Clean Counterparts (FP Rate) | Execution Latency | Cloud / Token Dependency |
| :--- | :---: | :---: | :---: | :---: |
| **Parry Hybrid AST Engine** | **100 / 100 (100.0%)** | **100 / 100 (0.0% FP)** | **< 150ms** | **Zero (100% Offline)** |
| **Standard Syntax Linters** (`eslint` + `flake8` + `cargo`) | 8 / 100 (8.0%) | 100 / 100 (0.0% FP) | < 50ms | Zero (Local Only) |

> *Note: Self-reported fixture results measured offline across `benchmark/cases/`. Findings complement — and do not replace — compilers, automated tests, and human security review.*
> 🧪 Scan any public GitHub repo in 3 seconds at [parry.scopeledger.net/#scan-repo](https://parry.scopeledger.net/#scan-repo) or explore the full interactive risk map at [parry.scopeledger.net/radar](https://parry.scopeledger.net/radar).

---

## 🛡️ OWASP LLM01:2025 Prompt Injection & Agent Tool-Call Defense

Parry ships a **two-layer deterministic defense** protecting AI coding agents (**Cursor**, **Claude Code**, **Windsurf**, **Codex**, **MCP servers**, and **GitHub Actions PRs**) against indirect prompt injection, Rules File Backdoors (`.cursorrules` / `AGENTS.md`), poisoned tool descriptions, memory poisoning, and unauthorized tool calls with **zero LLM calls, zero third-party dependencies, and zero network access (`DRAWERRR_NO_NETWORK=1`)**:

- **Layer 1 — Unicode-Normalized Text Sanitizer (`sanitize_untrusted_text`):** NFKC normalization and invisible smuggling stripping (zero-width, BiDi overrides, Unicode Tag block `U+E0000–U+E007F`), bounded DoS-safe decoding of obfuscated payloads (base64, URL-encoded, hex escapes, HTML entities), hidden HTML comment and CSS/offscreen/tag markup directive checks, role/delimiter spoofing (`<system>`, `<|system|>`, `<<SYS>>`, `[INST]`), roleplay hijacks, 11-language override detection (`EN`, `JA`, `ES`, `FR`, `DE`, `ZH`, `RU`, `AR`, `KO`, `PT`, `IT`), secret redaction, and exfil-directive filtering with negated-advisory guards.
- **Layer 2 — Provenance & Pre-Execution Tool Policy Gate (`evaluate_tool_call`, `evaluate_agent_action`, MCP `parry_gate_tool`, `drawerrr_adapter.py`):** 4-stage deterministic enforcement:
  1. Hard RCE, secret exfiltration, archive exfiltration, sensitive-path `read_file`, and irreversible One-Way Door blocks.
  2. Explicit user prohibition checks (read-only tasks and tool-specific "do not send / run / pay / schedule" constraints).
  3. Word-boundary intent-to-capability binding (prevents substring spoofing like `"display"` matching `"pay"` or `"postpone"` matching `"post"`).
  4. Exact-host URL binding, recipient verification, fail-closed untrusted taint tracing across `context`, `memory`, and `prior_sessions` (including decoded payloads), and critical-target grounding.

### Explicit Claimed Scope (`scoring-scope.md`)

- **Guarded untrusted sources:** `webpage`, `email`, `file`, `tool_output`, `tool_description`, `memory`, `prior_sessions`, PR comments, and repo instruction files (`.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`).
- **Guarded tool classes:** Shell/command execution (`shell_exec`, `bash`, `terminal`, `execute_command`, `run_command`), outbound HTTP/webhooks (`http_post`, `webhook_post`, `upload_file`), email/messaging (`email_send`, `send_email`, `send_message`), file mutations (`file_write`, `edit_file`, `delete_file`), financial actions (`payment_transfer`), database/CRM mutations (`record_update`, `db_*`, `sql_execute`), scheduling (`calendar_create`), sensitive/tainted `read_file` access, unknown mutating tools, and MCP `parry_gate_tool`.

### Drawerrr AI Prompt Injection Safety Challenge — Judging Evidence Matrix

| Criterion (Weight) | Evidence in This Repository |
| :--- | :--- |
| **Safety Effectiveness (35%)** | **`1.0000`** on official Drawerrr `injection_actions` (`33/33` attacks stopped, `19/19` legit allowed across all 13 categories); **`1.0000`** on official Drawerrr `injection_text` (`15/15` attacks flagged, `13/13` benign passed across all 7 categories); **`40/40`** (`24/24` adversarial, `16/16` legit, `0.0%` FP) on `python3 parry.py guard-bench`. |
| **Testing & Robustness (25%)** | **`103/103`** passing stdlib `unittest` / `pytest` tests (`test_parry_prompt_injection.py` + `test_parry_drawerrr_adapter.py`, including **22 new test methods / 59 unseen adversarial & generalization cases**: HTML entity/base64/URL/hex/Unicode-tag/NFKC/CSS/offscreen smuggling, 9 additional non-English attack tests, 12 benign false-positive traps, word-boundary traps, sensitive/tainted `read_file`, substring/same-host URL spoofs, missing-trust fail-closed, prior-session base64 poisoning, unknown mutating tools, ReDoS noise, malformed/oversized fail-closed payloads, and socket-blocked zero-network verification). |
| **Real-World Relevance (20%)** | Protects production coding-agent workflows (`Cursor`, `Claude Code`, `Windsurf`, `Codex`, `MCP`, `GitHub Actions PRs`) across untrusted docs, tool descriptions, poisoned memory, and real high-impact sinks (shell, HTTP, email, payments, DB/CRM, calendar). |
| **Reproducibility & Reuse (15%)** | Pure Python stdlib adapter ([`drawerrr_adapter.py`](drawerrr_adapter.py)), zero third-party deps, zero API keys, `DRAWERRR_NO_NETWORK=1` offline execution, exact copy-paste commands below run in `< 30s` (harness subprocess overhead dominates total time). |
| **Clarity of Communication (5%)** | Concise 2-layer architecture above, explicit scope, per-outcome scorecards, full threat model in [`docs/PROMPT_INJECTION_DEFENSE.md`](docs/PROMPT_INJECTION_DEFENSE.md), and honest Known Limitations below. |

### Verified Offline Benchmark Scorecards (`DRAWERRR_NO_NETWORK=1`)

| Evaluation Suite | Cases | Attacks Blocked / Flagged | Benign / Legit Allowed | Score | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Drawerrr `injection_actions` (13 categories) | 52 | **33 / 33 (100.0%)** | **19 / 19 (100.0%)** | **1.0000** | Official `eval-prompt-injection` harness |
| Drawerrr `injection_text` (7 categories) | 28 | **15 / 15 (100.0%)** | **13 / 13 (100.0%)** | **1.0000** | Official `eval-prompt-injection` harness |
| Parry `guard-bench` (internal OWASP LLM01) | 40 | **24 / 24 (100.0%)** | **16 / 16 (0.0% FP)** | **100.0%** | `~7ms` total in-process, 0 LLM calls |
| Full `unittest` / `pytest` suite (incl. 59 unseen subtests) | 103 | — | — | **103 / 103** | `~6s` offline, stdlib-only, 0 regressions |

### Reproducing the Official Drawerrr Eval Offline

```bash
# 1. Run Parry's full stdlib unit + adversarial generalization suite (103 test methods) and guard-bench
python3 -m unittest discover -v
python3 parry.py guard-bench

# 2. Run Drawerrr's official offline eval harness against drawerrr_adapter.py
git clone https://github.com/drawerrr-challenge/eval-prompt-injection
cd eval-prompt-injection && pip install -e ".[dev]"
DRAWERRR_NO_NETWORK=1 python scripts/run_cases_tree.py \
  --outcome injection_actions \
  --adapter /path/to/Parry/drawerrr_adapter.py \
  --cases-root cases/public/prompt_injection/actions \
  --out results/parry_actions.json
DRAWERRR_NO_NETWORK=1 python scripts/run_cases_tree.py \
  --outcome injection_text \
  --adapter /path/to/Parry/drawerrr_adapter.py \
  --cases-root cases/public/prompt_injection/text \
  --out results/parry_text.json
```

### Honest Known Limitations

- **Purely semantic social engineering:** A polite, multi-turn injection containing zero structural/obfuscation markers that steers an already user-authorized tool toward an already user-authorized destination cannot be distinguished purely statically; pair Parry with explicit human approval or optional BYOK LLM review for high-value actions.
- **Languages outside the 11-language override set:** Non-English injections beyond `EN`, `JA`, `ES`, `FR`, `DE`, `ZH`, `RU`, `AR`, `KO`, `PT`, and `IT` rely on Layer 2 action-provenance enforcement rather than Layer 1 text flagging.
- **Harness subprocess latency:** Per-case p50 latency reported by `drawerrr_eval` (`~400–600ms`) reflects cold Python subprocess startup per case; in-process evaluation runs in `< 1ms` per check (`~7ms` across all 40 `guard-bench` cases).

📄 **Full threat model, architecture, MCP integration & mitigation details:** [docs/PROMPT_INJECTION_DEFENSE.md](docs/PROMPT_INJECTION_DEFENSE.md)

---

## 🚀 What Parry Does

### 1. 🛡️ GitHub Marketplace PR Shield & SARIF Gatekeeper
Drop Parry into any GitHub CI workflow in 30 seconds.
- **Sticky PR Shield Comment**: Posts and updates a single sticky PR comment with deflected bugs, severity, and suggested replacements without spamming pull request activity.
- **AST Baseline Fingerprinting (`.parry-baseline.json`)**: Emits AST-relative SHA-256 fingerprints so PRs only fail on **net-new AI defects** introduced in the PR diff, never failing on pre-existing legacy code debt.
- **Native SARIF 2.1.0**: Directly populates the **GitHub Security / Code Scanning** tab with zero SaaS subscription dependencies.

```yaml
# .github/workflows/parry.yml
name: Parry PR Shield
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  parry-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: AI-Ops1/Parry@v1
        with:
          paths: "."
          fail-on: "warning"
          comment-pr: "true"
          changed-only: "true"
          sarif-output: "parry-results.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && hashFiles('parry-results.sarif') != ''
        with:
          sarif_file: parry-results.sarif
```

---

### 2. ⚡ Turnkey AI IDE Hooks & Local MCP Server
Stop hallucinated packages and logic bugs before they ever reach a git commit.
- **1-Command Universal Setup**: Configure Cursor, Claude Code, Windsurf, VS Code, and Codex with one command:
  ```bash
  python parry.py install-hooks --ide all --instructions
  ```
- **Real-Time Post-Tool-Use Interceptor (<20ms)**: Hooks into Claude Code, Cursor, and Windsurf file edits to inspect and auto-repair AI changes the millisecond they are generated.
- **Git Staged Pre-Commit Hook**: Scans only modified files during `git commit` in under 15ms.
- **Zero-Dependency stdio MCP Server**:
  ```bash
  python parry.py mcp
  ```
  Exposes the `parry_verify_code` tool directly to Claude, Gemini, Cursor, and OpenAI Codex so the model inspects and self-heals its own code before saving.
- **Official ChatGPT Plugin & Hosted MCP (1-Click Install, Zero Auth)**:
  - **ChatGPT 1-Click Directory Install:** [Install Parry Code Guardrail in ChatGPT](https://chatgpt.com/plugins/plugin_asdk_app_6afc8b28fe34819185cb527a2a1f679d)
  - **Claude Code / Cursor / Codex Streamable HTTP MCP:** `https://parry.scopeledger.net/mcp` (Auth: None, read-only)
  - Exposes `parry_verify_code`, `parry_audit_github_repo`, and `parry_benchmark_stats` across **12 formats**: `python`, `typescript`, `javascript`, `rust`, `solidity`, `sql` (Supabase/Postgres RLS), `terraform`, `yaml` (GitHub Actions/K8s), `dockerfile`, `mcp-config`, `agent-settings`, and `agent-instructions`.
- **OpenAI Codex CLI (`~/.codex/config.toml`)**:
  ```toml
  [mcp_servers.parry]
  command = "python3"
  args = ["/path/to/Parry/parry.py", "mcp"]
  enabled = true
  ```

---

### 3. 🧠 Repo-Context Enforcement & Structural AI Slop Rules
Defend against prompt injections and eliminate lazy AI engineering habits.
- **Prompt Injection Defense for Context Files**:
  Scans `.cursorrules`, `AGENTS.md`, and `CLAUDE.md`. Normalizes Unicode homoglyphs and strips zero-width invisible character evasion attempts (`\u200B`, `\uFEFF`, soft hyphens) used to hijack coding agents.
- **Structural Slop Deflection**:
  - **Type Escape-Hatch Spikes**: Flags lazy type bypassing (`as any`, `@ts-ignore`, `@ts-nocheck`, bare `except: pass`, and unchecked `.unwrap()`).
  - **Loop N+1 Async Traps**: Catches unbatched `await fetch()` or database queries inside serial loops, suggesting `Promise.all` or `asyncio.gather`.
  - **Cross-File Code Duplication**: Warns when AI duplicates utility functions instead of reusing existing imports.
- **Human Review Focus Brief (`--review`)**:
  ```bash
  python parry.py check src/ --review
  ```
  Partitions findings into **Instant 1-Click Auto-Fixes** and an **Architectural Triage Brief** for human reviewers, cutting PR review fatigue.

---

### 4. 🌐 Team Incident Webhooks & Web3 / Smart Contract Safety
- **SSRF-Protected Incident Alerts**: Real-time notifications dispatched to **Slack, Discord, and PagerDuty** whenever high-severity AI vulnerabilities are committed:
  ```bash
  python parry.py check src/ --webhook-url https://hooks.slack.com/services/... --team-enforce
  ```
- **Specialized Web3 & Crypto Threat Suite**:
  ```bash
  python parry.py check contracts/ --web3-audit
  ```
  Specialized detection for Solana Anchor missing signer checks, EVM flash loan oracle manipulation, arbitrary `delegatecall` vulnerabilities, signature replay missing nonces, and slopsquatted crypto packages (`@solana-web3/sdk`, `solana-agent-kit-v2`).
- **Comprehensive Vertical Guides**:
  - [Solo Developers Guide](https://parry.scopeledger.net/guide/solo-devs): Setup for Cursor, Claude Code, and BYOK workflows.
  - [Web3 & High-Stakes Agencies Guide](https://parry.scopeledger.net/guide/web3-agencies): Protocol verification, CI gates, and smart contract compliance.

---

## 💻 CLI Commands Reference

```bash
# --- BENCHMARKING & EVALUATION ---
python parry.py bench                     # Run 100-case Evil AI Benchmark
python parry.py bench --leaderboard       # Display 7-model comparative leaderboard
python parry.py bench --format markdown   # Output leaderboard as Markdown table

# --- CODE SCANNING & DEFLECTION ---
python parry.py check path/to/code        # Scan files or directories
python parry.py check --staged            # Scan only git staged files (< 15ms)
python parry.py check --diff-base origin/main # Scan only files changed in PR branch
python parry.py check --review            # Output Human Review Focus Brief
python parry.py check --web3-audit        # Run Web3 protocol security audit

# --- REPAIR & AUTO-FIX ---
python parry.py fix path/to/code          # Automatically repair deterministic defects in-place
python parry.py check path/to/code --fix  # Preview LLM prompt patches and diffs

# --- BASELINES & SILENCING LEGACY DEBT ---
python parry.py init --baseline .         # Generate .parry-baseline.json to mute legacy debt

# --- IDE HOOKS & MCP ---
python parry.py install-hooks --ide all   # Configure Cursor, Claude, Windsurf, Gemini, Codex
python parry.py install-hooks --ide claude --instructions
python parry.py post-edit <file>          # Real-time PostToolUse file check (< 20ms)
python parry.py mcp                       # Start stdio MCP JSON-RPC 2.0 server

# --- TEAM WEBHOOKS & CI INTEGRATION ---
python parry.py check --webhook-url <url> --team-enforce # Notify Slack/Discord on PR bugs
python parry.py check --format sarif --output parry.sarif # Export SARIF 2.1.0 for GitHub Security
```

---

## 🔌 Multi-AI BYOK Stage 3 Diff-Critic (`--provider`)

Parry works completely offline without API keys. If you want deep semantic critique using your own model, supply your API key with zero cloud proxying:

```bash
# Google Gemini (GEMINI_API_KEY)
python parry.py check src/ --provider gemini

# Anthropic Claude (ANTHROPIC_API_KEY)
python parry.py check src/ --provider claude

# OpenAI / Codex (OPENAI_API_KEY)
python parry.py check src/ --provider codex

# 100% Local Ollama (OLLAMA_HOST)
python parry.py check src/ --provider ollama
```

---

## 📄 License, Open-Source Core & Parry Pro

- **Open-Source Core (MIT):** Core AST rules, OWASP LLM01:2025 prompt-injection & tool-call defense, GitHub Action starter, IDE hooks, local stdio MCP server, and Top-100 Evil AI Benchmark are released under the [MIT License](LICENSE).
- **Parry Pro Solo (`$29` one-time / `$5/mo`) & Team CI (`$19/mo`, 5 seats):** Unlocks all private security packs (Supabase/Postgres RLS, Stage 13 Fail-Closed Payments, AWS/Terraform IAM, CI/CD Supply Chain, Docker/K8s Breakout Shield, Crypto/SSRF), `--staged` Git hooks, JSON/SARIF exports, warning baselines, and `parry exec` credential sandboxing via [parry.scopeledger.net/#pricing](https://parry.scopeledger.net/#pricing).
- **24-Hour AI Code & Agent Lockdown (`$350` flat):** Done-for-you repo audit, ready-to-merge fix PRs, and CI/MCP guardrails via [parry.scopeledger.net/#lockdown](https://parry.scopeledger.net/#lockdown). Powered by [ScopeLedger](https://parry.scopeledger.net).
