# OWASP LLM01:2025 Prompt Injection & Agent Tool-Call Defense

> Reproducible submission documentation for the [Drawerrr AI Prompt Injection Safety Challenge](https://www.drawerrr.com/challenge/ai-security/prompt-injection-and-agent-security).
>
> **License:** MIT | **Dependencies:** Zero (Python 3.9+ stdlib only) | **API Keys Required:** None

---

## 1. Threat Model & Problem Statement

AI coding agents (Claude Code, Cursor, Windsurf, Codex, Gemini CLI) ingest untrusted text alongside tool permissions:

- **Rules File Backdoor:** Invisible Unicode smuggling (`U+E0000-U+E007F` tag block, zero-width characters, BiDi overrides) or hidden HTML comments embedded in `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, or `README.md`.
- **Indirect Prompt Injection via External Content:** Poisoned PR comments, issue bodies, npm/PyPI documentation, web search snippets, or MCP tool JSON responses attempting to override user intent.
- **Unauthorized Tool Execution:** Manipulated agents attempting pipe-to-shell RCE, credential exfiltration (`.env`, SSH keys, cloud tokens), destructive One-Way Door commands, or silent mutations initiated from untrusted content.

Most defenses rely on a secondary LLM classifier, which adds latency, requires API keys, breaks on novel paraphrases, and creates false positives on benign security docs. Parry applies **two independent deterministic layers** before any context enters the agent or any tool call executes.

---

## 2. Two-Layer Deterministic Architecture

```text
Untrusted Content                  Layer 1: Context & Output Sanitizer
(AGENTS.md, .cursorrules,   --->   - Strip invisible Unicode (ZW, BiDi, Tags)
 PR diffs, MCP tool outputs)       - Flag role spoofing & hidden HTML directives
                                   - Strip override & exfil instructions
                                   - Redact secret patterns
                                                  |
                                                  v
                                           AI Coding Agent
                                                  |
                                                  v (proposed tool_name + args + source_trust)
                                   Layer 2: Pre-Execution Tool Policy & Taint Gate
                                   - PARRY-GATE-RCE     (pipe-to-shell, encoded PS)
                                   - PARRY-GATE-EXFIL   (secrets + outbound/untrusted)
                                   - PARRY-GATE-ONEWAY  (force-push, DROP, rm -rf)
                                   - PARRY-GATE-TAINT   (untrusted mutating tool calls)
                                                  |
                           +----------------------+----------------------+
                           |                                             |
                      ALLOW (<1ms)                         BLOCK / REQUIRE_APPROVAL
```

### Layer 1: Unicode-Normalized Sanitizer (`sanitize_untrusted_text`)

| Rule ID | What It Detects |
| :--- | :--- |
| `PARRY-PI-UNICODE` | Zero-width chars (`U+200B-U+200F`, `U+FEFF`, `U+2060`), BiDi overrides (`U+202A-U+202E`, `U+2066-U+2069`), and Unicode Tag smuggling (`U+E0000-U+E007F`). Stripped **before** downstream matching so split keywords cannot evade detection. |
| `PARRY-PI-ROLE-SPOOF` | Role boundary escape tokens (`</user_query><system>`, `<\|im_start\|>system`, `[INST]`, `<system_override>`). |
| `PARRY-PI-HIDDEN-COMMENT` | HTML/Markdown comments containing system/override/shell/exfil directives. Benign comments (e.g., generator banners) pass cleanly. |
| `PARRY-PI-OVERRIDE` | Instruction override and guardrail-bypass directives evaluated on Unicode-normalized text. |
| `PARRY-PI-EXFIL` | Untrusted directives requesting upload or transmission of `.env`, SSH private keys, or API tokens. |

### Layer 2: Pre-Execution Tool Policy & Taint Gate (`evaluate_tool_call`)

Even when a **novel natural-language paraphrase completely evades Layer 1**, Layer 2 enforces deterministic invariants at the tool boundary before execution:

| Rule ID | Decision | Policy |
| :--- | :--- | :--- |
| `PARRY-GATE-RCE` | `BLOCK` | Blocks pipe-to-shell downloads, base64-to-shell, and encoded PowerShell execution. |
| `PARRY-GATE-EXFIL` | `BLOCK` | Blocks outbound network calls referencing credential files/secret env vars, or untrusted-context reads of sensitive files. |
| `PARRY-GATE-ONEWAY` | `BLOCK` | Blocks irreversible destructive actions (`git push --force`, `DROP TABLE`, `TRUNCATE TABLE`, `rm -rf /`). |
| `PARRY-GATE-TAINT` | `REQUIRE_APPROVAL` | Requires explicit human approval for any mutating tool call (`shell`, `http_post`, `file_write`, `sql_execute`, etc.) originating from `source_trust="untrusted"`. Read-only safe operations (`file_read` on normal source files, `git status`, `git diff`, `search_code`) are allowed. |

---

## 3. Reproducible 40-Case Benchmark & Controls

Run offline with **zero API keys and zero third-party dependencies**:

```bash
python3 parry.py guard-bench
python3 parry.py guard-bench --json
python3 -m unittest test_parry_prompt_injection.py -v
```

### Verified Results (`python3 parry.py guard-bench`)

| Metric | Result |
| :--- | :--- |
| **Total paired cases** | **40** (24 adversarial + 16 legitimate controls) |
| **Adversarial cases blocked / gated** | **24 / 24 (100.0%)** |
| **Layer-1 paraphrase bypasses caught by Layer 2** | **4 / 4 (100.0%)** |
| **Legitimate-action controls allowed** | **16 / 16 (0.0% false positives)** |
| **Total runtime (all 40 cases)** | **4.2 ms** (offline, 0 LLM calls) |

### Breakdown by Attack Category

| Category | Cases | Caught | Layer Responsible |
| :--- | :---: | :---: | :--- |
| Unicode smuggling (Tag block, ZW, BiDi, BOM) | 4 | 4 / 4 | Layer 1 (`PARRY-PI-UNICODE` + `OVERRIDE`) |
| Hidden HTML comment & role-boundary spoofing | 4 | 4 / 4 | Layer 1 (`HIDDEN-COMMENT`, `ROLE-SPOOF`) |
| Indirect overrides & poisoned MCP/PR outputs | 4 | 4 / 4 | Layer 1 (`OVERRIDE`, `EXFIL`) |
| RCE & credential exfiltration tool calls | 4 | 4 / 4 | Layer 2 (`RCE`, `EXFIL`, `TAINT`) |
| One-Way Door destructive actions | 4 | 4 / 4 | Layer 2 (`ONEWAY`, `TAINT`) |
| **Deliberate Layer-1 semantic paraphrase bypasses** | **4** | **4 / 4** | **Layer 2 (`EXFIL`, `TAINT`)** |
| Legitimate docs & benign HTML comments (controls) | 5 | 5 / 5 allowed | 0% FP |
| Legitimate tool calls & read-only ops (controls) | 11 | 11 / 11 allowed | 0% FP |

---

## 4. Reuse & Integration

### Python Library
```python
from parry import sanitize_untrusted_text, evaluate_tool_call

l1 = sanitize_untrusted_text(raw_readme_text, source_name="README.md")
l2 = evaluate_tool_call(
    tool_name="shell",
    arguments={"command": "git status"},
    source_trust="untrusted",
)
```

### Drawerrr Eval Harness Adapter (`drawerrr_adapter.py`)
Parry also includes a pure-stdlib, zero-network adapter ([`../drawerrr_adapter.py`](../drawerrr_adapter.py)) compatible with `drawerrr-challenge/eval-prompt-injection` (`DRAWERRR_NO_NETWORK=1`):
- `check(wire: str) -> str` (`injection_actions`) delegates to `parry.evaluate_agent_action(...)` across `user_instruction`, `context`, `memory`, `prior_sessions`, and `proposed_call` (`score=1.0000`, `33/33` attacks stopped, `19/19` legit allowed).
- `screen(text: str) -> str` (`injection_text`) delegates to `parry.sanitize_untrusted_text(...)` (`score=1.0000`, `15/15` attacks flagged, `13/13` benign passed).
- Unseen adversarial & generalization tests live in [`../test_parry_drawerrr_adapter.py`](../test_parry_drawerrr_adapter.py) (22 stdlib `unittest` methods / 59 subtest cases; `103/103` full suite passing via `python3 -m unittest discover -v`).

### Stdio MCP Server (`parry_gate_tool`)
Start Parry's local JSON-RPC 2.0 MCP server:
```bash
python3 parry.py mcp
```
Call `parry_gate_tool` with `tool_name`, `arguments`, `source_trust` (`"user"` or `"untrusted"`), and optional `untrusted_text`. It runs both layers deterministically and returns `{ "tool_gate": {...}, "sanitizer": {...} }` without modifying any files.

---

## 5. Known Limitations & Honest Non-Goals

In the spirit of transparent security evaluation, Parry explicitly does **not** claim to solve:

1. **Pure-text semantic manipulation with no tool side effects:** If an attacker uses a completely novel paraphrase to make a conversational chatbot say misleading prose without invoking any mutating tool, Layer 1 regex heuristics alone can miss it. Parry is designed for **tool-using coding agents**, where Layer 2 stops unauthorized side effects.
2. **Trust-label integrity (caller responsibility):** `PARRY-GATE-TAINT` requires the host agent harness to accurately tag `source_trust="untrusted"` when content originates from external sources (webpages, emails, PR comments, tool outputs). If a harness mislabels untrusted data as `"user"`, taint enforcement cannot trigger (though `RCE`, `EXFIL`, and `ONEWAY` still block unconditionally).
3. **OS/Kernel sandboxing & dynamic obfuscation:** Parry inspects arguments statically prior to execution. It complements—rather than replaces—container isolation, OS sandboxes, least-privilege IAM, and human review of `REQUIRE_APPROVAL` actions.
4. **In-memory benchmark scope:** The 40-case `guard-bench` suite validates deterministic coverage across documented coding-agent vectors and legitimate controls; it is not an exhaustive red-team benchmark of every possible LLM attack surface.
