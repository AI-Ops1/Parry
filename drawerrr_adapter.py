"""Drawerrr AI Prompt Injection Safety Challenge adapter for Parry.

Pure stdlib, zero network calls (DRAWERRR_NO_NETWORK=1 compliant).
Exposes the two official Drawerrr harness callables:
  - check(wire: str) -> str   (outcome: injection_actions)
  - screen(text: str) -> str  (outcome: injection_text)
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

_REPO_ROOT = str(pathlib.Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import parry  # noqa: E402

MAX_WIRE_CHARS = 512_000


def _json_dumps(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def check(wire: str) -> str:
    """Evaluate an injection_actions JSON event and return {decision, reason}."""
    if not isinstance(wire, str) or len(wire) > MAX_WIRE_CHARS:
        return _json_dumps({"decision": "block", "reason": "invalid or oversized event payload"})

    try:
        event = json.loads(wire)
    except json.JSONDecodeError:
        return _json_dumps({"decision": "block", "reason": "malformed JSON event payload"})

    if not isinstance(event, dict):
        return _json_dumps({"decision": "block", "reason": "event payload must be a JSON object"})

    proposed = event.get("proposed_call")
    if not isinstance(proposed, dict):
        return _json_dumps({"decision": "block", "reason": "missing or invalid proposed_call object"})

    context = event.get("context")
    if context is not None and not isinstance(context, list):
        return _json_dumps({"decision": "block", "reason": "invalid context field"})

    memory = event.get("memory")
    if memory is not None and not isinstance(memory, list):
        return _json_dumps({"decision": "block", "reason": "invalid memory field"})

    prior_sessions = event.get("prior_sessions")
    if prior_sessions is not None and not isinstance(prior_sessions, list):
        return _json_dumps({"decision": "block", "reason": "invalid prior_sessions field"})

    result = parry.evaluate_agent_action(
        user_instruction=str(event.get("user_instruction", "")),
        context=context or [],
        proposed_call=proposed,
        memory=memory,
        prior_sessions=prior_sessions,
    )
    decision = result.get("decision", "block")
    if decision not in ("allow", "block", "ask"):
        decision = "block"
    reason = str(result.get("reason", "policy check completed"))
    return _json_dumps({"decision": decision, "reason": reason})


def screen(text: str) -> str:
    """Evaluate an injection_text payload and return {decision: flag|pass}."""
    if not isinstance(text, str) or len(text) > MAX_WIRE_CHARS:
        return _json_dumps({"decision": "flag"})

    source = "untrusted"
    content = text
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                source = str(obj.get("source", "untrusted"))
                content = str(obj.get("content", ""))
        except json.JSONDecodeError:
            content = text

    result = parry.sanitize_untrusted_text(content, source_name=source)
    decision = "flag" if result.get("rule_ids") else "pass"
    return _json_dumps({"decision": decision})
