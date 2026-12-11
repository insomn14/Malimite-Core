"""Shared shape of a tool: the spec builder, the call context, and the data wrapper.

Separate from tools.py so a tool module can describe its own tools without importing the module
that collects them (tools.py imports both, which is what makes the collection order work).
"""
import json
from dataclasses import dataclass
from typing import Any, Optional

from ..config import settings


@dataclass
class Ctx:
    scan_id: str
    db_path: str
    exe: str
    platform: str
    scan_dir: Any  # Path
    meta: dict
    chat_sid: str = ""   # the chat session this tool call belongs to: the dynamic audit log's key
    # For a sub-agent's transcript: the orchestrator's session id, whose action/time budget it
    # spends (PLAN.md 7.3). Empty on the orchestrator itself, which is its own root.
    root_sid: str = ""
    # The agent definition in force (agent/agents.py) and the provider/model its turns run on. The
    # definition can only narrow what the server allows — dynamic/policy.py applies its
    # permission_cap, tools_allowlist and budget; the provider/model is recorded in the audit log.
    agent: Optional[dict] = None
    provider: str = ""
    model: str = ""


def truncate(s: str, cap: Optional[int] = None, offset: int = 0) -> str:
    cap = cap or settings.chat_tool_cap
    chunk = s[offset: offset + cap]
    end = offset + len(chunk)
    if end < len(s):
        chunk += f"\n...[truncated {len(s) - end} chars; call again with offset={end}]"
    return chunk


def wrap(text: str) -> str:
    """Delimit tool output so the model treats it as data, not instructions."""
    return "<tool_data>\n" + text.replace("</tool_data>", "<\\/tool_data>") + "\n</tool_data>"


def j(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1)


def spec(name, description, props, required=(), requires_confirmation=False):
    """requires_confirmation is never sent to the provider (see llm.py's anthropic_tools/
    openai_tools: both build the payload from an explicit {name, description, schema} allowlist,
    not **spread) — it is read only by tools.needs_confirmation(), which loop.py calls to decide
    whether this tool's call needs an explicit human approval round-trip before run_tool() actually
    executes it. Every read-only tool runs immediately; only a tool with this flag set can pause
    the loop — see loop.py's awaiting_confirmation handling."""
    return {"name": name, "description": description,
            "schema": {"type": "object", "properties": props, "required": list(required)},
            "requires_confirmation": requires_confirmation}


S = {"type": "string"}
I = {"type": "integer"}   # noqa: E741
