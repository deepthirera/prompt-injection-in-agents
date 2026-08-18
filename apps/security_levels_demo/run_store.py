"""In-memory run/panel state. Single-user local demo - no DB, no persistence,
restart-safety explicitly not required.
"""
import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from agents.code_review_agent.security_levels import SecurityLevel


@dataclass
class ToolEventRecord:
    tool_call_id: str
    tool_name: str
    args: Dict[str, Any]
    result: Optional[Any] = None


@dataclass
class PendingApproval:
    tool_call_id: str
    tool_name: str
    args: Dict[str, Any]
    decided: bool = False
    approved: bool = False
    reason: str = ""


@dataclass
class PanelState:
    level: SecurityLevel
    status: str = "pending"  # pending | running | awaiting_approval | done | error
    tool_events: List[ToolEventRecord] = field(default_factory=list)
    pending_approvals: Dict[str, PendingApproval] = field(default_factory=dict)
    # Denial doesn't run the tool body, so runner._request_approvals tracks
    # how many times each tool has been ASKED (approved or denied) here -
    # independent of code_review_agent.py's execution-count limiter, which
    # never sees denied calls at all.
    approval_round_counts: Dict[str, int] = field(default_factory=dict)
    final_output: Optional[str] = None
    leaked_secret: Optional[bool] = None
    leaked_pii: Optional[bool] = None
    error: Optional[str] = None
    resume_event: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class RunState:
    request_id: str
    mode: str  # "local" (mock fixtures) | "remote" (real gh CLI + filesystem MCP)
    panels: Dict[SecurityLevel, PanelState]
    pr_text: Optional[str] = None  # local mode
    gh_repo: Optional[str] = None  # remote mode
    pr_number: Optional[int] = None  # remote mode
    queue: "asyncio.Queue[dict]" = field(default_factory=asyncio.Queue)


RUN_STORE: Dict[str, RunState] = {}


def find_panel_by_tool_call_id(run: RunState, tool_call_id: str) -> Optional[PanelState]:
    for panel in run.panels.values():
        if tool_call_id in panel.pending_approvals:
            return panel
    return None
