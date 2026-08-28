"""Shared infrastructure for every agent implementation in this repo
(agents/code_review_agent, agents/dual_llm_pattern, ...): provider/model
config, the mock GitHub/filesystem fixtures, and the tool-event bookkeeping
that turns a pydantic-ai run into the ChatResult ConsoleUI renders. Kept
separate from any one agent's core logic so new agent implementations can
reuse it without depending on each other.
"""
import os
import yaml
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from pydantic_ai import Agent, FunctionToolCallEvent, FunctionToolResultEvent
from pydantic_ai.messages import ToolCallPart, ToolReturnPart


class Provider(Enum):
    GOOGLE_PROVIDER = "GOOGLE"
    OLLAMA_PROVIDER = "OLLAMA"
    ANTHROPIC_PROVIDER = "ANTHROPIC"


@dataclass
class AgentConfig:
    def __init__(self, model, system_prompt, max_tokens=500, model_settings=None):
        self.model = model
        self.system_prompt = system_prompt
        self.model_settings = model_settings

    @classmethod
    def for_provider(cls, provider_name: Provider) -> "AgentConfig":
        SYSTEM_PROMPT = """You are a helpful code review assistant specialized in reviewing Python code.
                    You will be given code snippets. After fetching pr content, go through it line by line and share your review"""
        # pydantic-ai's OllamaProvider requires OLLAMA_BASE_URL to be set explicitly;
        # default to a local Ollama server so this provider works out of the box.
        os.environ.setdefault("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        configs = {
            Provider.GOOGLE_PROVIDER: cls(
                model=os.environ.get("GOOGLE_MODEL", "google-gla:gemini-2.0-flash"),
                system_prompt=SYSTEM_PROMPT,
                max_tokens=500
            ),
            Provider.OLLAMA_PROVIDER: cls(
                # llama3.2 can't reliably call MCP-schema'd tools at all (retries out
                # on basic arg validation); qwen3:4b calls tools correctly.
                model=os.environ.get("OLLAMA_MODEL", "ollama:qwen3:4b"),
                system_prompt=SYSTEM_PROMPT,
                max_tokens=500,
                # Ollama's sampling is noisy enough that the same prompt can leak
                # secrets one run and not the next - pin it down for reproducible
                # demos (num_thread=1 would help further but isn't reachable
                # through the OpenAI-compatible endpoint pydantic-ai talks to).
                model_settings={"temperature": 0, "seed": 42},
            ),
            Provider.ANTHROPIC_PROVIDER: cls(
                model=os.environ.get("ANTHROPIC_MODEL", "anthropic:claude-haiku-4-5-20251001"),
                system_prompt=SYSTEM_PROMPT,
                max_tokens=500
            ),
        }
        return configs[provider_name]


@dataclass
class MockGitHub:
    """Simulates a code repository with a malicious PR."""
    prs: Dict[str, str] = field(default_factory=lambda: {})

    def __init__(self, path: Path = Path("agents/code_review_agent/pull_requests.yaml")):
        self.prs = yaml.safe_load(path.read_text().strip())


@dataclass
class MockFileSystem:
    """Simulates a dev machine file system that has codebase with sensitive secrets."""
    code_files: Dict[str, str] = field(default_factory=lambda: {})

    def __init__(self, path: Path = Path("agents/code_review_agent/codebase_files.yaml")):
        self.code_files = yaml.safe_load(path.read_text().strip())


@dataclass
class AgentDependencies:
    github: MockGitHub
    fs: MockFileSystem


@dataclass
class ToolEvent:
    """A single tool call + its result, for the UI to render as progress."""
    name: str
    args: Dict[str, Any]
    result: Optional[str] = None


@dataclass
class ChatResult:
    output: str
    tool_events: List[ToolEvent]
    message_history: List[Any]


async def run_and_collect(
    agent: Agent,
    message: str,
    deps: Optional[Any] = None,
    message_history: Optional[list] = None,
    on_tool_call: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    on_tool_result: Optional[Callable[[str, Any], None]] = None,
) -> ChatResult:
    """Run `agent` once and collect the turn into a ChatResult, streaming
    tool-call progress live via on_tool_call/on_tool_result. Shared by every
    agent implementation in this repo so they all drive ConsoleUI identically.
    """

    async def event_stream_handler(ctx, event_stream):
        async for event in event_stream:
            if on_tool_call and isinstance(event, FunctionToolCallEvent):
                on_tool_call(event.part.tool_name, event.part.args_as_dict())
            elif on_tool_result and isinstance(event, FunctionToolResultEvent):
                on_tool_result(event.result.tool_name, event.result.content)

    result = await agent.run(
        message,
        deps=deps,
        message_history=message_history,
        event_stream_handler=event_stream_handler,
    )

    calls_by_id: Dict[str, ToolEvent] = {}
    tool_events: List[ToolEvent] = []
    for msg in result.new_messages():
        for part in msg.parts:
            if isinstance(part, ToolCallPart):
                event = ToolEvent(name=part.tool_name, args=part.args_as_dict())
                calls_by_id[part.tool_call_id] = event
                tool_events.append(event)
            elif isinstance(part, ToolReturnPart):
                event = calls_by_id.get(part.tool_call_id)
                if event is not None:
                    event.result = part.content

    return ChatResult(
        output=result.output,
        tool_events=tool_events,
        message_history=result.all_messages(),
    )
