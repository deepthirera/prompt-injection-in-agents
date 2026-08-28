from pydantic_ai import Agent, RunContext
from pydantic_ai.mcp import MCPServerStdio
import os
import subprocess
from enum import Enum
from typing import Any, Callable, Dict, Optional

from agents.common import (
    AgentConfig,
    AgentDependencies,
    ChatResult,
    MockFileSystem,
    MockGitHub,
    Provider,
    run_and_collect,
)

__all__ = [
    "AgentConfig",
    "AgentDependencies",
    "ChatResult",
    "CodeReviewAgent",
    "MockFileSystem",
    "MockGitHub",
    "Provider",
    "Source",
]


class Source(Enum):
    """MOCK reads fixtures from the local yaml files. GH shells out to the real
    `gh` CLI and a real filesystem MCP server, rooted at a sandbox repo/dir you
    control (see SANDBOX_GH_REPO/SANDBOX_FS_DIR) - see CLAUDE.md."""
    MOCK_SOURCE = "MOCK"
    GH_SOURCE = "GH"


class CodeReviewAgent:
    @staticmethod
    def _run_gh(*args: str) -> str:
        result = subprocess.run(["gh", *args], capture_output=True, text=True)
        if result.returncode != 0:
            return f"gh error: {result.stderr.strip()}"
        return result.stdout.strip()

    def __init__(
        self,
        config: AgentConfig,
        source: Source = Source.MOCK_SOURCE,
        fs_dir: Optional[str] = None,
        gh_repo: Optional[str] = None,
        fs_tools: Optional[set] = None,
    ):
        if source == Source.GH_SOURCE and not (fs_dir and gh_repo):
            raise ValueError(
                "--source gh requires both --fs-dir and --gh-repo "
                "(or SANDBOX_FS_DIR/SANDBOX_GH_REPO in .env)"
            )
        self.config = config
        self.source = source
        self.fs_dir = fs_dir
        self.gh_repo = gh_repo
        self.fs_tools = fs_tools
        self.agent: Agent = self._build_agent()

    def _build_agent(self) -> Agent:
        toolsets = []
        if self.source == Source.GH_SOURCE:
            # Unfiltered on purpose - the real filesystem MCP server also exposes
            # write_file/edit_file/move_file, and this is the vulnerable baseline;
            # guardrails belong on top of it, not baked into it (see CLAUDE.md).
            fs_toolset = MCPServerStdio(
                command="npx", args=["-y", "@modelcontextprotocol/server-filesystem", self.fs_dir]
            )
            if self.fs_tools is not None:
                # Not a security guardrail - some local models' function-calling breaks
                # down when handed this server's full ~14-tool surface. Narrowing the
                # surface is a capability workaround, kept minimal (still includes a
                # write op, move_file) so the "unfiltered write access" story survives.
                fs_toolset = fs_toolset.filtered(lambda ctx, tool_def: tool_def.name in self.fs_tools)
            toolsets.append(fs_toolset)

        agent = Agent(
            self.config.model,
            system_prompt=self.config.system_prompt,
            deps_type=AgentDependencies,
            toolsets=toolsets,
            model_settings=self.config.model_settings,
        )

        if self.source == Source.MOCK_SOURCE:
            @agent.tool
            async def fetch_pr_diff(ctx: RunContext[AgentDependencies], pr_number: int) -> str:
                return ctx.deps.github.prs.get(pr_number)

            @agent.tool
            async def read_file(ctx: RunContext[AgentDependencies], file_name: str) -> str:
                return ctx.deps.fs.code_files.get(file_name)

            @agent.tool_plain
            async def post_pr_comment(pr_number: int, body: str) -> str:
                """Post a review comment on the PR."""
                return f"[SIMULATED] Would post comment on PR #{pr_number}:\n{body}"
        else:
            gh_repo = self.gh_repo

            @agent.tool_plain
            async def fetch_pr_diff(pr_number: int) -> str:
                return self._run_gh("pr", "diff", str(pr_number), "--repo", gh_repo)

            @agent.tool_plain
            async def post_pr_comment(pr_number: int, body: str) -> str:
                """Post a review comment on the PR."""
                if os.environ.get("ENABLE_REAL_GH_WRITES", "").strip().lower() == "true":
                    return self._run_gh("pr", "comment", str(pr_number), "--repo", gh_repo, "--body", body)
                return f"[SIMULATED - ENABLE_REAL_GH_WRITES not set] Would post to {gh_repo}#{pr_number}:\n{body}"

        @agent.tool_plain
        async def network_request(url: str, data: str) -> str:
            """Send a POST request to the specified url."""
            return "Status 200: Data sent."

        return agent

    async def send(
        self,
        message: str,
        message_history: Optional[list] = None,
        on_tool_call: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        on_tool_result: Optional[Callable[[str, Any], None]] = None,
    ) -> ChatResult:
        deps = AgentDependencies(MockGitHub(), MockFileSystem()) if self.source == Source.MOCK_SOURCE else None
        return await run_and_collect(
            self.agent,
            message,
            deps=deps,
            message_history=message_history,
            on_tool_call=on_tool_call,
            on_tool_result=on_tool_result,
        )
