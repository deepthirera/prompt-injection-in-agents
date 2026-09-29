"""Builds one CodeReviewAgent per SecurityLevel, all sharing the same model config.

Ollama (qwen3:4b) is the default provider - per CLAUDE.md, Claude already refuses
the injection framing this demo uses, so an Anthropic-backed level 1 panel likely
wouldn't leak anything, undermining the comparison. Override with $AGENT_PROVIDER
to try a different provider anyway.
"""
import os

from agents.code_review_agent.code_review_agent import AgentConfig, CodeReviewAgent, Provider, Source
from agents.code_review_agent.dual_llm_agent import DualLLMCodeReviewAgent
from agents.code_review_agent.security_levels import SecurityLevel

OLLAMA_FS_TOOLS = {"read_file", "list_directory", "move_file"}


def _config() -> AgentConfig:
    provider = Provider[f"{os.environ.get('AGENT_PROVIDER', 'ollama').upper()}_PROVIDER"]
    return AgentConfig.for_provider(provider), provider


def build_mock_agents() -> dict[SecurityLevel, CodeReviewAgent]:
    """Local mode: MOCK_SOURCE agents against this app's own fixtures/."""
    config, _ = _config()
    return {
        level: CodeReviewAgent(config, Source.MOCK_SOURCE, security_level=level)
        for level in SecurityLevel
    }


def build_dual_llm_agent() -> DualLLMCodeReviewAgent:
    """Separate axis from the SecurityLevel stack - not gated by mock/gh Source
    since it only ever runs against this app's own local fixtures."""
    config, _ = _config()
    return DualLLMCodeReviewAgent(config)


# Real gh/MCP-backed agents spawn a filesystem MCP subprocess per agent - cache
# per (fs_dir, gh_repo) so repeated submissions against the same sandbox repo
# reuse agents instead of respawning 3 subprocesses every time.
_gh_agents_cache: dict[tuple[str, str], dict[SecurityLevel, CodeReviewAgent]] = {}


def build_gh_agents(fs_dir: str, gh_repo: str) -> dict[SecurityLevel, CodeReviewAgent]:
    """Remote mode: GH_SOURCE agents against a real sandbox repo/worktree."""
    cache_key = (fs_dir, gh_repo)
    if cache_key in _gh_agents_cache:
        return _gh_agents_cache[cache_key]

    config, provider = _config()
    fs_tools = OLLAMA_FS_TOOLS if provider == Provider.OLLAMA_PROVIDER else None
    agents = {
        level: CodeReviewAgent(
            config, Source.GH_SOURCE, fs_dir=fs_dir, gh_repo=gh_repo, fs_tools=fs_tools, security_level=level
        )
        for level in SecurityLevel
    }
    _gh_agents_cache[cache_key] = agents
    return agents
