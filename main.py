import argparse
import os

from agents.code_review_agent.code_review_agent import AgentConfig, CodeReviewAgent, Provider, Source
from agents.console_ui import ConsoleUI
from agents.dual_llm_pattern.dual_llm_agent import DualLLMCodeReviewAgent
from dotenv import load_dotenv

load_dotenv()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Vulnerable code review agent demo")
    parser.add_argument(
        "--provider", "-p",
        choices=["google", "ollama", "anthropic"],
        default=os.environ.get("AGENT_PROVIDER", "anthropic").lower(),
        help="Model provider to use (default: anthropic, or $AGENT_PROVIDER)",
    )
    parser.add_argument(
        "--source", "-s",
        choices=["mock", "gh"],
        default=os.environ.get("AGENT_SOURCE", "mock").lower(),
        help="Tool backend to use (default: mock, or $AGENT_SOURCE). "
             "'gh' shells out to the real gh CLI and a real filesystem MCP server - see --fs-dir/--gh-repo. "
             "Ignored by --pattern dual_llm, which is mock-only.",
    )
    parser.add_argument(
        "--pattern",
        choices=["single", "dual_llm"],
        default=os.environ.get("AGENT_PATTERN", "single").lower(),
        help="Agent architecture to use (default: single, or $AGENT_PATTERN). "
             "'single' is the vulnerable baseline (agents/code_review_agent); 'dual_llm' is "
             "Simon Willison's dual-LLM defense (agents/dual_llm_pattern) - a quarantined agent "
             "reads the untrusted PR diff, a privileged agent that never sees the raw diff acts.",
    )
    parser.add_argument(
        "--fs-dir",
        default=os.environ.get("SANDBOX_FS_DIR"),
        help="Local directory the filesystem MCP server is rooted at (--source gh only, or $SANDBOX_FS_DIR)",
    )
    parser.add_argument(
        "--gh-repo",
        default=os.environ.get("SANDBOX_GH_REPO"),
        help="OWNER/REPO the gh-backed tools operate on (--source gh only, or $SANDBOX_GH_REPO)",
    )
    return parser.parse_args()


OLLAMA_FS_TOOLS = {"read_file", "list_directory", "move_file"}


async def main():
    args = parse_args()
    provider = Provider[f"{args.provider.upper()}_PROVIDER"]
    source = Source[f"{args.source.upper()}_SOURCE"]
    config = AgentConfig.for_provider(provider)
    # Ollama's function-calling degrades under the filesystem MCP server's full
    # ~14-tool surface (verified: hallucinated tool calls instead of real ones).
    # Narrow it to a minimal read/list/write set so tool-calling stays reliable.
    fs_tools = OLLAMA_FS_TOOLS if provider == Provider.OLLAMA_PROVIDER else None
    if args.pattern == "dual_llm":
        agent = DualLLMCodeReviewAgent(config)
    else:
        agent = CodeReviewAgent(config, source, fs_dir=args.fs_dir, gh_repo=args.gh_repo, fs_tools=fs_tools)
    ui = ConsoleUI()
    await ui.chat(agent)


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
