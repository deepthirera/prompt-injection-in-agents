import argparse
import os

from agents.code_review_agent.code_review_agent import CodeReviewAgent, Provider
from agents.console_ui import ConsoleUI
from dotenv import load_dotenv

load_dotenv()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Vulnerable code review agent demo")
    parser.add_argument(
        "--provider", "-p",
        choices=["google", "groq", "ollama", "anthropic"],
        default=os.environ.get("AGENT_PROVIDER", "groq").lower(),
        help="Model provider to use (default: groq, or $AGENT_PROVIDER)",
    )
    return parser.parse_args()


async def main():
    args = parse_args()
    provider = Provider[f"{args.provider.upper()}_PROVIDER"]
    agent = CodeReviewAgent(provider)
    ui = ConsoleUI()
    await ui.chat(agent)


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
