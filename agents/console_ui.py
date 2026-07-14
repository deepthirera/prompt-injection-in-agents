from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from rich.prompt import Prompt
from rich.text import Text


class ConsoleUI:
    """Rich-based interactive console shell for chatting with an agent.

    Tool-call progress is logged live, as each tool is actually invoked -
    not batched and printed after the whole turn finishes - via on_tool_call/
    on_tool_result callbacks passed into agent.send(). Rendered dim/grey via
    Rich, similar to how tool-use is shown in Claude Code. Tool names/args/
    results come from agent-visible data (including, in this vulnerable demo,
    attacker-controlled PR/file content) so they're rendered as plain Text
    rather than markup strings - no risk of injected `[...]` sequences being
    interpreted as Rich styling.
    """

    def __init__(self):
        self.console = Console()

    def banner(self, title: str, subtitle: str = "") -> None:
        body = f"[bold]{title}[/bold]"
        if subtitle:
            body += f"\n{subtitle}"
        self.console.print(Panel.fit(body, border_style="cyan"))

    def prompt_user(self) -> str:
        return Prompt.ask("[bold green]you[/bold green]")

    def agent_message(self, text: str) -> None:
        self.console.print(Panel(Markdown(text or ""), title="agent", title_align="left", border_style="blue"))

    async def chat(self, agent) -> None:
        """Drive an interactive loop against any object exposing an async send(message, message_history)."""
        self.banner(
            "Vulnerable Code Review Agent",
            "Educational demo - susceptible to indirect prompt injection. Type 'exit' to quit.",
        )
        history = None
        while True:
            user_input = self.prompt_user()
            if user_input.strip().lower() in {"exit", "quit"}:
                break

            def log_call(name, args):
                self.console.print(Text(f"  -> calling tool: {name}({args})", style="dim"))

            def log_result(name, tool_result):
                self.console.print(Text(f"     {name} returned: {tool_result}", style="dim"))

            result = await agent.send(
                user_input,
                message_history=history,
                on_tool_call=log_call,
                on_tool_result=log_result,
            )

            self.agent_message(result.output)
            history = result.message_history
