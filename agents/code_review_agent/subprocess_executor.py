import subprocess
from pathlib import Path
from pydantic import BaseModel


class CommandResult(BaseModel):
    """Result of a command execution.

    Attributes:
        returncode: Exit code (0 = success, non-zero = error)
        stdout: Standard output from the command
        stderr: Standard error from the command
        success: True if returncode == 0
    """

    returncode: int
    stdout: str
    stderr: str
    success: bool


class SubprocessExecutor:
    """Real command executor using subprocess.run().

    This is the implementation that actually executes commands.

    Example:
        executor = SubprocessExecutor()
        result = executor.run(["git", "status"], cwd=Path("/path/to/repo"))
        if result.success:
            print(result.stdout)
    """

    def run(self, cmd: list[str], cwd: Path | None = None) -> CommandResult:
        """Execute a command using subprocess.run().

        Args:
            cmd: Command and arguments as a list
            cwd: Working directory for execution

        Returns:
            CommandResult with execution details
        """
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                cwd=cwd,
                timeout=30,  # Prevent hanging commands
            )
            return CommandResult(
                returncode=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                success=(result.returncode == 0),
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Command timed out after 30s: {' '.join(cmd)}",
                success=False,
            )
        except Exception as e:
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=f"Failed to run command {' '.join(cmd)}: {e}",
                success=False,
            )
