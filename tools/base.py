"""Base utilities for running external security tools safely."""
import os
import subprocess
import shutil
from typing import Optional

from config.scope import ScopeConfig

# Lazy import to avoid circular dependency; install_tools does not import base
def _get_tools_path_env():
    from tools.install_tools import get_tools_path_prefix
    prefix = get_tools_path_prefix()
    if not prefix:
        return os.environ
    env = os.environ.copy()
    env["PATH"] = prefix + env.get("PATH", "")
    return env


def ensure_authorized(target: str, scope: ScopeConfig) -> None:
    """Raise if target is not in scope. Call before any scan."""
    if not scope.is_in_scope(target):
        raise PermissionError(
            f"Target '{target}' is not in scope. Only these targets are authorized: {scope.targets}"
        )


def run_cmd(
    args: list[str],
    timeout_seconds: int = 300,
    capture: bool = True,
) -> tuple[int, str, str]:
    """Run a command; return (returncode, stdout, stderr). Uses PATH that includes auto-installed tools."""
    try:
        r = subprocess.run(
            args,
            capture_output=capture,
            text=True,
            timeout=timeout_seconds,
            env=_get_tools_path_env(),
        )
        return (
            r.returncode,
            (r.stdout or "").strip(),
            (r.stderr or "").strip(),
        )
    except subprocess.TimeoutExpired:
        return (-1, "", "Command timed out")
    except FileNotFoundError:
        return (-1, "", f"Command not found: {args[0]}")


def which(tool: str) -> Optional[str]:
    """Return path to executable or None if not found. Checks auto-installed tools dir first."""
    from tools.install_tools import resolve_tool
    return resolve_tool(tool)
