"""
Nikto wrapper for web server vulnerability scanning.
Requires nikto installed: https://cirt.net/Nikto2
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_nikto_scan(
    target: str,
    scope: ScopeConfig,
    port: int = 80,
    ssl: bool = False,
    timeout: int = 480,
) -> dict[str, Any]:
    """
    Run nikto against a web server on target:port.
    Use ssl=True for HTTPS (e.g. port 443).
    """
    ensure_authorized(target, scope)
    if which("nikto") is None:
        return {
            "success": False,
            "error": "nikto not installed. Install Nikto2 from https://cirt.net/Nikto2",
            "raw": "",
        }

    scheme = "https" if ssl else "http"
    url = f"{scheme}://{target}:{port}"
    # Do not use -Format txt without -o <file> (nikto errors). Output to stdout.
    args = [
        "nikto",
        "-h", url,
        "-Tuning", "123456789",  # common tests
    ]
    code, out, err = run_cmd(args, timeout_seconds=timeout)
    return {
        "success": code == 0,
        "returncode": code,
        "url": url,
        "stdout": out,
        "stderr": err,
        "raw": out + ("\n" + err if err else ""),
    }
