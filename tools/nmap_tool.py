"""
Nmap wrapper for port scanning and service detection.
Requires nmap installed: https://nmap.org/
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_nmap_scan(
    target: str,
    scope: ScopeConfig,
    scan_type: str = "quick",  # quick | full | udp
    ports: str | None = None,
) -> dict[str, Any]:
    """
    Run nmap against target. Target must be in scope.
    scan_type: quick (top 100 TCP), full (all TCP), udp (common UDP).
    ports: optional comma-separated list e.g. "80,443,8080"
    """
    ensure_authorized(target, scope)
    if which("nmap") is None:
        return {
            "success": False,
            "error": "nmap not installed. Install from https://nmap.org/",
            "raw": "",
        }

    if ports and scope.allowed_ports is not None:
        # Restrict to scope ports only
        allowed = set(scope.allowed_ports)
        requested = {int(p.strip()) for p in ports.split(",") if p.strip()}
        ports = ",".join(str(p) for p in (requested & allowed))

    if scan_type == "quick":
        args = ["nmap", "-sV", "-sC", "-T4", "-Pn", "--top-ports", "100", target]
    elif scan_type == "full":
        args = ["nmap", "-sV", "-sC", "-T4", "-Pn", "-p-", target]
    elif scan_type == "udp":
        args = ["nmap", "-sV", "-T4", "-Pn", "-sU", "--top-ports", "50", target]
    elif ports:
        args = ["nmap", "-sV", "-sC", "-T4", "-Pn", "-p", ports, target]
    else:
        args = ["nmap", "-sV", "-sC", "-T4", "-Pn", "--top-ports", "100", target]

    code, out, err = run_cmd(args, timeout_seconds=600)
    return {
        "success": code == 0,
        "returncode": code,
        "stdout": out,
        "stderr": err,
        "raw": out + ("\n" + err if err else ""),
    }
