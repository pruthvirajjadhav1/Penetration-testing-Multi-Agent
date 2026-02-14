"""
Reconnaissance tools: DNS, WHOIS. Use system tools or simple lookups.
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_dns_lookup(target: str, scope: ScopeConfig, record_type: str = "A") -> dict[str, Any]:
    """Resolve DNS record for target. record_type: A, AAAA, MX, TXT, NS."""
    ensure_authorized(target, scope)
    cmd = which("dig") or which("nslookup")
    if not cmd:
        return {
            "success": False,
            "error": "dig or nslookup not found",
            "raw": "",
        }

    if cmd.endswith("dig"):
        args = ["dig", "+short", record_type, target]
    else:
        args = ["nslookup", "-type=" + record_type, target]

    code, out, err = run_cmd(args, timeout_seconds=10)
    return {
        "success": code == 0,
        "record_type": record_type,
        "target": target,
        "result": out,
        "raw": out + ("\n" + err if err else ""),
    }


def run_whois_lookup(target: str, scope: ScopeConfig) -> dict[str, Any]:
    """WHOIS lookup for domain or IP."""
    ensure_authorized(target, scope)
    if which("whois") is None:
        return {
            "success": False,
            "error": "whois not installed",
            "raw": "",
        }
    code, out, err = run_cmd(["whois", target], timeout_seconds=15)
    return {
        "success": code == 0,
        "target": target,
        "raw": (out + "\n" + err)[:8000],
    }
