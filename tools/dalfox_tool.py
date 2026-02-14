"""
Dalfox wrapper for XSS (Cross-Site Scripting) scanning.
Requires dalfox: https://github.com/hahwul/dalfox
Tests URLs and parameters for reflected/stored XSS.
"""
from typing import Any
from urllib.parse import urlparse

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def _host_from_url(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname or ""
    return host.strip() or url


def run_dalfox_scan(
    url: str,
    scope: ScopeConfig,
    timeout: int = 300,
) -> dict[str, Any]:
    """
    Run dalfox XSS scanner against a URL. Target host must be in scope.
    """
    host = _host_from_url(url)
    ensure_authorized(host, scope)
    if which("dalfox") is None:
        return {
            "success": False,
            "error": "dalfox not installed. Install from https://github.com/hahwul/dalfox or brew install dalfox",
            "raw": "",
        }
    if "://" not in url:
        url = "https://" + url if "443" in url or ":443" in url else "http://" + url
    args = [
        "dalfox", "url", url,
        "--silence",
        "--no-spinner",
        "--timeout", "15",
    ]
    code, out, err = run_cmd(args, timeout_seconds=timeout)
    raw = out + ("\n" + err if err else "")
    found_xss = "POC" in raw or "[XSS]" in raw or "Vulnerable" in raw or "payload" in raw.lower()
    return {
        "success": code == 0,
        "url": url,
        "potential_xss": found_xss,
        "returncode": code,
        "raw": raw[:15000],
    }
