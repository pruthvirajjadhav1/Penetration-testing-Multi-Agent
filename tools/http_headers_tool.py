"""
HTTP/HTTPS security headers check using curl.
Finds missing security headers and server disclosure issues.
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


# Headers that improve security; missing = potential finding
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]


def run_http_headers_check(
    target: str,
    scope: ScopeConfig,
    port: int = 80,
    ssl: bool = False,
) -> dict[str, Any]:
    """
    Fetch URL and check response headers for security headers and server disclosure.
    Uses curl. No new binary beyond curl (usually present).
    """
    ensure_authorized(target, scope)
    if which("curl") is None:
        return {
            "success": False,
            "error": "curl not found",
            "raw": "",
            "missing_headers": [],
            "server_header": None,
        }

    scheme = "https" if ssl else "http"
    url = f"{scheme}://{target}:{port}/"
    args = [
        "curl", "-s", "-I", "-L",
        "--connect-timeout", "10",
        "--max-time", "15",
        url,
    ]
    code, out, err = run_cmd(args, timeout_seconds=20)
    raw = out + ("\n" + err if err else "")

    # Parse headers (simple line-by-line)
    headers_lower: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            headers_lower[k.strip().lower()] = v.strip()

    missing = [
        h for h in SECURITY_HEADERS
        if h.lower() not in headers_lower
    ]
    server_header = headers_lower.get("server")

    issues = []
    if missing:
        issues.append(f"Missing security headers: {', '.join(missing)}")
    if server_header:
        issues.append(f"Server header discloses: {server_header}")

    return {
        "success": code == 0,
        "url": url,
        "missing_headers": missing,
        "server_header": server_header,
        "issues": issues,
        "raw": raw[:3000],
    }
