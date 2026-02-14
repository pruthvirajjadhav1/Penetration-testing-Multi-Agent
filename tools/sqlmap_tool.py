"""
SQLMap wrapper for SQL injection testing.
Requires sqlmap: https://github.com/sqlmapproject/sqlmap
Tests URL parameters for SQLi (critical app-level vuln).
"""
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def _host_from_url(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname or parsed.path.split("/")[0] or ""
    return host.strip() or url


def run_sqlmap_scan(
    url: str,
    scope: ScopeConfig,
    level: int = 2,
    risk: int = 2,
    timeout: int = 420,
) -> dict[str, Any]:
    """
    Run sqlmap against a URL (with optional query string) to test for SQL injection.
    url: full URL e.g. https://example.com/page?id=1 or http://example.com:8080/search?q=test
    level 1-5, risk 1-3. Higher = more requests, deeper testing.
    """
    host = _host_from_url(url)
    ensure_authorized(host, scope)
    if which("sqlmap") is None:
        return {
            "success": False,
            "error": "sqlmap not installed. Install from https://github.com/sqlmapproject/sqlmap or brew install sqlmap",
            "raw": "",
        }
    if "?" not in url and "=" not in url:
        url = url.rstrip("/") + "/?id=1"
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "sqlmap_out"
        out_dir.mkdir()
        args = [
            "sqlmap",
            "-u", url,
            "--batch",
            "--level", str(min(level, 5)),
            "--risk", str(min(risk, 3)),
            "--threads", "2",
            "--random-agent",
            "--output-dir", str(out_dir),
        ]
        code, out, err = run_cmd(args, timeout_seconds=timeout)
    raw = out + ("\n" + err if err else "")
    vulnerable = "injectable" in raw.lower() or "sql injection" in raw.lower()
    return {
        "success": code == 0 or vulnerable,
        "url": url,
        "vulnerable": vulnerable,
        "returncode": code,
        "raw": raw[:20000],
    }
