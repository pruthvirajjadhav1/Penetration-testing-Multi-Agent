"""
OWASP ZAP wrapper for full application security scanning.
Requires OWASP ZAP: https://www.zaproxy.org/
Runs baseline/quick scan for XSS, SQLi, CSRF, and other OWASP Top 10.
On macOS: supports ZAP.app (brew install --cask owasp-zap) via zap.sh inside the app bundle.
"""
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def _host_from_url(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname or ""
    return host.strip() or url


def _find_zap_script() -> str | None:
    """Return path to ZAP CLI script: PATH first, then macOS app bundles."""
    for name in ("zap", "zaproxy", "zap.sh"):
        path = which(name)
        if path:
            return path
    # macOS: ZAP.app or OWASP ZAP.app (brew cask installs as ZAP.app)
    for app in (
        Path("/Applications/ZAP.app/Contents/Java/zap.sh"),
        Path("/Applications/OWASP ZAP.app/Contents/Java/zap.sh"),
    ):
        if app.is_file():
            return str(app)
    return None


def run_zap_baseline(
    url: str,
    scope: ScopeConfig,
    timeout: int = 1200,
) -> dict[str, Any]:
    """
    Run OWASP ZAP baseline/quick scan against URL. Spider + passive/active scan.
    On macOS with ZAP.app: uses /Applications/ZAP.app/Contents/Java/zap.sh.
    CLI: -cmd -quickurl <url> -quickout <file> (Quick Start add-on).
    """
    host = _host_from_url(url)
    ensure_authorized(host, scope)
    if "://" not in url:
        url = "https://" + url if ":443" in url else "http://" + url
    zap_cmd = _find_zap_script()
    if not zap_cmd:
        return {
            "success": False,
            "error": "OWASP ZAP not found. Install from https://www.zaproxy.org/ (macOS: brew install --cask owasp-zap). Ensure Quick Start add-on is installed in ZAP.",
            "raw": "",
        }
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "zap_report.html"
        # ZAP Quick Start CLI: -cmd for daemon, -quickurl, -quickout, -quickprogress
        args = [
            zap_cmd,
            "-cmd",
            "-quickurl", url,
            "-quickout", str(report_path),
            "-quickprogress",
        ]
        code, out, err = run_cmd(args, timeout_seconds=timeout)
        raw = out + ("\n" + err if err else "")
        report_content = ""
        if report_path.exists():
            report_content = report_path.read_text(encoding="utf-8", errors="replace")[:30000]
        return {
            "success": code == 0,
            "url": url,
            "returncode": code,
            "raw": raw[:12000],
            "report_snippet": report_content[:8000] if report_content else "",
        }
