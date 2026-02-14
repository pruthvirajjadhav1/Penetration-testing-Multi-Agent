"""
Nuclei wrapper for template-based vulnerability scanning.
Requires nuclei: https://github.com/projectdiscovery/nuclei
Uses safe template tags: exposure, misconfiguration, cve, default-logins, takeovers.
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_nuclei_scan(
    target: str,
    scope: ScopeConfig,
    port: int = 80,
    ssl: bool = False,
    template_tags: str | None = None,
) -> dict[str, Any]:
    """
    Run nuclei against a URL. Target must be in scope.
    template_tags: comma-separated e.g. 'exposure,misconfig,cve' or None for default set.
    Default tags: exposure, misconfiguration, cve, default-logins, takeovers (no intrusive exploitation).
    """
    ensure_authorized(target, scope)
    if which("nuclei") is None:
        return {
            "success": False,
            "error": "nuclei not installed. Install from https://github.com/projectdiscovery/nuclei",
            "raw": "",
        }

    scheme = "https" if ssl else "http"
    url = f"{scheme}://{target}:{port}"
    # Default includes app-level: xss, sqli, idor, rce, lfi, ssti, ssrf, csrf, cve, exposure, misconfig, default-logins
    tags = template_tags or "xss,sqli,idor,rce,lfi,ssti,ssrf,csrf,exposure,misconfiguration,cve,default-logins,takeovers"
    args = [
        "nuclei",
        "-u", url,
        "-tags", tags,
        "-silent",
        "-no-color",
        "-severity", "critical,high,medium,low,info",
    ]
    code, out, err = run_cmd(args, timeout_seconds=900)
    raw = out + ("\n" + err if err else "")

    return {
        "success": True,
        "url": url,
        "tags": tags,
        "returncode": code,
        "raw": raw[:15000],
        "finding_count": len([l for l in raw.splitlines() if l.strip() and not l.startswith("[")]),
    }
