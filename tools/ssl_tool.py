"""
SSL/TLS check using openssl. No external tool beyond openssl required.
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_ssl_check(
    target: str,
    scope: ScopeConfig,
    port: int = 443,
) -> dict[str, Any]:
    """Check SSL/TLS certificate and protocol support for target:port."""
    ensure_authorized(target, scope)
    if which("openssl") is None:
        return {
            "success": False,
            "error": "openssl not found",
            "raw": "",
        }

    # Get certificate and connection info
    args = [
        "openssl", "s_client",
        "-connect", f"{target}:{port}",
        "-servername", target,
        "-showcerts",
        "-brief",
    ]
    code, out, err = run_cmd(args, timeout_seconds=30)
    raw = out + "\n" + err

    # Check for common issues
    issues = []
    if "SSL handshake has read" in raw or "Certificate chain" in raw:
        pass  # connection worked
    if "certificate verify failed" in raw or "self signed" in raw.lower():
        issues.append("Certificate verification failed or self-signed")
    if "protocol" in raw.lower() and "TLSv1" in raw and "TLSv1.2" not in raw and "TLSv1.3" not in raw:
        issues.append("Weak TLS version may be in use")

    return {
        "success": code == 0 or "Certificate chain" in raw,
        "returncode": code,
        "port": port,
        "issues": issues,
        "raw": raw[:4000],  # cap size
    }
