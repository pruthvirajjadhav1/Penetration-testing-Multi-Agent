"""
Gobuster wrapper for directory/file enumeration.
Requires gobuster: https://github.com/OJ/gobuster
Finds sensitive paths (admin, backup, config, etc.).
"""
from typing import Any

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_gobuster_dir(
    target: str,
    scope: ScopeConfig,
    port: int = 80,
    ssl: bool = False,
    wordlist: str | None = None,
    threads: int = 10,
) -> dict[str, Any]:
    """
    Run gobuster dir mode against base URL. Target must be in scope.
    wordlist: path to wordlist file; if not set, uses a minimal built-in list of common paths.
    """
    ensure_authorized(target, scope)
    if which("gobuster") is None:
        return {
            "success": False,
            "error": "gobuster not installed. Install from https://github.com/OJ/gobuster",
            "raw": "",
        }

    scheme = "https" if ssl else "http"
    url = f"{scheme}://{target}:{port}/"
    # Default minimal wordlist (common sensitive paths); user can pass a file for full list
    if not wordlist:
        import tempfile
        common_paths = ["admin", "backup", "config", "api", ".git", "login", "wp-admin", "administrator", "dev", "test", "debug", "static", "assets", "uploads", "backup", "old", "tmp"]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(common_paths))
            wordlist = f.name
        try:
            # -b 200: many SPAs return 200 for all paths; blacklist so we only see 301/302/403/404 etc.
            code, out, err = run_cmd([
                "gobuster", "dir",
                "-u", url,
                "-w", wordlist,
                "-t", str(threads),
                "-q", "--no-error", "-k",
                "-b", "200",
            ], timeout_seconds=120)
            raw = out + ("\n" + err if err else "")
            return {
                "success": code == 0,
                "url": url,
                "raw": raw[:8000],
                "note": "Used built-in common paths; pass wordlist= for full enumeration",
            }
        finally:
            import os
            try:
                os.unlink(wordlist)
            except OSError:
                pass

    args = [
        "gobuster", "dir",
        "-u", url,
        "-w", wordlist,
        "-t", str(threads),
        "-q", "--no-error", "-k",
        "-b", "200",
    ]
    code, out, err = run_cmd(args, timeout_seconds=300)
    return {
        "success": code == 0,
        "url": url,
        "raw": out + ("\n" + err if err else ""),
    }
