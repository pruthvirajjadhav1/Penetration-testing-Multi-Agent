"""
ffuf wrapper for parameter and path fuzzing.
Use after gobuster/nuclei find paths: discover hidden query parameters on those paths.
Requires ffuf: https://github.com/ffuf/ffuf (e.g. brew install ffuf)
"""
import tempfile
from typing import Any
from urllib.parse import urlparse

from config.scope import ScopeConfig
from tools.base import ensure_authorized, run_cmd, which


def run_ffuf_param(
    url: str,
    scope: ScopeConfig,
    wordlist: list[str] | str | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """
    Fuzz query parameters on a URL. Placeholder FUZZ in URL is replaced by each word.
    Example: url=http://target/api?FUZZ=1 -> tries id=1, q=1, search=1, etc.
    wordlist: list of param names, or comma-separated string; default common params.
    """
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname or ""
    if not host:
        return {"success": False, "error": "Invalid URL: no host", "raw": ""}
    ensure_authorized(host, scope)
    if which("ffuf") is None:
        return {
            "success": False,
            "error": "ffuf not installed. Install from https://github.com/ffuf/ffuf (e.g. brew install ffuf)",
            "raw": "",
        }
    if "FUZZ" not in url and "FUZZ" not in (parsed.query or ""):
        # Append ?FUZZ=1 so we fuzz the param name
        base = url.rstrip("/")
        sep = "&" if "?" in base else "?"
        url = f"{base}{sep}FUZZ=1"
    if isinstance(wordlist, str):
        params = [p.strip() for p in wordlist.split(",") if p.strip()]
    else:
        params = wordlist
    params = params or [
        "id", "q", "search", "query", "page", "cat", "file", "path", "name",
        "email", "user", "username", "key", "token", "callback", "redirect",
        "url", "return", "next", "ref", "debug", "test", "admin",
    ]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(params))
        wl_path = f.name
    try:
        # -mc 200,201,301,302,400,403,500: accept common responses as "found"
        code, out, err = run_cmd([
            "ffuf",
            "-u", url,
            "-w", wl_path,
            "-mc", "200,201,301,302,400,403,500",
            "-t", "10",
            "-silent",
        ], timeout_seconds=timeout)
        raw = out + ("\n" + err if err else "")
        return {
            "success": code == 0,
            "url": url,
            "raw": raw[:8000],
            "note": "Hidden parameter fuzzing; use results to run sqlmap/dalfox on params found",
        }
    finally:
        import os
        try:
            os.unlink(wl_path)
        except Exception:
            pass
