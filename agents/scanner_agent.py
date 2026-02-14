"""
Scanner Agent: runs vulnerability-oriented scans (Nikto, SSL checks) based on recon.
Uses an LLM to decide which scans to run given open ports and services.
"""
import sys
from typing import Any

from config.scope import ScopeConfig
from agents.llm_client import get_client, get_model
from tools import (
    run_nikto_scan,
    run_ssl_check,
    run_http_headers_check,
    run_nuclei_scan,
    run_gobuster_dir,
    run_sqlmap_scan,
    run_dalfox_scan,
    run_zap_baseline,
    run_ffuf_param,
)


def _log(msg: str) -> None:
    print(msg, flush=True, file=sys.stderr)


SCANNER_SYSTEM = """You are a vulnerability scanning agent for authorized penetration testing. You MUST use multiple rounds so tools complement each other. Run scans only on in-scope targets.

ROUND 1 – Discovery: Run these first to find endpoints and issues.
- nikto_scan: web server vuln scan (port, ssl=True for HTTPS).
- ssl_check: SSL/TLS check (HTTPS ports).
- http_headers_check: missing security headers and server disclosure.
- nuclei_scan: template-based scanner (xss, sqli, idor, rce, lfi, ssti, csrf, cve, exposure, misconfig).
- gobuster_dir: directory enumeration (finds /api, /login, /admin, etc.).

ROUND 2+ – Use other tools’ findings: Do NOT stop after round 1. Use the results from gobuster and nuclei to run deeper tests on every interesting path/URL you discovered.
- From gobuster/nuclei: you will see paths like /api, /login, /rest, /metrics, /search. For EACH such path, run sqlmap_scan and dalfox_scan on URLs with parameters, e.g.:
  - sqlmap_scan on http://target/api?id=1, http://target/login?email=1&password=1, http://target/rest/product/search?q=1
  - dalfox_scan on http://target/, http://target/api, http://target/search?q=1
- zap_baseline: run once on the base URL (e.g. http://target/). It spiders and actively scans; give it time.
- ffuf_param: optional. On paths discovered by gobuster (e.g. /api, /rest), run ffuf_param with url like http://target/api?FUZZ=1 to find hidden parameters; then run sqlmap_scan and dalfox_scan on those URLs with the params found.

Tool chaining rule: If gobuster or nuclei reported paths (e.g. /api, /login, /metrics), you MUST in a following round run sqlmap_scan and dalfox_scan on those paths with common query parameters (?id=1, ?q=1, ?email=1, ?search=1). Only after you have run follow-up scans on discovered endpoints, provide your final summary. Do not reply with only a summary until you have done at least one round of follow-up scans using discovered URLs."""


def _run_tool(name: str, arguments: dict[str, Any], scope: ScopeConfig) -> dict[str, Any]:
    target = arguments.get("target", "")
    url = arguments.get("url", "")
    _log(f"  [Scanner] {name} (target={target!r}, url={url!r}, port={arguments.get('port')}, ssl={arguments.get('ssl')})")
    if name == "nikto_scan":
        return run_nikto_scan(
            target=target,
            scope=scope,
            port=int(arguments.get("port", 80)),
            ssl=bool(arguments.get("ssl", False)),
            timeout=int(arguments.get("timeout", 480)),
        )
    if name == "ssl_check":
        return run_ssl_check(
            target=target,
            scope=scope,
            port=int(arguments.get("port", 443)),
        )
    if name == "http_headers_check":
        return run_http_headers_check(
            target=target,
            scope=scope,
            port=int(arguments.get("port", 80)),
            ssl=bool(arguments.get("ssl", False)),
        )
    if name == "nuclei_scan":
        return run_nuclei_scan(
            target=target,
            scope=scope,
            port=int(arguments.get("port", 80)),
            ssl=bool(arguments.get("ssl", False)),
            template_tags=arguments.get("template_tags"),
        )
    if name == "gobuster_dir":
        return run_gobuster_dir(
            target=target,
            scope=scope,
            port=int(arguments.get("port", 80)),
            ssl=bool(arguments.get("ssl", False)),
            wordlist=arguments.get("wordlist"),
            threads=int(arguments.get("threads", 10)),
        )
    if name == "sqlmap_scan":
        url = arguments.get("url", "")
        if not url and target:
            url = ("https" if arguments.get("ssl") else "http") + f"://{target}:{arguments.get('port', 80)}/?id=1"
        return run_sqlmap_scan(
            url=url,
            scope=scope,
            level=int(arguments.get("level", 2)),
            risk=int(arguments.get("risk", 2)),
            timeout=int(arguments.get("timeout", 300)),
        )
    if name == "dalfox_scan":
        url = arguments.get("url", "")
        if not url and target:
            url = ("https" if arguments.get("ssl") else "http") + f"://{target}:{arguments.get('port', 80)}/"
        return run_dalfox_scan(url=url, scope=scope, timeout=int(arguments.get("timeout", 180)))
    if name == "zap_baseline":
        url = arguments.get("url", "")
        if not url and target:
            url = ("https" if arguments.get("ssl") else "http") + f"://{target}:{arguments.get('port', 80)}/"
        return run_zap_baseline(url=url, scope=scope, timeout=int(arguments.get("timeout", 1200)))
    if name == "ffuf_param":
        url = arguments.get("url", "")
        if not url and target:
            url = ("https" if arguments.get("ssl") else "http") + f"://{target}:{arguments.get('port', 80)}/"
        return run_ffuf_param(
            url=url,
            scope=scope,
            wordlist=arguments.get("wordlist"),
            timeout=int(arguments.get("timeout", 120)),
        )
    return {"error": f"Unknown tool: {name}"}


SCANNER_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "nikto_scan",
            "description": "Run Nikto web server vulnerability scan. Port 80 for HTTP, 443/8443 for HTTPS (set ssl=True).",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "timeout": {"type": "integer", "default": 480},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ssl_check",
            "description": "Check SSL/TLS certificate and configuration for the given port (default 443).",
            "parameters": {
                "type": "object",
                "properties": {"target": {"type": "string"}, "port": {"type": "integer", "default": 443}},
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_headers_check",
            "description": "Check HTTP response for missing security headers (HSTS, X-Frame-Options, CSP, etc.) and server disclosure.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "nuclei_scan",
            "description": "Run Nuclei template-based vulnerability scan (exposure, misconfig, CVE, default-logins). Use on web URLs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "template_tags": {"type": "string", "description": "Optional comma-separated tags"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "gobuster_dir",
            "description": "Directory enumeration to find sensitive paths (admin, backup, .git). Optional wordlist file path for full list.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "wordlist": {"type": "string", "description": "Path to wordlist file (optional)"},
                    "threads": {"type": "integer", "default": 10},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sqlmap_scan",
            "description": "SQL injection testing. Pass full URL with query string (e.g. https://target/page?id=1). Critical for finding SQLi.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Full URL with parameters e.g. https://target/search?q=1"},
                    "target": {"type": "string", "description": "Host if url not provided (then url is built as target/?id=1)"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "level": {"type": "integer", "default": 2},
                    "risk": {"type": "integer", "default": 2},
                    "timeout": {"type": "integer", "default": 420},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "dalfox_scan",
            "description": "XSS (Cross-Site Scripting) scanner. Pass full base URL or URL with params.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Full URL e.g. https://target/ or https://target/page?q=1"},
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "timeout": {"type": "integer", "default": 300},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "zap_baseline",
            "description": "OWASP ZAP full baseline scan (spider + active scan for XSS, SQLi, CSRF, etc.). Pass base URL.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Base URL e.g. https://target/"},
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "timeout": {"type": "integer", "default": 1200},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ffuf_param",
            "description": "Fuzz hidden query parameters on a URL (use on paths found by gobuster/nuclei). Pass URL with FUZZ placeholder, e.g. http://target/api?FUZZ=1.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL with FUZZ as param name placeholder, e.g. http://target/api?FUZZ=1"},
                    "target": {"type": "string"},
                    "port": {"type": "integer", "default": 80},
                    "ssl": {"type": "boolean", "default": False},
                    "wordlist": {"type": "string", "description": "Optional comma-separated param names to try"},
                    "timeout": {"type": "integer", "default": 120},
                },
                "required": [],
            },
        },
    },
]


def run_scanner_agent(
    recon_results: dict[str, Any],
    scope: ScopeConfig,
    max_rounds: int = 20,
) -> dict[str, Any]:
    """
    Run vulnerability scans based on recon. recon_results should be the output of run_recon_agent.
    Returns scan results and a summary of findings.
    """
    client = get_client()
    model = get_model()
    summaries = recon_results.get("summaries", {})
    raw_results = recon_results.get("raw_results", {})

    user_content = (
        "Reconnaissance results:\n"
        + "\n\n".join(f"Target: {t}\nSummary: {summaries.get(t, 'N/A')}\nRaw tool results (for ports/services): {raw_results.get(t, [])}" for t in recon_results.get("targets", []))
        + "\n\nRound 1: Run nikto, ssl_check, http_headers_check, nuclei_scan, gobuster_dir. Round 2+: Use paths/URLs discovered by gobuster and nuclei to run sqlmap_scan and dalfox_scan on those URLs (e.g. /api?id=1, /login?email=1). Run zap_baseline once on base URL. Only after follow-up scans on discovered endpoints, provide final summary."
    )

    messages = [
        {"role": "system", "content": SCANNER_SYSTEM},
        {"role": "user", "content": user_content},
    ]
    scan_results: list[dict[str, Any]] = []
    rounds = 0
    max_rounds = max_rounds

    while rounds < max_rounds:
        rounds += 1
        _log(f"Scanner round {rounds}/{max_rounds} (max rounds; stops when no more tools requested)...")
        response = client.chat.completions.create(
            model=model,
            messages=messages,
            tools=SCANNER_TOOLS,
            tool_choice="auto",
        )
        choice = response.choices[0]
        if not choice.message.tool_calls:
            _log("Scanner finished (no more tool calls).")
            return {
                "scan_outputs": scan_results,
                "summary": choice.message.content or "",
                "recon_results": recon_results,
            }

        # Append assistant message once, then one tool message per tool_call (API requirement)
        messages.append(choice.message)
        for tc in choice.message.tool_calls:
            name = tc.function.name
            import json
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            result = _run_tool(name, args, scope)
            scan_results.append({"tool": name, "arguments": args, "result": result})
            messages.append({
                "role": "tool",
                "tool_call_id": tc.id,
                "content": str(result)[:6000],
            })

    return {
        "scan_outputs": scan_results,
        "summary": "Scanner reached max rounds; review scan_outputs.",
        "recon_results": recon_results,
    }
