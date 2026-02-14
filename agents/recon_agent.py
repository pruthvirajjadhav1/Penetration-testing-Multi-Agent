"""
Recon Agent: gathers intelligence on targets using nmap, DNS, WHOIS.
Uses an LLM to decide which tools to run and how to interpret results.
"""
import sys
from typing import Any

from config.scope import ScopeConfig
from agents.llm_client import get_client, get_model
from tools import run_nmap_scan, run_dns_lookup, run_whois_lookup


def _log(msg: str) -> None:
    print(msg, flush=True, file=sys.stderr)


RECON_SYSTEM = """You are a reconnaissance agent for authorized penetration testing.
Your job is to gather information about the given target(s) using only the tools provided.
- Start with a quick nmap scan to find open ports and services.
- Use DNS lookups (A, AAAA, MX) and WHOIS if the target is a hostname.
- Do not run more than 2-3 nmap scans per target (prefer 'quick' then maybe specific ports).
- Summarize findings clearly: open ports, services, and any notable info for the next phase (vulnerability scanning).
- When you have enough information, respond with a final summary and say you are done. Do not repeat scans unnecessarily."""


def _run_tool(name: str, arguments: dict[str, Any], scope: ScopeConfig) -> dict[str, Any]:
    target = arguments.get("target", "")
    _log(f"  [Recon] {name} on {target} (args: {arguments})")
    if name == "nmap_scan":
        return run_nmap_scan(
            target=target,
            scope=scope,
            scan_type=arguments.get("scan_type", "quick"),
            ports=arguments.get("ports"),
        )
    if name == "dns_lookup":
        return run_dns_lookup(
            target=target,
            scope=scope,
            record_type=arguments.get("record_type", "A"),
        )
    if name == "whois_lookup":
        return run_whois_lookup(target=target, scope=scope)
    return {"error": f"Unknown tool: {name}"}


RECON_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "nmap_scan",
            "description": "Run nmap port scan and service detection on the target. Use scan_type 'quick' for top 100 ports, 'full' for all TCP ports, or specify 'ports' as comma-separated e.g. '80,443,8080'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Hostname or IP to scan"},
                    "scan_type": {"type": "string", "enum": ["quick", "full", "udp"], "description": "Type of scan"},
                    "ports": {"type": "string", "description": "Optional comma-separated ports e.g. 80,443"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "dns_lookup",
            "description": "DNS lookup for A, AAAA, MX, TXT, or NS records.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "record_type": {"type": "string", "enum": ["A", "AAAA", "MX", "TXT", "NS"], "default": "A"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "whois_lookup",
            "description": "WHOIS lookup for domain or IP.",
            "parameters": {
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
        },
    },
]


def run_recon_agent(targets: list[str], scope: ScopeConfig, max_rounds: int = 10) -> dict[str, Any]:
    """
    Run recon on each target. Returns a dict with keys per target and a summary.
    """
    client = get_client()
    model = get_model()
    all_results: dict[str, list[dict[str, Any]]] = {t: [] for t in targets}
    summary_per_target: dict[str, str] = {}

    for target in targets:
        _log(f"Recon target: {target}")
        messages = [
            {"role": "system", "content": RECON_SYSTEM},
            {"role": "user", "content": f"Perform reconnaissance on this target: {target}. Use the tools to gather open ports, services, and any useful info. Then provide a clear summary."},
        ]
        rounds = 0
        while rounds < max_rounds:
            rounds += 1
            response = client.chat.completions.create(
                model=model,
                messages=messages,
                tools=RECON_TOOLS,
                tool_choice="auto",
            )
            choice = response.choices[0]
            if not choice.message.tool_calls:
                summary_per_target[target] = choice.message.content or ""
                _log(f"  Recon summary for {target} done.")
                break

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
                all_results[target].append({"tool": name, "arguments": args, "result": result})
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": str(result)[:6000],
                })

        if target not in summary_per_target:
            summary_per_target[target] = "Recon incomplete (max rounds reached)."

    return {
        "targets": targets,
        "raw_results": all_results,
        "summaries": summary_per_target,
    }
