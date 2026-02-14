"""
Reporter Agent: turns recon + scan results into a structured vulnerability report
suitable for sharing with the client company.
"""
import sys
from pathlib import Path
from typing import Any

from agents.llm_client import get_client, get_model


def _log(msg: str) -> None:
    print(msg, flush=True, file=sys.stderr)


REPORTER_SYSTEM = """You are a penetration test report writer. You receive reconnaissance and vulnerability scan results.
Your job is to produce a clear, professional vulnerability report that the tester can send to the company.

Include:
1. Executive summary (brief overview of scope and key findings).
2. Scope (targets tested and authorization note).
3. **Tool execution summary**: A short table or list of each scanner tool that was run (e.g. nikto_scan, nuclei_scan, sqlmap_scan, dalfox_scan, zap_baseline, etc.) and whether it completed successfully, timed out, or returned an error. If any tool failed or timed out, state that coverage may be incomplete and those areas should be re-tested or tested manually.
4. Findings: each vulnerability or issue with:
   - Title
   - Severity (Critical / High / Medium / Low / Informational)
   - Affected target/URL
   - Description
   - Recommendation (how to fix)
   - Evidence (relevant snippet from scan output)
5. Summary table of findings by severity.
6. Conclusion and next steps (if tools failed or timed out, recommend re-running or manual testing).

Be factual. Report all findings from successful tool runs. For tools that returned success: false, error, or timeout, do not invent findings—instead note them in the Tool execution summary and in the conclusion so the reader knows coverage may be incomplete."""


def run_reporter_agent(
    scanner_results: dict[str, Any],
    scope: Any,
    company_name: str | None = None,
    contact_email: str | None = None,
) -> str:
    """
    Generate report content (markdown) from scanner results and scope.
    """
    client = get_client()
    model = get_model()
    company_name = company_name or (scope.company_name if scope else None)
    contact_email = contact_email or (scope.contact_email if scope else None)
    _log("Generating vulnerability report (LLM)...")

    scan_outputs = scanner_results.get("scan_outputs", [])
    # Build tool execution summary for the reporter (so report includes success/fail/timeout)
    tool_status_lines = []
    for item in scan_outputs:
        name = item.get("tool", "?")
        args = item.get("arguments", {})
        result = item.get("result", {})
        success = result.get("success", False)
        err = result.get("error", "")
        raw = (result.get("raw") or "")[:200]
        if success:
            status = "OK"
        elif "timed out" in (err + raw).lower() or "timeout" in (err + raw).lower():
            status = "TIMEOUT"
        elif err:
            status = f"ERROR: {err[:80]}"
        else:
            status = "FAILED"
        tool_status_lines.append(f"  - {name} (target/url: {args.get('target') or args.get('url')}): {status}")
    tool_exec_summary = "\n".join(tool_status_lines) if tool_status_lines else "  (no tools run)"

    user_content = (
        "Recon and scan results to turn into a report.\n\n"
        "Tool execution summary (include this in the report):\n"
        + tool_exec_summary
        + "\n\n"
        f"Scanner summary:\n{scanner_results.get('summary', '')}\n\n"
        "Full scan tool outputs (use for findings; note success/error/timeout per tool above):\n"
        + str(scan_outputs)[:12000]
        + "\n\nRecon summaries:\n"
        + str(scanner_results.get("recon_results", {}).get("summaries", {}))[:4000]
        + "\n\n"
        f"Company name: {company_name or 'N/A'}\nContact: {contact_email or 'N/A'}\n"
        "Produce the full vulnerability report in markdown format. Include the Tool execution summary section."
    )

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": REPORTER_SYSTEM},
            {"role": "user", "content": user_content},
        ],
    )
    return response.choices[0].message.content or ""


def generate_and_save_reports(
    scanner_results: dict[str, Any],
    scope: Any,
    report_dir: Path,
    company_name: str | None = None,
    contact_email: str | None = None,
) -> tuple[Path, Path]:
    """
    Generate both markdown and JSON reports and save to report_dir.
    Returns (path_to_md, path_to_json).
    """
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    _log(f"Writing report to {report_dir}...")

    md_content = run_reporter_agent(
        scanner_results, scope,
        company_name=company_name,
        contact_email=contact_email,
    )
    md_path = report_dir / "vulnerability_report.md"
    md_path.write_text(md_content, encoding="utf-8")

    # JSON: structured findings for the report (we use the same content in a wrapper for now)
    import json
    json_payload = {
        "company_name": company_name or (scope.company_name if scope else None),
        "contact_email": contact_email or (scope.contact_email if scope else None),
        "targets": scanner_results.get("recon_results", {}).get("targets", []),
        "report_markdown": md_content,
        "scan_summary": scanner_results.get("summary", ""),
    }
    json_path = report_dir / "vulnerability_report.json"
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    return md_path, json_path
