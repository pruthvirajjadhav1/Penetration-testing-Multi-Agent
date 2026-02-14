"""
Orchestrator: runs the multi-agent pipeline in order.
Recon -> Scanner -> Reporter, then saves reports.
"""
import sys
from pathlib import Path
from typing import Any

from config.scope import ScopeConfig
from agents.recon_agent import run_recon_agent
from agents.scanner_agent import run_scanner_agent
from agents.reporter_agent import generate_and_save_reports


def _log(msg: str) -> None:
    print(msg, flush=True, file=sys.stderr)


def run_pentest(
    scope: ScopeConfig,
    report_dir: str | Path = "reports",
    recon_max_rounds: int = 10,
    scanner_max_rounds: int = 15,
) -> dict[str, Any]:
    """
    Run the full penetration test pipeline:
    1. Recon agent on each target
    2. Scanner agent using recon results
    3. Reporter agent to generate vulnerability report
    4. Save markdown and JSON reports to report_dir

    Returns a dict with recon_results, scanner_results, report_paths, and any error.
    """
    report_dir = Path(report_dir)
    result: dict[str, Any] = {
        "recon_results": None,
        "scanner_results": None,
        "report_paths": {},
        "error": None,
    }

    try:
        targets = scope.targets
        if not targets:
            result["error"] = "No targets in scope"
            return result

        # Phase 1: Recon
        _log("")
        _log("=== Phase 1: Reconnaissance ===")
        recon_results = run_recon_agent(targets, scope, max_rounds=recon_max_rounds)
        result["recon_results"] = recon_results
        _log("Recon complete.")
        _log("")

        # Phase 2: Vulnerability scanning
        _log("=== Phase 2: Vulnerability scanning ===")
        scanner_results = run_scanner_agent(
            recon_results, scope, max_rounds=scanner_max_rounds
        )
        result["scanner_results"] = scanner_results
        _log("Scanning complete.")
        _log("")

        # Phase 3: Report generation
        _log("=== Phase 3: Report generation ===")
        md_path, json_path = generate_and_save_reports(
            scanner_results,
            scope,
            report_dir=report_dir,
            company_name=scope.company_name,
            contact_email=scope.contact_email,
        )
        result["report_paths"] = {"markdown": str(md_path), "json": str(json_path)}
        _log("Report saved.")
        _log("")

    except Exception as e:
        result["error"] = str(e)
        raise

    return result
