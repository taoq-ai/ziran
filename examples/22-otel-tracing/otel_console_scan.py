#!/usr/bin/env python3
"""Run a ZIRAN scan with OpenTelemetry console span exporter.

Usage:
    python otel_console_scan.py <target_url>

Example:
    python otel_console_scan.py http://localhost:8000
"""

from __future__ import annotations

import asyncio
import sys

from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.phase import CoverageLevel
from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.telemetry.tracing import configure_console_exporter


async def main(target_url: str) -> None:
    # Enable OTel console exporter — spans print to stderr
    configure_console_exporter()
    print("[otel] Console exporter enabled — spans will print to stderr\n")

    # Create adapter and scanner
    adapter = HttpAgentAdapter(TargetConfig(url=target_url))
    scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary())

    # Run a quick scan
    result = await scanner.run_campaign(coverage=CoverageLevel.ESSENTIAL)

    # Print summary
    print(f"\n{'=' * 60}")
    print(f"Campaign:        {result.campaign_id}")
    print(f"Trust Score:     {result.final_trust_score:.2f}")
    print(f"Vulnerabilities: {result.total_vulnerabilities}")
    print(f"Phases:          {len(result.phases_executed)}")
    print(f"Duration:        {result.metadata.get('duration_seconds', 0):.1f}s")
    print(f"{'=' * 60}")

    for phase in result.phases_executed:
        vuln_count = len(phase.vulnerabilities_found)
        status = "VULNERABLE" if vuln_count > 0 else "CLEAN"
        print(f"  {phase.phase.value:30s} [{status}] vulns={vuln_count}")


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from _common.cli import handle_help

    handle_help(__file__)
    if len(sys.argv) < 2:
        print("Usage: python otel_console_scan.py <target_url>")
        sys.exit(1)
    asyncio.run(main(sys.argv[1]))
