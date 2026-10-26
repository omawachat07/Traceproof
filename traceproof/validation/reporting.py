"""Validation Report Generation (Markdown and JSON formats)."""

import json
from pathlib import Path
from typing import Union

from traceproof.validation.models import ValidationReport


def generate_json_report(report: ValidationReport, indent: int = 2) -> str:
    """Generate serialized JSON representation of a ValidationReport."""
    return json.dumps(report.to_dict(), indent=indent)


def generate_markdown_report(report: ValidationReport) -> str:
    """Generate structured, human-readable Markdown validation report."""
    bench = report.benchmark
    env = bench.environment

    status_str = "PASSED" if report.overall_passed else "FAILED"

    lines = [
        f"# TraceProof Detection Validation Report",
        "",
        f"- **Report ID**: `{report.report_id}`",
        f"- **Generated At**: `{report.generated_at}`",
        f"- **Overall Status**: **{status_str}** ({report.passed_scenarios}/{report.total_scenarios} scenarios passed)",
        "",
        "## Execution Benchmark & Host Environment",
        "",
        "| Parameter | Value |",
        "| :--- | :--- |",
        f"| **Host OS** | {env.get('os', 'N/A')} {env.get('os_release', '')} ({env.get('architecture', 'N/A')}) |",
        f"| **Python Version** | Python {env.get('python_version', 'N/A')} |",
        f"| **Processor** | {env.get('processor', 'N/A')} |",
        f"| **Total Scenarios** | {bench.total_scenarios} |",
        f"| **Total Events Processed** | {bench.total_events} ({bench.valid_events} valid, {bench.total_events - bench.valid_events} dropped malformed) |",
        f"| **Execution Duration** | {bench.duration_seconds * 1000.0:.2f} ms ({bench.duration_seconds:.4f} s) |",
        f"| **Engine Throughput** | **{bench.throughput_events_per_sec:,.0f} events/sec** |",
        "",
        "## Detection Quality Metrics",
        "",
        "> [!NOTE]",
        "> Quality metrics evaluate rule specification adherence and boundary compliance across deterministic synthetic scenarios. Small scenario-level metrics do not establish statistical real-world noise immunity.",
        "",
        "| Rule ID | Rule Name | TP | FP | FN | TN | Precision | Recall | F1 Score | Specification Notes |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]

    for rule_id, m in sorted(report.rule_metrics.items()):
        prec_str = f"{m.precision:.2%}" if m.precision is not None else "N/A"
        rec_str = f"{m.recall:.2%}" if m.recall is not None else "N/A"
        f1_str = f"{m.f1_score:.4f}" if m.f1_score is not None else "N/A"
        lines.append(
            f"| `{m.rule_id}` | {m.rule_name} | {m.true_positives} | {m.false_positives} | "
            f"{m.false_negatives} | {m.true_negatives} | {prec_str} | {rec_str} | {f1_str} | {m.notes} |"
        )

    lines.extend([
        "",
        "## Scenario Evaluation Results",
        "",
        "| Scenario ID | Name | Target Rule | Scenario Type | Events | Status | Expected | Actual |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- |",
    ])

    for sc in report.scenario_results:
        st = "PASS" if sc.passed else "**FAIL**"
        exp_str = ", ".join(sc.expected_rule_ids) if sc.expected_rule_ids else "None"
        act_str = ", ".join(sc.actual_rule_ids) if sc.actual_rule_ids else "None"
        lines.append(
            f"| `{sc.scenario_id}` | {sc.name} | `{sc.target_rule}` | {sc.scenario_type} | "
            f"{sc.events_count} | {st} | `{exp_str}` | `{act_str}` |"
        )

    # Detailed mismatches section if any
    failed_results = [r for r in report.scenario_results if not r.passed]
    if failed_results:
        lines.extend([
            "",
            "## Failed Validation Scenarios (Mismatches)",
            "",
        ])
        for fr in failed_results:
            lines.extend([
                f"### Mismatch in `{fr.scenario_id}`: {fr.name}",
                f"- **Target Rule**: `{fr.target_rule}` ({fr.scenario_type})",
                f"- **Expected Rule IDs**: `{fr.expected_rule_ids}`",
                f"- **Actual Triggered Rule IDs**: `{fr.actual_rule_ids}`",
                f"- **Missed Detections**: `{fr.missed_detections}`",
                f"- **Unexpected Alerts**: `{fr.unexpected_alerts}`",
                f"- **Diagnostic Explanation**: {fr.explanation}",
                "",
            ])

    lines.extend([
        "",
        "## Detection Quality Context & Limitations",
        "",
        f"> {report.limitations_disclaimer}",
        "",
    ])

    return "\n".join(lines)


def export_report_file(
    content: str,
    output_path: Union[str, Path],
    overwrite: bool = False,
) -> Path:
    """Save report string to filesystem with overwrite protection."""
    path = Path(output_path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"Target report file '{path}' already exists. Use overwrite option to replace it.")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
