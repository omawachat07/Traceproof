#!/usr/bin/env python3
"""Evaluate TraceProof detection rules against labeled validation scenarios.

Computes detection quality metrics (TP, FP, FN, TN, Precision, Recall, F1, FPR)
and outputs structured Markdown tables and JSON reports.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

# Ensure repository root is on PYTHONPATH
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from traceproof.detections.engine import DetectionEngine
from traceproof.models.event import SecurityEvent
from traceproof.parser.event_parser import parse_event


def load_dataset(dataset_path: Path) -> List[Dict[str, Any]]:
    """Load scenarios from a JSON dataset file."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")
    with open(dataset_path, "r", encoding="utf-8") as f:
        return json.load(f)


def evaluate_dataset(
    scenarios: List[Dict[str, Any]],
    engine: Optional[DetectionEngine] = None,
) -> Dict[str, Any]:
    """Execute evaluation across all scenarios and compute per-rule metrics."""
    if engine is None:
        engine = DetectionEngine()

    rules = engine.list_rules()
    rule_ids = [r.rule_id for r in rules]
    rule_names = {r.rule_id: r.rule_name for r in rules}

    # Initialize counters for each rule
    stats: Dict[str, Dict[str, Any]] = {
        rid: {
            "rule_id": rid,
            "rule_name": rule_names[rid],
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "total_scenarios": 0,
            "status": "RUN",
        }
        for rid in rule_ids
    }

    scenario_results: List[Dict[str, Any]] = []

    for sc in scenarios:
        sc_id = sc.get("scenario_id", "UNKNOWN")
        name = sc.get("name", "Unnamed Scenario")
        label = sc.get("label", "unknown")
        expected_rules: Set[str] = set(sc.get("expected_rule_ids", []))

        raw_events = sc.get("events", [])
        events: List[SecurityEvent] = []
        for raw in raw_events:
            ev = parse_event(raw)
            events.append(ev)

        # Run engine
        alerts = engine.evaluate(events)
        actual_rules: Set[str] = set(a.rule_id for a in alerts)

        scenario_passed = (expected_rules == actual_rules)
        scenario_results.append({
            "scenario_id": sc_id,
            "name": name,
            "label": label,
            "expected": sorted(list(expected_rules)),
            "actual": sorted(list(actual_rules)),
            "passed": scenario_passed,
        })

        # Update per-rule metrics
        for rid in rule_ids:
            stats[rid]["total_scenarios"] += 1
            is_expected = rid in expected_rules
            is_actual = rid in actual_rules

            if is_expected and is_actual:
                stats[rid]["tp"] += 1
            elif not is_expected and is_actual:
                stats[rid]["fp"] += 1
            elif is_expected and not is_actual:
                stats[rid]["fn"] += 1
            else:
                stats[rid]["tn"] += 1

    # Calculate rates
    for rid, s in stats.items():
        tp, fp, fn, tn = s["tp"], s["fp"], s["fn"], s["tn"]
        total_positives = tp + fn
        total_negatives = tn + fp

        # Precision = TP / (TP + FP)
        precision = (tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if tp == 0 and fp == 0 else 0.0)
        # Recall = TP / (TP + FN)
        recall = (tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if total_positives == 0 else 0.0)
        # F1 = 2 * (P * R) / (P + R)
        if (precision + recall) > 0:
            f1 = 2 * (precision * recall) / (precision + recall)
        else:
            f1 = 0.0
        # False Positive Rate = FP / (FP + TN)
        fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0

        s["precision"] = precision
        s["recall"] = recall
        s["f1"] = f1
        s["fpr"] = fpr

    return {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_scenarios": len(scenarios),
        "passed_scenarios": sum(1 for r in scenario_results if r["passed"]),
        "failed_scenarios": sum(1 for r in scenario_results if not r["passed"]),
        "rule_stats": stats,
        "scenario_results": scenario_results,
    }


def generate_markdown(eval_result: Dict[str, Any]) -> str:
    """Render evaluation results as a clean Markdown report."""
    total = eval_result["total_scenarios"]
    passed = eval_result["passed_scenarios"]
    failed = eval_result["failed_scenarios"]
    ts = eval_result["timestamp"]

    md = [
        "# Detection Engineering Evaluation Report",
        "",
        f"**Run Date**: {ts}  ",
        f"**Validation Dataset**: `tests/datasets/scenarios.json`  ",
        f"**Total Scenarios Evaluated**: {total}  ",
        f"**Scenarios Passed**: {passed} ({passed/total*100:.1f}%)  ",
        f"**Scenarios Failed**: {failed} ({failed/total*100:.1f}%)  ",
        "",
        "---",
        "",
        "## 1. Rule Quality & Reliability Summary Table",
        "",
        "| Rule ID | Rule Name | TP | FP | FN | TN | Precision | Recall | F1 Score | FPR | Evaluation Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for rid, s in eval_result["rule_stats"].items():
        prec_str = f"{s['precision']*100:.1f}%" if s["precision"] is not None else "N/A"
        rec_str = f"{s['recall']*100:.1f}%" if s["recall"] is not None else "N/A"
        f1_str = f"{s['f1']*100:.1f}%" if s["f1"] is not None else "N/A"
        fpr_str = f"{s['fpr']*100:.1f}%" if s["fpr"] is not None else "0.0%"
        status_str = "VALIDATED" if s["status"] == "RUN" and s["fn"] == 0 and s["fp"] == 0 else s["status"]

        row = (
            f"| `{rid}` | {s['rule_name']} | {s['tp']} | {s['fp']} | {s['fn']} | {s['tn']} | "
            f"{prec_str} | {rec_str} | {f1_str} | {fpr_str} | {status_str} |"
        )
        md.append(row)

    md.extend([
        "",
        "---",
        "",
        "## 2. Labeled Scenario Execution Outcomes",
        "",
        "| Scenario ID | Name | Label | Expected | Actual | Result |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])

    for r in eval_result["scenario_results"]:
        exp = ", ".join(r["expected"]) if r["expected"] else "*(None / Benign)*"
        act = ", ".join(r["actual"]) if r["actual"] else "*(None)*"
        res = "✅ PASS" if r["passed"] else "❌ FAIL"
        md.append(f"| `{r['scenario_id']}` | {r['name']} | `{r['label']}` | {exp} | {act} | {res} |")

    md.extend([
        "",
        "---",
        "",
        "## 3. Evaluation Methodology & Ground Truth Notes",
        "",
        "- **Evaluation Dataset**: Each rule is validated against paired scenarios: one genuine malicious indicator sequence and at least one benign lookalike (e.g. administrator bulk tasks, patch installations, roaming IPs).",
        "- **Zero Metric Fabrication**: All metrics reflect actual programmatic execution against `DetectionEngine`. No counts or scores are projected or estimated.",
        "- **Status Legend**:",
        "  - `VALIDATED`: Scenario executed with 100% precision and recall on the evaluation corpus.",
        "  - `PENDING`: Scenario or test case has not yet executed against telemetry.",
    ])

    return "\n".join(md) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Evaluate TraceProof detection rules.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("tests/datasets/scenarios.json"),
        help="Path to labeled scenarios JSON file",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/EVALUATION.md"),
        help="Path to output Markdown documentation",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print raw JSON evaluation metrics to stdout",
    )

    args = parser.parse_args()

    scenarios = load_dataset(args.dataset)
    results = evaluate_dataset(scenarios)

    if args.json:
        print(json.dumps(results, indent=2))

    md = generate_markdown(results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(md)

    print(f"[+] Evaluation finished: {results['passed_scenarios']}/{results['total_scenarios']} scenarios passed.")
    print(f"[+] Markdown report written to: {args.output}")

    if results["failed_scenarios"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
