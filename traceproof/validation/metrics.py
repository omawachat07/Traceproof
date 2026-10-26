"""Detection Quality Metrics computation for TraceProof validation suite."""

from typing import Dict, List, Optional, Tuple

from traceproof.validation.models import RuleMetrics, ScenarioResult


SYNTHETIC_LIMITATION_DISCLAIMER = (
    "NOTICE: Detection quality metrics (Precision, Recall, F1) computed from synthetic "
    "scenario datasets evaluate rule specification adherence, deterministic thresholds, "
    "and edge-case boundaries. They do NOT establish real-world statistical efficacy, "
    "enterprise baseline noise immunity, or production false positive rates."
)


def compute_rule_metrics(
    rule_id: str,
    rule_name: str,
    scenario_results: List[ScenarioResult],
) -> RuleMetrics:
    """Calculate confusion matrix, precision, recall, and F1 for a specific detection rule.

    Definitions:
    - True Positive (TP): Rule was expected in scenario ground-truth and fired.
    - False Positive (FP): Rule was NOT expected in scenario ground-truth but fired.
    - False Negative (FN): Rule was expected in scenario ground-truth but did NOT fire.
    - True Negative (TN): Rule was NOT expected in scenario ground-truth and did NOT fire.

    Formulas:
    - Precision = TP / (TP + FP)
    - Recall    = TP / (TP + FN)
    - F1 Score  = 2 * (Precision * Recall) / (Precision + Recall)
    """
    target_rule = rule_id.strip().upper()
    tp = 0
    fp = 0
    fn = 0
    tn = 0

    for res in scenario_results:
        expected = target_rule in res.expected_rule_ids
        fired = target_rule in res.actual_rule_ids

        if expected and fired:
            tp += 1
        elif not expected and fired:
            fp += 1
        elif expected and not fired:
            fn += 1
        else:
            tn += 1

    # Precision
    if tp + fp > 0:
        precision: Optional[float] = float(tp) / float(tp + fp)
    else:
        precision = None  # Undefined when no alerts are emitted

    # Recall
    if tp + fn > 0:
        recall: Optional[float] = float(tp) / float(tp + fn)
    else:
        recall = None  # Undefined when no positive ground-truth exists

    # F1 Score
    if precision is not None and recall is not None and (precision + recall) > 0.0:
        f1_score: Optional[float] = 2.0 * (precision * recall) / (precision + recall)
    else:
        f1_score = None

    notes_parts: List[str] = []
    if tp + fn == 0:
        notes_parts.append("No positive ground-truth scenarios for rule")
    if tp + fp == 0:
        notes_parts.append("No alerts fired by rule across evaluated suite")
    if fp > 0:
        notes_parts.append(f"{fp} false positive alert(s) observed")
    if fn > 0:
        notes_parts.append(f"{fn} missed detection(s) observed")

    return RuleMetrics(
        rule_id=target_rule,
        rule_name=rule_name,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        total_scenarios_evaluated=len(scenario_results),
        notes="; ".join(notes_parts) if notes_parts else "Specification compliant",
    )


def compute_all_rule_metrics(
    rules: Dict[str, str],
    scenario_results: List[ScenarioResult],
) -> Dict[str, RuleMetrics]:
    """Compute RuleMetrics for all registered rules.

    Args:
        rules: Mapping from rule_id to rule_name.
        scenario_results: List of evaluated ScenarioResults.
    """
    metrics_map: Dict[str, RuleMetrics] = {}
    for rule_id, rule_name in sorted(rules.items()):
        metrics_map[rule_id] = compute_rule_metrics(rule_id, rule_name, scenario_results)
    return metrics_map
