"""Detection engineering rule pack and quality validation API endpoints."""

from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from traceproof.api.schemas import (
    RuleCatalogueItem,
    RuleMetricsItem,
    ScenarioResultItem,
    ValidationRunRequest,
    ValidationSuiteResponse,
)
from traceproof.detections.engine import DetectionEngine
from traceproof.validation.runner import ValidationRunner

router = APIRouter(prefix="/detections", tags=["Detections"])

DEFAULT_SCENARIOS_PATH = Path("data/validation/scenarios.json")

# In-memory cached latest validation result
_LATEST_VALIDATION_RESULT: Optional[ValidationSuiteResponse] = None


@router.get("/rules", response_model=List[RuleCatalogueItem])
def list_detection_rules() -> List[RuleCatalogueItem]:
    """Retrieve complete catalogue of registered detection engineering rules."""
    engine = DetectionEngine()
    rules = engine.list_rules()
    return [
        RuleCatalogueItem(
            rule_id=r.rule_id,
            rule_name=r.rule_name,
            severity=r.severity,
            mitre_attack_id=r.mitre_attack.get("technique_id", ""),
            mitre_technique_name=r.mitre_attack.get("technique_name", ""),
            target_scope=getattr(r, "target_scope", "host"),
            description=r.description,
            purpose=getattr(r, "intended_purpose", ""),
            default_thresholds=r.thresholds,
            required_fields=list(r.required_fields),
            explanation_template=getattr(r, "explanation_template", ""),
        )
        for r in rules
    ]


@router.post("/validate", response_model=ValidationSuiteResponse)
def run_validation(payload: Optional[ValidationRunRequest] = None) -> ValidationSuiteResponse:
    """Execute detection quality validation against labeled ground-truth scenario corpus."""
    global _LATEST_VALIDATION_RESULT
    rule_filter = payload.rule_filter if payload else None

    if not DEFAULT_SCENARIOS_PATH.exists():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Validation scenario dataset not found at {DEFAULT_SCENARIOS_PATH}",
        )

    runner = ValidationRunner()
    scenarios = runner.load_scenarios(DEFAULT_SCENARIOS_PATH)
    suite_result = runner.run_suite(scenarios, rule_filter=rule_filter)

    metrics_items = [
        RuleMetricsItem(
            rule_id=m.rule_id,
            rule_name=m.rule_name,
            true_positives=m.true_positives,
            false_positives=m.false_positives,
            false_negatives=m.false_negatives,
            true_negatives=m.true_negatives,
            precision=m.precision,
            recall=m.recall,
            f1_score=m.f1_score,
            total_scenarios=m.total_scenarios_evaluated,
        )
        for m in (
            suite_result.rule_metrics.values()
            if isinstance(suite_result.rule_metrics, dict)
            else suite_result.rule_metrics
        )
    ]

    scenario_items = [
        ScenarioResultItem(
            scenario_id=s.scenario_id,
            rule_id=s.target_rule,
            category=s.scenario_type,
            description=s.name,
            passed=s.passed,
            expected_rule_ids=list(s.expected_rule_ids),
            actual_rule_ids=list(s.actual_rule_ids),
            missed_detections=list(s.missed_detections),
            unexpected_alerts=list(s.unexpected_alerts),
            explanation=s.explanation,
        )
        for s in suite_result.scenario_results
    ]

    resp = ValidationSuiteResponse(
        report_id=suite_result.report_id,
        timestamp=suite_result.generated_at,
        overall_passed=suite_result.overall_passed,
        total_scenarios=suite_result.total_scenarios,
        passed_scenarios=suite_result.passed_scenarios,
        failed_scenarios=suite_result.failed_scenarios,
        total_events=suite_result.benchmark.total_events,
        valid_events=suite_result.benchmark.valid_events,
        dropped_events=suite_result.benchmark.total_events - suite_result.benchmark.valid_events,
        benchmark_duration_ms=round(suite_result.benchmark.duration_seconds * 1000, 2),
        events_per_second=round(suite_result.benchmark.throughput_events_per_sec, 1),
        rule_metrics=metrics_items,
        scenarios=scenario_items,
        disclaimer=suite_result.limitations_disclaimer,
    )

    _LATEST_VALIDATION_RESULT = resp
    return resp


@router.get("/validation/latest", response_model=ValidationSuiteResponse)
def get_latest_validation() -> ValidationSuiteResponse:
    """Retrieve the latest validation suite evaluation results (runs fresh if not yet executed)."""
    global _LATEST_VALIDATION_RESULT
    if _LATEST_VALIDATION_RESULT is None:
        return run_validation()
    return _LATEST_VALIDATION_RESULT
