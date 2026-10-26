"""Data models for detection validation and quality evaluation."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from traceproof.models.alert import Alert


VALID_SCENARIO_TYPES = {
    "positive",
    "negative",
    "near_miss",
    "exact_boundary",
    "outside_window",
    "malformed",
    "benign_lookalike",
}


@dataclass(frozen=True)
class ValidationScenario:
    """A deterministic, labeled test scenario containing raw events and ground-truth expectation."""

    scenario_id: str
    name: str
    description: str
    target_rule: str
    scenario_type: str
    expected_rule_ids: List[str]
    events: List[Dict[str, Any]]

    def __post_init__(self):
        normalized_expected = [r.strip().upper() for r in self.expected_rule_ids]
        object.__setattr__(self, "expected_rule_ids", sorted(list(set(normalized_expected))))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ValidationScenario":
        """Instantiate scenario from dictionary."""
        return cls(
            scenario_id=str(data["scenario_id"]).strip(),
            name=str(data.get("name", "")).strip(),
            description=str(data.get("description", "")).strip(),
            target_rule=str(data.get("target_rule", "UNKNOWN")).strip().upper(),
            scenario_type=str(data.get("scenario_type", "positive")).strip().lower(),
            expected_rule_ids=list(data.get("expected_rule_ids", [])),
            events=list(data.get("events", [])),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert scenario to dictionary representation."""
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "description": self.description,
            "target_rule": self.target_rule,
            "scenario_type": self.scenario_type,
            "expected_rule_ids": self.expected_rule_ids,
            "events": self.events,
        }


@dataclass
class ScenarioResult:
    """Evaluation result for an individual validation scenario."""

    scenario_id: str
    name: str
    target_rule: str
    scenario_type: str
    expected_rule_ids: List[str]
    actual_rule_ids: List[str]
    passed: bool
    expected_detections: List[str]
    missed_detections: List[str]
    unexpected_alerts: List[str]
    explanation: str
    events_count: int
    valid_events_count: int
    parsing_errors_count: int
    alerts: List[Alert] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize scenario result to clean dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "target_rule": self.target_rule,
            "scenario_type": self.scenario_type,
            "expected_rule_ids": self.expected_rule_ids,
            "actual_rule_ids": self.actual_rule_ids,
            "passed": self.passed,
            "expected_detections": self.expected_detections,
            "missed_detections": self.missed_detections,
            "unexpected_alerts": self.unexpected_alerts,
            "explanation": self.explanation,
            "events_count": self.events_count,
            "valid_events_count": self.valid_events_count,
            "parsing_errors_count": self.parsing_errors_count,
            "alerts": [a.to_dict() for a in self.alerts],
        }


@dataclass
class RuleMetrics:
    """Detection performance metrics for a specific rule over the validation corpus."""

    rule_id: str
    rule_name: str
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: Optional[float]
    recall: Optional[float]
    f1_score: Optional[float]
    total_scenarios_evaluated: int
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize rule metrics."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "precision": round(self.precision, 4) if self.precision is not None else None,
            "recall": round(self.recall, 4) if self.recall is not None else None,
            "f1_score": round(self.f1_score, 4) if self.f1_score is not None else None,
            "total_scenarios_evaluated": self.total_scenarios_evaluated,
            "notes": self.notes,
        }


@dataclass
class BenchmarkStats:
    """Execution speed and throughput benchmarking statistics."""

    total_scenarios: int
    total_events: int
    valid_events: int
    duration_seconds: float
    throughput_events_per_sec: float
    environment: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        """Serialize benchmark stats."""
        return {
            "total_scenarios": self.total_scenarios,
            "total_events": self.total_events,
            "valid_events": self.valid_events,
            "duration_seconds": round(self.duration_seconds, 4),
            "throughput_events_per_sec": round(self.throughput_events_per_sec, 2),
            "environment": self.environment,
        }


@dataclass
class ValidationReport:
    """Comprehensive validation run report."""

    report_id: str
    generated_at: str
    overall_passed: bool
    total_scenarios: int
    passed_scenarios: int
    failed_scenarios: int
    scenario_results: List[ScenarioResult]
    rule_metrics: Dict[str, RuleMetrics]
    benchmark: BenchmarkStats
    limitations_disclaimer: str

    def to_dict(self) -> Dict[str, Any]:
        """Serialize complete validation report."""
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at,
            "overall_passed": self.overall_passed,
            "summary": {
                "total_scenarios": self.total_scenarios,
                "passed_scenarios": self.passed_scenarios,
                "failed_scenarios": self.failed_scenarios,
            },
            "benchmark": self.benchmark.to_dict(),
            "rule_metrics": {k: v.to_dict() for k, v in self.rule_metrics.items()},
            "scenario_results": [r.to_dict() for r in self.scenario_results],
            "limitations_disclaimer": self.limitations_disclaimer,
        }
