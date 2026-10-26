"""Validation Runner for executing labeled scenarios against the detection engine."""

from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Optional, Sequence, Union
import uuid

from traceproof.detections.engine import DetectionEngine
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent
from traceproof.parser.event_parser import parse_event
from traceproof.parser.exceptions import EventParsingError
from traceproof.validation.metrics import (
    SYNTHETIC_LIMITATION_DISCLAIMER,
    compute_all_rule_metrics,
)
from traceproof.validation.models import (
    BenchmarkStats,
    RuleMetrics,
    ScenarioResult,
    ValidationReport,
    ValidationScenario,
)


class ValidationRunner:
    """Orchestrates deterministic validation testing and metrics collection."""

    def __init__(self, engine: Optional[DetectionEngine] = None):
        self.engine = engine if engine is not None else DetectionEngine()

    def load_scenarios(self, source: Union[str, Path, Sequence[Dict[str, Any]]]) -> List[ValidationScenario]:
        """Load validation scenarios from a JSON file, directory of JSON files, or raw dicts."""
        if isinstance(source, (str, Path)):
            path = Path(source)
            if not path.exists():
                raise FileNotFoundError(f"Scenario path not found: {path}")

            if path.is_dir():
                scenarios: List[ValidationScenario] = []
                for json_file in sorted(path.glob("*.json")):
                    scenarios.extend(self._load_file(json_file))
                return scenarios
            else:
                return self._load_file(path)

        elif isinstance(source, (list, tuple)):
            return [ValidationScenario.from_dict(item) for item in source]

        raise TypeError(f"Unsupported scenario source type: {type(source).__name__}")

    def _load_file(self, file_path: Path) -> List[ValidationScenario]:
        """Helper to parse a single JSON file into ValidationScenario objects."""
        raw_text = file_path.read_text(encoding="utf-8").strip()
        if not raw_text:
            return []
        data = json.loads(raw_text)
        if isinstance(data, list):
            return [ValidationScenario.from_dict(item) for item in data]
        elif isinstance(data, dict):
            return [ValidationScenario.from_dict(data)]
        else:
            raise ValueError(f"Scenario file '{file_path}' must contain a JSON array or object")

    def run_scenario(
        self,
        scenario: ValidationScenario,
        active_rules: Optional[Sequence[str]] = None,
    ) -> ScenarioResult:
        """Execute a single scenario against the detection engine and compare results with ground-truth."""
        valid_events: List[SecurityEvent] = []
        parsing_errors = 0

        for raw_ev in scenario.events:
            try:
                parsed = parse_event(raw_ev)
                valid_events.append(parsed)
            except EventParsingError:
                parsing_errors += 1

        # Evaluate through actual Detection Engine
        detected_alerts = self.engine.evaluate(valid_events, rule_ids=active_rules)

        # Unique triggered rule IDs
        actual_rule_ids = sorted(list(set(a.rule_id for a in detected_alerts)))

        # When active rules are filtered, scope expected detections to the active rules under test
        if active_rules is not None:
            active_set = {r.strip().upper() for r in active_rules}
            expected_scoped = [r for r in scenario.expected_rule_ids if r in active_set]
        else:
            expected_scoped = scenario.expected_rule_ids

        expected_set = set(expected_scoped)
        actual_set = set(actual_rule_ids)

        expected_detections = sorted(list(expected_set & actual_set))
        missed_detections = sorted(list(expected_set - actual_set))
        unexpected_alerts = sorted(list(actual_set - expected_set))

        passed = (expected_set == actual_set)

        if passed:
            if expected_detections:
                explanation = f"Confirmed expected detection(s): {', '.join(expected_detections)}"
            else:
                explanation = "Correct negative outcome (no alerts fired as expected)"
        else:
            mismatch_parts = []
            if missed_detections:
                mismatch_parts.append(f"Missed expected detection(s): {', '.join(missed_detections)}")
            if unexpected_alerts:
                mismatch_parts.append(f"Generated unexpected alert(s): {', '.join(unexpected_alerts)}")
            explanation = "MISMATCH: " + "; ".join(mismatch_parts)

        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            name=scenario.name,
            target_rule=scenario.target_rule,
            scenario_type=scenario.scenario_type,
            expected_rule_ids=scenario.expected_rule_ids,
            actual_rule_ids=actual_rule_ids,
            passed=passed,
            expected_detections=expected_detections,
            missed_detections=missed_detections,
            unexpected_alerts=unexpected_alerts,
            explanation=explanation,
            events_count=len(scenario.events),
            valid_events_count=len(valid_events),
            parsing_errors_count=parsing_errors,
            alerts=detected_alerts,
        )

    def run_suite(
        self,
        scenarios: Sequence[ValidationScenario],
        rule_filter: Optional[str] = None,
    ) -> ValidationReport:
        """Execute a suite of validation scenarios and compute performance metrics.

        Args:
            scenarios: Scenarios to evaluate.
            rule_filter: Optional rule ID filter (e.g., 'AUTH-001').
        """
        target_rule = rule_filter.strip().upper() if rule_filter else None

        filtered_scenarios: List[ValidationScenario] = []
        for sc in scenarios:
            if target_rule:
                if sc.target_rule == target_rule or target_rule in sc.expected_rule_ids:
                    filtered_scenarios.append(sc)
            else:
                filtered_scenarios.append(sc)

        active_rule_ids = [target_rule] if target_rule else None

        t0 = time.perf_counter()
        results: List[ScenarioResult] = []
        total_events = 0
        valid_events = 0

        for sc in filtered_scenarios:
            res = self.run_scenario(sc, active_rules=active_rule_ids)
            results.append(res)
            total_events += res.events_count
            valid_events += res.valid_events_count

        t1 = time.perf_counter()
        duration = max(t1 - t0, 0.000001)
        throughput = total_events / duration

        # Host environment details
        env_info = {
            "os": platform.system(),
            "os_release": platform.release(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "processor": platform.processor() or platform.machine(),
        }

        benchmark = BenchmarkStats(
            total_scenarios=len(results),
            total_events=total_events,
            valid_events=valid_events,
            duration_seconds=duration,
            throughput_events_per_sec=throughput,
            environment=env_info,
        )

        # Rules map for metrics
        registered_rules = {r.rule_id: r.rule_name for r in self.engine.rules}
        if target_rule and target_rule in registered_rules:
            rules_for_metrics = {target_rule: registered_rules[target_rule]}
        else:
            rules_for_metrics = registered_rules

        rule_metrics = compute_all_rule_metrics(rules_for_metrics, results)

        passed_count = sum(1 for r in results if r.passed)
        failed_count = len(results) - passed_count
        overall_passed = (failed_count == 0)

        report_id = f"VAL-{uuid.uuid4().hex[:10].upper()}"
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return ValidationReport(
            report_id=report_id,
            generated_at=generated_at,
            overall_passed=overall_passed,
            total_scenarios=len(results),
            passed_scenarios=passed_count,
            failed_scenarios=failed_count,
            scenario_results=results,
            rule_metrics=rule_metrics,
            benchmark=benchmark,
            limitations_disclaimer=SYNTHETIC_LIMITATION_DISCLAIMER,
        )
