"""Detection Rule AUTH-001: Suspicious Authentication Sequence."""

from collections import defaultdict
from datetime import timezone
from typing import Any, Dict, List, Sequence, Set, Tuple

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class SuspiciousAuthSequenceRule(BaseDetectionRule):
    """Detection Rule AUTH-001: Suspicious Authentication Sequence.

    Conditions:
    1. At least 5 failed authentication attempts (configurable).
    2. The failures refer to the same username and source IP.
    3. The relevant failures occur within a configurable 60-second window.
    4. A successful authentication for the same username and source IP occurs
       within 5 minutes (300 seconds) after the relevant failures.
    """

    rule_id = "AUTH-001"
    rule_name = "Suspicious Authentication Sequence"
    description = (
        "Multiple failed authentication attempts were observed within a short window, "
        "followed by a successful login from the same user and source IP."
    )
    intended_purpose = (
        "Detect potential credential compromise or brute-force success by correlating a "
        "burst of failed authentication attempts with a subsequent successful login."
    )
    mitre_attack = {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
        "tactic": "Credential Access",
        "subtechnique": "T1110.001",
    }
    attack_tactic = "Credential Access"
    attack_technique = "Password Guessing"
    attack_subtechnique = "T1110.001"
    required_event_ids = (4625, 4624)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TargetUserName", "IpAddress", "LogonType", "Status", "SubStatus")
    required_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "action",
        "status",
        "user",
        "source_ip",
    )
    known_limitations = (
        "Does not detect Kerberos pre-authentication failures (Event 4771); requires NTLM/logon "
        "Event 4625 and 4624. Cannot correlate if IP address is unpopulated (e.g. local console logons)."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_failures: int = 5,
        failure_window_seconds: float = 60.0,
        success_window_seconds: float = 300.0,
        severity: str = "medium",
    ):
        self.min_failures = int(min_failures)
        self.failure_window_seconds = float(failure_window_seconds)
        self.success_window_seconds = float(success_window_seconds)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        """Return configured thresholds."""
        return {
            "min_failures": self.min_failures,
            "failure_window_seconds": self.failure_window_seconds,
            "success_window_seconds": self.success_window_seconds,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate events against the suspicious authentication sequence logic."""
        if not events:
            return []

        # Step 1: Filter and validate events safely
        valid_auth_events: List[SecurityEvent] = []
        for ev in events:
            if not isinstance(ev, SecurityEvent):
                continue
            # Must be an authentication login/logon event with non-empty user and IP
            if (
                ev.event_type == "authentication"
                and ev.action in ("login", "logon")
                and ev.status in ("failure", "success")
                and ev.user
                and ev.user.strip()
                and ev.source_ip
                and ev.source_ip.strip()
                and ev.timestamp is not None
            ):
                valid_auth_events.append(ev)

        if not valid_auth_events:
            return []

        # Step 2: Group strictly by (user, source_ip)
        grouped: Dict[Tuple[str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in valid_auth_events:
            key = (ev.user.strip(), ev.source_ip.strip())
            grouped[key].append(ev)

        alerts: List[Alert] = []

        # Step 3: Process each entity group chronologically
        for (username, source_ip), entity_events in grouped.items():
            # Process strictly by timestamp, then event_id
            entity_events.sort(key=lambda x: (x.timestamp, x.event_id))

            # Track consumed failure event IDs to avoid repeated alerting on the same cluster
            consumed_failures: Set[str] = set()

            for idx, ev in enumerate(entity_events):
                if ev.status != "success":
                    continue

                t_success = ev.timestamp

                # Find unconsumed failures preceding this success
                prior_failures = [
                    f
                    for f in entity_events[:idx]
                    if f.status == "failure"
                    and f.event_id not in consumed_failures
                    and f.timestamp <= t_success
                ]

                if len(prior_failures) < self.min_failures:
                    continue

                # Search backwards for a valid failure cluster ending within success_window
                matched_cluster: List[SecurityEvent] = []
                for anchor_idx in range(len(prior_failures) - 1, -1, -1):
                    anchor_fail = prior_failures[anchor_idx]
                    succ_delta = (t_success - anchor_fail.timestamp).total_seconds()

                    if succ_delta < 0:
                        continue
                    if succ_delta > self.success_window_seconds:
                        break

                    # Collect all failures in [anchor_fail.timestamp - failure_window, anchor_fail.timestamp]
                    cluster_candidates = [
                        f
                        for f in prior_failures[: anchor_idx + 1]
                        if 0 <= (anchor_fail.timestamp - f.timestamp).total_seconds() <= self.failure_window_seconds
                    ]

                    if len(cluster_candidates) >= self.min_failures:
                        matched_cluster = cluster_candidates
                        break

                if not matched_cluster:
                    continue

                # Alert criteria satisfied
                first_fail = matched_cluster[0]
                last_fail = matched_cluster[-1]
                fail_span = (last_fail.timestamp - first_fail.timestamp).total_seconds()
                succ_delta = (t_success - last_fail.timestamp).total_seconds()
                failures_count = len(matched_cluster)

                supporting_event_ids = [f.event_id for f in matched_cluster] + [ev.event_id]

                observed_window = {
                    "first_failure_time": first_fail.timestamp.astimezone(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "last_failure_time": last_fail.timestamp.astimezone(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "success_time": t_success.astimezone(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "failure_window_duration_seconds": round(fail_span, 2),
                    "success_delay_seconds": round(succ_delta, 2),
                }

                configured_thresholds = {
                    "min_failures": self.min_failures,
                    "failure_window_seconds": self.failure_window_seconds,
                    "success_window_seconds": self.success_window_seconds,
                }

                explanation = (
                    f"Observed {failures_count} failed authentication attempts within "
                    f"{fail_span:.1f}s (configured threshold: {self.failure_window_seconds:.0f}s) "
                    f"followed by a successful login within {succ_delta:.1f}s "
                    f"(configured threshold: {self.success_window_seconds:.0f}s) "
                    f"for user '{username}' from source IP '{source_ip}'."
                )

                rec_action = (
                    f"Investigate potential credential stuffing or brute force activity. "
                    f"Verify whether the successful login from source IP {source_ip} was authorized "
                    f"by user '{username}', review user session activity following authentication, "
                    f"and check for similar patterns across other accounts."
                )

                alert = Alert.create(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=f"Suspicious Authentication Sequence for {username} from {source_ip}",
                    severity=self.severity,
                    description=self.description,
                    explanation=explanation,
                    username=username,
                    source_ip=source_ip,
                    triggered_at=t_success,
                    observed_time_window=observed_window,
                    configured_thresholds=configured_thresholds,
                    observed_failures_count=failures_count,
                    supporting_event_ids=supporting_event_ids,
                    recommended_action=rec_action,
                )

                alerts.append(alert)

                # Mark cluster failures as consumed
                for f in matched_cluster:
                    consumed_failures.add(f.event_id)

        return alerts
