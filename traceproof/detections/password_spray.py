"""Detection Rule AUTH-002: Password Spraying Indicator."""

from collections import defaultdict
from datetime import timezone
from typing import Any, Dict, List, Sequence, Set, Tuple

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class PasswordSprayingRule(BaseDetectionRule):
    """Detection Rule AUTH-002: Password Spraying Indicator.

    Conditions:
    1. Failed authentication attempts only.
    2. Originating from the exact same source IP.
    3. Targeting at least 5 distinct usernames (configurable).
    4. Occurring within a configurable 5-minute (300 seconds) window.
    """

    rule_id = "AUTH-002"
    rule_name = "Password Spraying Indicator"
    description = (
        "Observed failed login attempts against multiple distinct usernames from a single "
        "source IP within a short window. This is an indicator of potential password spraying "
        "requiring investigation; it may also result from misconfigured multi-user automation "
        "or vulnerability scanning."
    )
    intended_purpose = (
        "Detect single-source failed authentication attempts targeting multiple distinct user "
        "accounts within a short window, indicative of horizontal password spraying or credential stuffing."
    )
    mitre_attack = {
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
        "tactic": "Credential Access",
        "subtechnique": "T1110.003",
    }
    attack_tactic = "Credential Access"
    attack_technique = "Password Spraying"
    attack_subtechnique = "T1110.003"
    required_event_ids = (4625,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TargetUserName", "IpAddress", "Status", "SubStatus")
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
        "Does not detect slow-and-low password sprays spaced beyond 300 seconds or distributed across "
        "multiple rotating IP addresses."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_distinct_users: int = 5,
        window_seconds: float = 300.0,
        severity: str = "medium",
    ):
        self.min_distinct_users = int(min_distinct_users)
        self.window_seconds = float(window_seconds)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        """Return configured thresholds."""
        return {
            "min_distinct_users": self.min_distinct_users,
            "window_seconds": self.window_seconds,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate events against password spraying logic."""
        if not events:
            return []

        # Step 1: Filter and validate required fields safely
        valid_failures: List[SecurityEvent] = []
        for ev in events:
            if not isinstance(ev, SecurityEvent):
                continue
            if (
                ev.event_type == "authentication"
                and ev.action in ("login", "logon")
                and ev.status == "failure"
                and ev.user
                and ev.user.strip()
                and ev.source_ip
                and ev.source_ip.strip()
                and ev.timestamp is not None
            ):
                valid_failures.append(ev)

        if not valid_failures:
            return []

        # Step 2: Group strictly by source_ip
        grouped: Dict[str, List[SecurityEvent]] = defaultdict(list)
        for ev in valid_failures:
            grouped[ev.source_ip.strip()].append(ev)

        alerts: List[Alert] = []

        # Step 3: Process each source IP group chronologically
        for source_ip, ip_events in grouped.items():
            ip_events.sort(key=lambda x: (x.timestamp, x.event_id))

            consumed_event_ids: Set[str] = set()

            for i in range(len(ip_events)):
                start_event = ip_events[i]
                if start_event.event_id in consumed_event_ids:
                    continue

                # Find all unconsumed events in [start_event.timestamp, start_event.timestamp + window_seconds]
                cluster: List[SecurityEvent] = []
                distinct_users: Set[str] = set()

                for j in range(i, len(ip_events)):
                    candidate = ip_events[j]
                    if candidate.event_id in consumed_event_ids:
                        continue

                    delta = (candidate.timestamp - start_event.timestamp).total_seconds()
                    if delta > self.window_seconds:
                        break

                    cluster.append(candidate)
                    distinct_users.add(candidate.user.strip())

                # Check if threshold satisfied
                if len(distinct_users) >= self.min_distinct_users:
                    first_ev = cluster[0]
                    last_ev = cluster[-1]
                    duration = (last_ev.timestamp - first_ev.timestamp).total_seconds()
                    supporting_ids = [ev.event_id for ev in cluster]

                    sorted_users = sorted(list(distinct_users))
                    user_label = (
                        f"multiple ({len(distinct_users)} users: {', '.join(sorted_users[:3])}"
                        f"{'...' if len(sorted_users) > 3 else ''})"
                    )

                    observed_window = {
                        "first_failure_time": first_ev.timestamp.astimezone(timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "last_failure_time": last_ev.timestamp.astimezone(timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "duration_seconds": round(duration, 2),
                        "distinct_users_count": len(distinct_users),
                        "distinct_users": sorted_users,
                    }

                    explanation = (
                        f"Observed {len(cluster)} failed login attempts targeting "
                        f"{len(distinct_users)} distinct usernames within {duration:.1f}s "
                        f"(configured threshold: >= {self.min_distinct_users} users in {self.window_seconds:.0f}s) "
                        f"from source IP '{source_ip}'."
                    )

                    rec_action = (
                        f"Investigate potential horizontal password spraying or automated credential "
                        f"testing from source IP {source_ip}. Verify whether targeted accounts share common "
                        f"weak passwords or authentication policies, review firewall logs for additional scanning "
                        f"from this IP, and check if any targeted account subsequently logged in successfully."
                    )

                    alert = Alert.create(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        title=f"Password Spraying Indicator from {source_ip}",
                        severity=self.severity,
                        description=self.description,
                        explanation=explanation,
                        username=user_label,
                        source_ip=source_ip,
                        triggered_at=last_ev.timestamp,
                        observed_time_window=observed_window,
                        configured_thresholds=self.thresholds,
                        observed_failures_count=len(cluster),
                        supporting_event_ids=supporting_ids,
                        recommended_action=rec_action,
                    )

                    alerts.append(alert)

                    # Consume events to avoid overlapping alert spam
                    for ev in cluster:
                        consumed_event_ids.add(ev.event_id)

        return alerts
