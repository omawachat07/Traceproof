"""Detection Rule AUTH-003: Distributed Authentication Attempts."""

from collections import defaultdict
from datetime import timezone
from typing import Any, Dict, List, Sequence, Set, Tuple

from traceproof.detections.base import BaseDetectionRule
from traceproof.models.alert import Alert
from traceproof.models.event import SecurityEvent


class DistributedAuthAttemptsRule(BaseDetectionRule):
    """Detection Rule AUTH-003: Distributed Authentication Attempts.

    Conditions:
    1. Failed authentication attempts only.
    2. Targeting the exact same username.
    3. At least 5 failed login attempts (configurable).
    4. Originating from at least 3 distinct source IP addresses (configurable).
    5. Occurring within a configurable 5-minute (300 seconds) window.
    """

    rule_id = "AUTH-003"
    rule_name = "Distributed Authentication Attempts"
    description = (
        "Repeated failed authentication attempts against a single user account were detected "
        "across multiple source IP addresses. This activity requires context: it may indicate a "
        "distributed botnet brute-force attack, or benign activity such as user travel across mobile "
        "networks, proxy/VPN pool rotation, or misconfigured corporate VPN gateways."
    )
    intended_purpose = (
        "Detect distributed brute-force or credential stuffing attempts targeting a single "
        "account from multiple source IP addresses within a short timeframe."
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
    required_event_ids = (4625,)
    data_sources = ("Windows Security Event Log",)
    fields_read = ("TargetUserName", "IpAddress", "Status")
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
        "Does not correlate attacks where attacker rotates user accounts concurrently with IP rotation; "
        "cannot distinguish mobile IP roaming from distributed brute-force without external GeoIP/ASN intelligence."
    )
    status = "unit-tested"

    def __init__(
        self,
        min_failures: int = 5,
        min_distinct_ips: int = 3,
        window_seconds: float = 300.0,
        severity: str = "high",
    ):
        self.min_failures = int(min_failures)
        self.min_distinct_ips = int(min_distinct_ips)
        self.window_seconds = float(window_seconds)
        self.severity = str(severity).lower()

    @property
    def thresholds(self) -> Dict[str, Any]:
        """Return configured thresholds."""
        return {
            "min_failures": self.min_failures,
            "min_distinct_ips": self.min_distinct_ips,
            "window_seconds": self.window_seconds,
        }

    def evaluate(self, events: Sequence[SecurityEvent]) -> List[Alert]:
        """Evaluate events against distributed authentication logic."""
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

        # Step 2: Group strictly by user (never combine unrelated identities)
        grouped: Dict[str, List[SecurityEvent]] = defaultdict(list)
        for ev in valid_failures:
            grouped[ev.user.strip()].append(ev)

        alerts: List[Alert] = []

        # Step 3: Process each user group chronologically
        for username, user_events in grouped.items():
            user_events.sort(key=lambda x: (x.timestamp, x.event_id))

            consumed_event_ids: Set[str] = set()

            for i in range(len(user_events)):
                start_event = user_events[i]
                if start_event.event_id in consumed_event_ids:
                    continue

                cluster: List[SecurityEvent] = []
                distinct_ips: Set[str] = set()

                for j in range(i, len(user_events)):
                    candidate = user_events[j]
                    if candidate.event_id in consumed_event_ids:
                        continue

                    delta = (candidate.timestamp - start_event.timestamp).total_seconds()
                    if delta > self.window_seconds:
                        break

                    cluster.append(candidate)
                    distinct_ips.add(candidate.source_ip.strip())

                # Check if both failure count AND distinct IP thresholds are satisfied
                if (
                    len(cluster) >= self.min_failures
                    and len(distinct_ips) >= self.min_distinct_ips
                ):
                    first_ev = cluster[0]
                    last_ev = cluster[-1]
                    duration = (last_ev.timestamp - first_ev.timestamp).total_seconds()
                    supporting_ids = [ev.event_id for ev in cluster]

                    sorted_ips = sorted(list(distinct_ips))
                    ip_label = (
                        f"multiple ({len(distinct_ips)} IPs: {', '.join(sorted_ips[:3])}"
                        f"{'...' if len(sorted_ips) > 3 else ''})"
                    )

                    observed_window = {
                        "first_failure_time": first_ev.timestamp.astimezone(timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "last_failure_time": last_ev.timestamp.astimezone(timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "duration_seconds": round(duration, 2),
                        "distinct_ips_count": len(distinct_ips),
                        "distinct_ips": sorted_ips,
                    }

                    explanation = (
                        f"Observed {len(cluster)} failed login attempts against user '{username}' "
                        f"originating from {len(distinct_ips)} distinct source IPs within {duration:.1f}s "
                        f"(configured thresholds: >= {self.min_failures} failures from >= {self.min_distinct_ips} IPs in {self.window_seconds:.0f}s)."
                    )

                    rec_action = (
                        f"Inspect threat reputation of involved source IPs ({', '.join(sorted_ips[:5])}). "
                        f"Verify with user '{username}' whether any legitimate access attempts were made from "
                        f"external locations, enforce MFA, and monitor for subsequent successful logins from any of these IPs."
                    )

                    alert = Alert.create(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        title=f"Distributed Authentication Attempts for {username}",
                        severity=self.severity,
                        description=self.description,
                        explanation=explanation,
                        username=username,
                        source_ip=ip_label,
                        triggered_at=last_ev.timestamp,
                        observed_time_window=observed_window,
                        configured_thresholds=self.thresholds,
                        observed_failures_count=len(cluster),
                        supporting_event_ids=supporting_ids,
                        recommended_action=rec_action,
                    )

                    alerts.append(alert)

                    # Mark events consumed for this alert cluster
                    for ev in cluster:
                        consumed_event_ids.add(ev.event_id)

        return alerts
