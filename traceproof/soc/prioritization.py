"""Alert Queue Prioritization Engine for TraceProof SOC Operations.

Distinguishes operational queue priority (P1-P4) from the detector's intrinsic severity.
Generates evidence-backed explanations for triage queue ordering without claiming certainty
of malicious intent.
"""

from typing import Tuple

from traceproof.models.alert import Alert


# Privileged account names that escalate priority upon successful compromise
ADMIN_ACCOUNT_KEYWORDS = {
    "admin",
    "administrator",
    "root",
    "sysadmin",
    "svc_",
    "service",
    "secops",
    "it_admin",
}


def is_privileged_account(username: str) -> bool:
    """Check if the account name matches common administrative or service account patterns."""
    user_lower = username.lower().strip()
    return any(keyword in user_lower for keyword in ADMIN_ACCOUNT_KEYWORDS)


def calculate_alert_priority(alert: Alert) -> Tuple[str, str]:
    """Calculate operational queue priority (P1-P4) and an evidence-backed justification.

    Priority Levels:
    - P1 (Critical): High-impact post-compromise indicator (e.g. shadow copy deletion)
      or successful brute-force against administrative/service identities.
    - P2 (High): Broad attack footprint (large spray/distributed source count) or ingress tool staging.
    - P3 (Medium): Baseline alert matching configured rule threshold against standard user account.
    - P4 (Low): Informational or lower-urgency activity requiring routine triage.

    Returns:
        Tuple of (priority_label, priority_reason)
    """
    rule_id = alert.rule_id.upper()
    obs = alert.observed_time_window or {}

    # 1. PROC-001 rules
    if rule_id == "PROC-001":
        matched = str(obs.get("matched_indicator", "")).lower()
        if "delete shadows" in matched or "vssadmin" in matched:
            return (
                "P1",
                "High-impact system recovery inhibition indicator (Volume Shadow Copy deletion) observed.",
            )
        elif "-urlcache" in matched or "certutil" in matched:
            return (
                "P2",
                "External ingress tool transfer flag (-urlcache) observed in command line.",
            )
        else:
            return (
                "P3",
                f"Obfuscated execution parameter ('{matched}') observed requiring analytical review.",
            )

    # 2. AUTH-001 rules (Brute-Force followed by Success)
    elif rule_id == "AUTH-001":
        if is_privileged_account(alert.username):
            return (
                "P1",
                f"Successful authentication following repeated failures against privileged identity '{alert.username}'.",
            )
        return (
            "P3",
            f"Successful authentication following {alert.observed_failures_count} failures on user account '{alert.username}'.",
        )

    # 3. AUTH-002 rules (Password Spraying)
    elif rule_id == "AUTH-002":
        targeted_count = obs.get("distinct_users_count", 0)
        if targeted_count >= 6:
            return (
                "P2",
                f"High-volume horizontal password spray targeting {targeted_count} distinct user accounts from {alert.source_ip}.",
            )
        return (
            "P3",
            f"Horizontal password spray targeting {targeted_count} accounts from single source IP {alert.source_ip}.",
        )

    # 4. AUTH-003 rules (Distributed Authentication)
    elif rule_id == "AUTH-003":
        ip_count = obs.get("distinct_ips_count", 0)
        if ip_count >= 4 or is_privileged_account(alert.username):
            return (
                "P2",
                f"Coordinated distributed attack from {ip_count} distinct source IPs against '{alert.username}'.",
            )
        return (
            "P3",
            f"Distributed authentication burst from {ip_count} distinct source IPs against '{alert.username}'.",
        )

    # Default fallback
    sev = alert.severity.lower()
    if sev == "critical":
        return ("P1", "Detector assigned critical severity based on rule matching.")
    elif sev == "high":
        return ("P2", "Detector assigned high severity based on rule matching.")
    elif sev == "medium":
        return ("P3", "Detector assigned medium severity based on rule matching.")
    return ("P4", "Detector assigned informational or low severity.")
