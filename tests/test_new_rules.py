"""Unit tests for the 8 new detection rules covering threshold boundaries and benign scenarios."""

from datetime import datetime, timezone
import pytest

from traceproof.detections.audit_log_cleared import AuditLogClearedRule
from traceproof.detections.audit_policy_tampered import AuditPolicyTamperedRule
from traceproof.detections.privileged_group_addition import PrivilegedGroupAdditionRule
from traceproof.detections.scheduled_task_created import ScheduledTaskCreatedRule
from traceproof.detections.service_installed import SuspiciousServiceInstalledRule
from traceproof.detections.special_privilege_assigned import SpecialPrivilegeAssignedRule
from traceproof.detections.suspicious_process_spawn import SuspiciousProcessSpawnRule
from traceproof.detections.user_account_created import UserAccountCreatedRule
from traceproof.models.event import SecurityEvent


def _make_event(
    event_id: str,
    event_type: str,
    action: str,
    user: str = "analyst",
    details: dict = None,
    raw_event: dict = None,
    source_ip: str = "192.168.1.100",
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        event_type=event_type,
        action=action,
        status="success",
        user=user,
        source_ip=source_ip,
        severity="low",
        details=details or {},
        raw_event=raw_event or {},
    )


# ---------------------------------------------------------------------------
# 1. USER-001: Local User Account Created (Event 4720)
# ---------------------------------------------------------------------------
class TestUserAccountCreatedRule:
    def test_at_threshold(self):
        rule = UserAccountCreatedRule(min_accounts_threshold=1)
        ev = _make_event(
            "ev-1", "account", "created", user="admin_bob",
            details={"event_id": 4720, "target_user_name": "backdoor_user", "subject_user_name": "admin_bob"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "USER-001"
        assert alerts[0].details["created_user"] == "backdoor_user"

    def test_below_threshold(self):
        rule = UserAccountCreatedRule(min_accounts_threshold=2)
        ev = _make_event(
            "ev-1", "account", "created", user="admin_bob",
            details={"event_id": 4720, "target_user_name": "backdoor_user"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = UserAccountCreatedRule(min_accounts_threshold=2)
        ev1 = _make_event("ev-1", "account", "created", details={"event_id": 4720, "target_user_name": "user1"})
        ev2 = _make_event("ev-2", "account", "created", details={"event_id": 4720, "target_user_name": "user2"})
        ev3 = _make_event("ev-3", "account", "created", details={"event_id": 4720, "target_user_name": "user3"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_machine_account(self):
        rule = UserAccountCreatedRule(min_accounts_threshold=1)
        ev = _make_event(
            "ev-1", "account", "created", user="SYSTEM",
            details={"event_id": 4720, "target_user_name": "WORKSTATION01$"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 2. GRP-001: User Added to Privileged Group (Event 4732 / 4728)
# ---------------------------------------------------------------------------
class TestPrivilegedGroupAdditionRule:
    def test_at_threshold(self):
        rule = PrivilegedGroupAdditionRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "group", "member_added", user="admin",
            details={"event_id": 4732, "target_group_name": "Administrators", "member_name": "attacker_user"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "GRP-001"
        assert alerts[0].details["member_name"] == "attacker_user"

    def test_below_threshold(self):
        rule = PrivilegedGroupAdditionRule(min_threshold=2)
        ev = _make_event(
            "ev-1", "group", "member_added",
            details={"event_id": 4732, "target_group_name": "Administrators", "member_name": "user1"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = PrivilegedGroupAdditionRule(min_threshold=2)
        ev1 = _make_event("ev-1", "group", "member_added", details={"event_id": 4732, "target_group_name": "Administrators", "member_name": "u1"})
        ev2 = _make_event("ev-2", "group", "member_added", details={"event_id": 4728, "target_group_name": "Domain Admins", "member_name": "u2"})
        ev3 = _make_event("ev-3", "group", "member_added", details={"event_id": 4732, "target_group_name": "Remote Desktop Users", "member_name": "u3"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_standard_group(self):
        rule = PrivilegedGroupAdditionRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "group", "member_added",
            details={"event_id": 4732, "target_group_name": "Marketing Team", "member_name": "alice"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 3. TASK-001: Scheduled Task Persistence (Event 4698)
# ---------------------------------------------------------------------------
class TestScheduledTaskCreatedRule:
    def test_at_threshold(self):
        rule = ScheduledTaskCreatedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "task", "created", user="operator",
            details={
                "event_id": 4698,
                "task_name": "\\UpdaterTask",
                "task_content": "<Exec><Command>powershell.exe</Command><Arguments>-enc JABhID0A</Arguments></Exec>",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "TASK-001"

    def test_below_threshold(self):
        rule = ScheduledTaskCreatedRule(min_threshold=2)
        ev = _make_event(
            "ev-1", "task", "created",
            details={"event_id": 4698, "task_name": "\\Task1", "task_content": "cmd.exe /c whoami"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = ScheduledTaskCreatedRule(min_threshold=2)
        ev1 = _make_event("ev-1", "task", "created", details={"event_id": 4698, "task_name": "\\T1", "task_content": "powershell -nop"})
        ev2 = _make_event("ev-2", "task", "created", details={"event_id": 4698, "task_name": "\\T2", "task_content": "certutil -urlcache"})
        ev3 = _make_event("ev-3", "task", "created", details={"event_id": 4698, "task_name": "\\T3", "task_content": "C:\\Users\\Public\\beacon.exe"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_system_task(self):
        rule = ScheduledTaskCreatedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "task", "created", user="SYSTEM",
            details={
                "event_id": 4698,
                "task_name": "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag",
                "task_content": "<Exec><Command>C:\\Windows\\system32\\defrag.exe</Command><Arguments>-c -h</Arguments></Exec>",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 4. SVC-001: Suspicious Windows Service Installation (Event 7045)
# ---------------------------------------------------------------------------
class TestSuspiciousServiceInstalledRule:
    def test_at_threshold(self):
        rule = SuspiciousServiceInstalledRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "process", "service_installed", user="SYSTEM",
            details={
                "event_id": 7045,
                "service_name": "MaliciousBackdoor",
                "command_line": "C:\\Users\\Public\\malware.exe",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "SVC-001"

    def test_below_threshold(self):
        rule = SuspiciousServiceInstalledRule(min_threshold=2)
        ev = _make_event(
            "ev-1", "process", "service_installed",
            details={"event_id": 7045, "service_name": "Svc1", "command_line": "powershell.exe -w hidden"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = SuspiciousServiceInstalledRule(min_threshold=2)
        ev1 = _make_event("ev-1", "process", "service_installed", details={"event_id": 7045, "service_name": "S1", "command_line": "C:\\Temp\\s1.exe"})
        ev2 = _make_event("ev-2", "process", "service_installed", details={"event_id": 7045, "service_name": "S2", "command_line": "cmd.exe /c start"})
        ev3 = _make_event("ev-3", "process", "service_installed", details={"event_id": 7045, "service_name": "S3", "command_line": "C:\\AppData\\s3.exe"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_system_service(self):
        rule = SuspiciousServiceInstalledRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "process", "service_installed", user="SYSTEM",
            details={
                "event_id": 7045,
                "service_name": "WindowsTrustedInstaller",
                "command_line": "C:\\Windows\\servicing\\TrustedInstaller.exe",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 5. LOG-001: Windows Audit Log Cleared (Event 1102 / 104)
# ---------------------------------------------------------------------------
class TestAuditLogClearedRule:
    def test_at_threshold(self):
        rule = AuditLogClearedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "audit_log", "cleared", user="rogue_admin",
            details={"event_id": 1102, "channel": "Security", "subject_user_name": "rogue_admin"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "LOG-001"
        assert alerts[0].severity == "critical"

    def test_below_threshold(self):
        rule = AuditLogClearedRule(min_threshold=2)
        ev = _make_event("ev-1", "audit_log", "cleared", details={"event_id": 1102})
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = AuditLogClearedRule(min_threshold=2)
        ev1 = _make_event("ev-1", "audit_log", "cleared", details={"event_id": 1102})
        ev2 = _make_event("ev-2", "audit_log", "cleared", details={"event_id": 104})
        ev3 = _make_event("ev-3", "audit_log", "cleared", details={"event_id": 1102})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_unrelated_event(self):
        rule = AuditLogClearedRule(min_threshold=1)
        ev = _make_event("ev-1", "authentication", "logon", details={"event_id": 4624})
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 6. POL-001: Windows Audit Policy Tampered (Event 4719)
# ---------------------------------------------------------------------------
class TestAuditPolicyTamperedRule:
    def test_at_threshold(self):
        rule = AuditPolicyTamperedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "audit_policy", "modified", user="attacker",
            details={"event_id": 4719, "subject_user_name": "attacker", "audit_policy_changes": "Success removed"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "POL-001"

    def test_below_threshold(self):
        rule = AuditPolicyTamperedRule(min_threshold=2)
        ev = _make_event("ev-1", "audit_policy", "modified", details={"event_id": 4719})
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = AuditPolicyTamperedRule(min_threshold=2)
        ev1 = _make_event("ev-1", "audit_policy", "modified", details={"event_id": 4719})
        ev2 = _make_event("ev-2", "audit_policy", "modified", details={"event_id": 4719})
        ev3 = _make_event("ev-3", "audit_policy", "modified", details={"event_id": 4719})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_unrelated_event(self):
        rule = AuditPolicyTamperedRule(min_threshold=1)
        ev = _make_event("ev-1", "network", "connection", details={"event_id": 5156})
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 7. PRIV-001: Special Privileges Assigned (Event 4672)
# ---------------------------------------------------------------------------
class TestSpecialPrivilegeAssignedRule:
    def test_at_threshold(self):
        rule = SpecialPrivilegeAssignedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "privilege", "special_logon", user="compromised_user",
            details={"event_id": 4672, "subject_user_name": "compromised_user", "privilege_list": "SeDebugPrivilege\nSeTcbPrivilege"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "PRIV-001"

    def test_below_threshold(self):
        rule = SpecialPrivilegeAssignedRule(min_threshold=2)
        ev = _make_event(
            "ev-1", "privilege", "special_logon", user="user1",
            details={"event_id": 4672, "subject_user_name": "user1", "privilege_list": "SeDebugPrivilege"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = SpecialPrivilegeAssignedRule(min_threshold=2)
        ev1 = _make_event("ev-1", "privilege", "special_logon", user="u1", details={"event_id": 4672, "subject_user_name": "u1", "privilege_list": "SeDebugPrivilege"})
        ev2 = _make_event("ev-2", "privilege", "special_logon", user="u2", details={"event_id": 4672, "subject_user_name": "u2", "privilege_list": "SeLoadDriverPrivilege"})
        ev3 = _make_event("ev-3", "privilege", "special_logon", user="u3", details={"event_id": 4672, "subject_user_name": "u3", "privilege_list": "SeTakeOwnershipPrivilege"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_system_service_account(self):
        rule = SpecialPrivilegeAssignedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "privilege", "special_logon", user="SYSTEM",
            details={"event_id": 4672, "subject_user_name": "SYSTEM", "privilege_list": "SeDebugPrivilege\nSeTcbPrivilege"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_benign_non_sensitive_privilege(self):
        rule = SpecialPrivilegeAssignedRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "privilege", "special_logon", user="standard_user",
            details={"event_id": 4672, "subject_user_name": "standard_user", "privilege_list": "SeChangeNotifyPrivilege"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# 8. PROC-002: Suspicious Child Process Spawned (Event 4688)
# ---------------------------------------------------------------------------
class TestSuspiciousProcessSpawnRule:
    def test_at_threshold(self):
        rule = SuspiciousProcessSpawnRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "process", "spawn", user="victim_user",
            details={
                "event_id": 4688,
                "parent_process_name": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                "process_name": "C:\\Windows\\System32\\cmd.exe",
                "command_line": "cmd.exe /c powershell -enc dGVzdA==",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 1
        assert alerts[0].rule_id == "PROC-002"

    def test_below_threshold(self):
        rule = SuspiciousProcessSpawnRule(min_threshold=2)
        ev = _make_event(
            "ev-1", "process", "spawn",
            details={"event_id": 4688, "parent_process_name": "excel.exe", "process_name": "powershell.exe"}
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0

    def test_above_threshold(self):
        rule = SuspiciousProcessSpawnRule(min_threshold=2)
        ev1 = _make_event("ev-1", "process", "spawn", details={"event_id": 4688, "parent_process_name": "winword.exe", "process_name": "cmd.exe"})
        ev2 = _make_event("ev-2", "process", "spawn", details={"event_id": 4688, "parent_process_name": "excel.exe", "process_name": "powershell.exe"})
        ev3 = _make_event("ev-3", "process", "spawn", details={"event_id": 4688, "parent_process_name": "mshta.exe", "process_name": "certutil.exe"})
        alerts = rule.evaluate([ev1, ev2, ev3])
        assert len(alerts) == 3

    def test_benign_normal_process_spawn(self):
        rule = SuspiciousProcessSpawnRule(min_threshold=1)
        ev = _make_event(
            "ev-1", "process", "spawn", user="alice",
            details={
                "event_id": 4688,
                "parent_process_name": "C:\\Windows\\explorer.exe",
                "process_name": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                "command_line": "chrome.exe",
            }
        )
        alerts = rule.evaluate([ev])
        assert len(alerts) == 0
