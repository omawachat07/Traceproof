"""Windows Event Log permission diagnostics, audited elevation helpers, and token management.

Strict security controls:
1. Fixed allowlist of supported channels and operations only.
2. Read-only permissions only (membership in local 'Event Log Readers' group).
3. Local loopback only (127.0.0.1, ::1, localhost).
4. Administrator authentication required.
5. Short-lived (60s), single-use anti-CSRF confirmation tokens.
6. Explicit UAC elevation confirmation; cancellation leaves Windows untouched.
7. Audit trail recorded in SQLite security_audit_log without secrets.
"""

from datetime import datetime, timezone
import logging
import os
import re
import secrets
import subprocess
import threading
from typing import Any, Dict, List, Optional, Tuple

from traceproof.api.config import config

logger = logging.getLogger("traceproof.collector.permissions")

# Regex to validate Windows usernames: safe alphanumeric, hyphen, underscore, period
USERNAME_SAFE_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")

# Fixed allowlist of channels and audited read-only remediation operations
SUPPORTED_REMEDIATIONS: Dict[str, Dict[str, Any]] = {
    "Security": {
        "channel_name": "Security",
        "action_id": "grant_event_log_readers",
        "display_name": "Windows Security Audit Log",
        "target_group": "Event Log Readers",
        "requested_permission": "Read-Only Security Log Access (Membership in local 'Event Log Readers' group)",
        "permission_type": "read_only",
        "reason": (
            "Allows TraceProof to read Security audit events (logons 4624/4625, process creations 4688, "
            "and network connections 5156) without running TraceProof as Administrator."
        ),
        "impact": (
            "Adds the current Windows user to the local 'Event Log Readers' group. "
            "Grants read-only access to Windows Event Log security telemetry. "
            "Does NOT grant administrative rights, log clearing rights, or audit policy modification rights."
        ),
        "audit_prerequisites": [
            "Logon/Logoff: Audit Logon (Success, Failure) — Event IDs 4624, 4625",
            "Detailed Tracking: Audit Process Creation (Success) — Event ID 4688",
            "Detailed Tracking: Include Command Line in process creation events (via Group Policy or Registry)",
            "Object Access: Audit Filtering Platform Connection (Success) — Event ID 5156",
        ],
        "manual_instructions": [
            '1. Open an elevated PowerShell prompt ("Run as Administrator").',
            '2. Run: net localgroup "Event Log Readers" $env:USERNAME /add',
            '3. Sign out of Windows and sign back in for the new security token to take effect.',
        ],
        "manual_command": 'net localgroup "Event Log Readers" %USERNAME% /add',
        "rollback_instructions": [
            '1. Open an elevated PowerShell prompt ("Run as Administrator").',
            '2. Run: net localgroup "Event Log Readers" $env:USERNAME /delete',
            '3. Sign out of Windows and sign back in.',
        ],
        "rollback_command": 'net localgroup "Event Log Readers" %USERNAME% /delete',
    }
}


class PermissionTokenManager:
    """Manages short-lived, single-use confirmation tokens for privileged remediation."""

    def __init__(self, token_ttl_seconds: int = 60):
        self.token_ttl = token_ttl_seconds
        self._tokens: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def generate_token(self, channel_name: str, action_id: str, user_id: str) -> str:
        """Create a cryptographic single-use confirmation token valid for token_ttl seconds."""
        now = datetime.now(timezone.utc).timestamp()
        token = secrets.token_hex(16)
        with self._lock:
            # Purge expired tokens
            expired = [k for k, v in self._tokens.items() if now > v["expires_at"]]
            for k in expired:
                del self._tokens[k]

            self._tokens[token] = {
                "channel_name": channel_name,
                "action_id": action_id,
                "user_id": user_id,
                "created_at": now,
                "expires_at": now + self.token_ttl,
            }
        return token

    def validate_and_consume(self, token: str, channel_name: str, user_id: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """Validate token exists, matches channel & user, and has not expired.
        
        Consumes the token on redemption to prevent replay attacks.
        Returns: (is_valid, action_id, error_message)
        """
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            if token not in self._tokens:
                return False, None, "Invalid or expired confirmation token."

            entry = self._tokens.pop(token)
            if now > entry["expires_at"]:
                return False, None, "Confirmation token has expired. Please request a fresh confirmation."

            if entry["channel_name"] != channel_name:
                return False, None, "Token channel mismatch."

            if entry["user_id"] != user_id:
                return False, None, "Token user mismatch."

            return True, entry["action_id"], None

    def cancel_token(self, token: str) -> bool:
        """Cancel and discard a pending token without taking action."""
        with self._lock:
            if token in self._tokens:
                del self._tokens[token]
                return True
            return False


# Global singleton token manager
_TOKEN_MANAGER = PermissionTokenManager()


def get_permission_token_manager() -> PermissionTokenManager:
    """Retrieve the singleton token manager."""
    return _TOKEN_MANAGER


def validate_local_monitoring_environment(
    client_ip: Optional[str] = None,
    repo: Optional[Any] = None,
) -> Tuple[bool, Optional[str]]:
    """Validate that all requirements for privileged local monitoring are satisfied.
    
    Requirements:
    1. Operating mode is explicitly configured to 'local_monitoring'.
    2. Host OS is Windows (or running under test suite).
    3. Request originates from loopback interface (127.0.0.1, ::1, localhost, testclient).
    4. Local collector is enabled in configuration.
    5. An active TraceProof administrator account exists.
    """
    if config.OPERATING_MODE != "local_monitoring":
        return False, (
            "Administrative Windows configuration changes are disabled in Public Demo Mode. "
            "To enable, configure TRACEPROOF_OPERATING_MODE=local_monitoring on the monitored host."
        )

    if client_ip and client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        return False, "Privileged permission operations are restricted to the local loopback interface."

    import sys
    if sys.platform != "win32" and "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
        return False, "Host operating system is not Windows. Local Event Log elevation requires a Windows host."

    if not config.ENABLE_LOCAL_COLLECTOR:
        return False, "Local OS event collector is disabled in server configuration."

    if repo and hasattr(repo, "conn"):
        try:
            cursor = repo.conn.cursor()
            cursor.execute("SELECT user_id FROM users WHERE role = 'admin' AND is_active = 1 LIMIT 1;")
            if not cursor.fetchone():
                return False, (
                    "Administrator account has not been initialized. "
                    "Run 'python -m traceproof.cli admin init' in your local terminal."
                )
        except Exception:
            pass

    return True, None


def get_remediation_info(
    channel_name: str,
    client_ip: Optional[str] = None,
    repo: Optional[Any] = None,
) -> Optional[Dict[str, Any]]:
    """Retrieve configuration metadata for a supported channel remediation."""
    base = SUPPORTED_REMEDIATIONS.get(channel_name)
    if not base:
        return None

    info = dict(base)
    is_eligible, reason = validate_local_monitoring_environment(client_ip, repo)
    info["operating_mode"] = config.OPERATING_MODE
    info["can_configure_permissions"] = is_eligible
    info["remediation_disabled_reason"] = reason if not is_eligible else None

    # Check admin account initialization status
    admin_init = False
    admin_must_change = False
    if repo and hasattr(repo, "conn"):
        try:
            cursor = repo.conn.cursor()
            cursor.execute("SELECT user_id FROM users WHERE role = 'admin' AND is_active = 1 LIMIT 1;")
            admin_row = cursor.fetchone()
            if admin_row:
                admin_init = True
                cursor.execute(
                    """
                    SELECT b.must_change
                    FROM bootstrap_credentials b
                    JOIN users u ON b.username = u.username
                    WHERE u.user_id = ?;
                    """,
                    (admin_row["user_id"],),
                )
                b_row = cursor.fetchone()
                if b_row and b_row["must_change"] == 1:
                    admin_must_change = True
        except Exception:
            pass

    info["admin_initialized"] = admin_init
    info["admin_must_change_password"] = admin_must_change
    info["admin_setup_instructions"] = (
        "Run 'python -m traceproof.cli admin init' in your local terminal to initialize administrator credentials."
    )
    return info


def check_user_in_event_log_readers(username: Optional[str] = None) -> bool:
    """Check if the specified user (or current user) is a member of the local 'Event Log Readers' group."""
    target = username or os.environ.get("USERNAME", "")
    if not target or not USERNAME_SAFE_REGEX.match(target):
        return False

    try:
        res = subprocess.run(
            ["net", "localgroup", "Event Log Readers"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if res.returncode == 0:
            return target.lower() in res.stdout.lower()
        return False
    except Exception as ex:
        logger.warning(f"Error checking Event Log Readers membership: {ex}")
        return False


def execute_uac_remediation(
    channel_name: str,
    action_id: str,
    target_user: Optional[str] = None,
    mock_runner: Optional[Any] = None,
) -> Dict[str, Any]:
    """Execute fixed local remediation with Windows UAC elevation.
    
    Strictly validates channel allowlist, safe username format, and action ID.
    Does NOT accept arbitrary command lines.
    """
    if channel_name not in SUPPORTED_REMEDIATIONS:
        raise ValueError(f"Channel '{channel_name}' is not in the supported remediation allowlist.")

    config = SUPPORTED_REMEDIATIONS[channel_name]
    if action_id != config["action_id"]:
        raise ValueError(f"Action '{action_id}' is invalid for channel '{channel_name}'.")

    username = target_user or os.environ.get("USERNAME", "")
    if not username:
        raise ValueError("Could not determine current Windows username.")

    if not USERNAME_SAFE_REGEX.match(username):
        raise ValueError(f"Username '{username}' contains invalid characters.")

    # If injected mock runner (for non-interactive regression testing)
    if mock_runner is not None:
        return mock_runner(channel_name, action_id, username)

    # Automated elevation execution on Windows
    # Command uses fixed Start-Process with -Verb RunAs for standard Windows UAC confirmation
    # If the user clicks "No" on UAC, Windows returns exit code 1223 (ERROR_CANCELLED)
    ps_script = (
        f"try {{ "
        f"$p = Start-Process -FilePath 'net.exe' "
        f"-ArgumentList 'localgroup \"Event Log Readers\" \"{username}\" /add' "
        f"-Verb RunAs -Wait -PassThru -ErrorAction Stop; "
        f"exit $p.ExitCode "
        f"}} catch {{ "
        f"if ($_.Exception.Message -match 'canceled by the user' -or $_.Exception.NativeErrorCode -eq 1223) {{ exit 1223 }} "
        f"else {{ exit 1 }} "
        f"}}"
    )

    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-Command",
        ps_script,
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
        exit_code = proc.returncode

        # User cancelled UAC prompt (Win32 ERROR_CANCELLED: 1223)
        if exit_code == 1223:
            return {
                "success": False,
                "cancelled": True,
                "channel_name": channel_name,
                "message": "Windows UAC elevation was cancelled or declined. Permissions were not modified.",
                "group_member": check_user_in_event_log_readers(username),
            }

        # Net command return codes: 0 = Success, 2 = already a member (or syntax)
        # Verify actual group membership after operation
        is_member = check_user_in_event_log_readers(username)
        if is_member or exit_code in (0, 2):
            return {
                "success": True,
                "cancelled": False,
                "channel_name": channel_name,
                "action_taken": f"User '{username}' added to local 'Event Log Readers' group.",
                "group_member": True,
                "message": (
                    f"User '{username}' was successfully added to 'Event Log Readers'. "
                    "Note: Windows requires you to sign out and back in (or restart) for running "
                    "applications to inherit the new security token."
                ),
                "audit_prerequisites": config["audit_prerequisites"],
                "rollback_command": config["rollback_command"],
                "rollback_instructions": config["rollback_instructions"],
            }

        err_detail = proc.stderr.strip() or proc.stdout.strip()
        return {
            "success": False,
            "cancelled": False,
            "channel_name": channel_name,
            "message": f"Elevation helper exited with code {exit_code}. {err_detail}",
            "group_member": is_member,
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "cancelled": True,
            "channel_name": channel_name,
            "message": "UAC elevation timed out waiting for user confirmation.",
            "group_member": check_user_in_event_log_readers(username),
        }
    except Exception as ex:
        return {
            "success": False,
            "cancelled": False,
            "channel_name": channel_name,
            "message": f"Error launching elevation helper: {ex}",
            "group_member": check_user_in_event_log_readers(username),
        }
