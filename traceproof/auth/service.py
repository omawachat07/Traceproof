"""Authentication and Session Management Service."""

from datetime import datetime, timedelta, timezone
import json
import re
import secrets
import sqlite3
from typing import Any, Dict, List, Optional, Tuple
import uuid

from traceproof.api.config import config
from traceproof.auth.models import User, UserSession
from traceproof.auth.passwords import hash_password, verify_password


EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")


class AuthError(Exception):
    """Base exception for authentication and authorization errors."""
    pass


class AuthenticationFailedError(AuthError):
    """Raised when credentials are invalid (generic message to avoid enumeration)."""
    pass


class AccountLockedError(AuthError):
    """Raised when an IP or account is temporarily locked due to repeated failures."""
    pass


class UserAlreadyExistsError(AuthError):
    """Raised when email or username is already taken."""
    pass


class WeakPasswordError(AuthError):
    """Raised when password does not meet complexity requirements."""
    pass


class InvalidIdentifierError(AuthError):
    """Raised when email or username format is invalid."""
    pass


class AuthService:
    """Provides account lifecycle, credentials verification, sessions, and security audits."""

    def __init__(self, conn_or_repo: Any):
        if hasattr(conn_or_repo, "conn"):
            self.conn = conn_or_repo.conn
        elif isinstance(conn_or_repo, sqlite3.Connection):
            self.conn = conn_or_repo
        else:
            raise TypeError("AuthService requires a sqlite3.Connection or EventRepository instance.")
        self._init_bootstrap_admin()
        self._init_default_accounts()

    def _init_bootstrap_admin(self) -> None:
        """Inspect administrator account status on startup without overwriting credentials."""
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='bootstrap_credentials';")
            if not cursor.fetchone():
                return
            # Preserves any existing administrator account and data.
            # Never generates or overwrites passwords automatically during startup.
        except sqlite3.OperationalError:
            pass

    def _init_default_accounts(self) -> None:
        """Seed a demo analyst only in non-production environments."""
        if config.ENVIRONMENT == "production":
            return

        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users';")
            if not cursor.fetchone():
                return

            cursor.execute("SELECT user_id FROM users WHERE username = 'user' LIMIT 1;")
            if not cursor.fetchone():
                pw_hash = hash_password("user1234")
                now_str = self._now().isoformat()
                cursor.execute(
                    """
                    INSERT INTO users (user_id, username, email, password_hash, display_name, role, is_active, created_at, updated_at)
                    VALUES ('usr_default_user', 'user', 'user@local.traceproof', ?, 'Default User', 'analyst', 1, ?, ?);
                    """,
                    (pw_hash, now_str, now_str),
                )
                self.conn.commit()
        except sqlite3.OperationalError:
            pass

    def get_bootstrap_status(self) -> Dict[str, Any]:
        """Return bootstrap credentials status for local administrator without revealing secrets."""
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT must_change FROM bootstrap_credentials WHERE username = 'admin';")
            row = cursor.fetchone()
            if row and row["must_change"] == 1:
                return {
                    "has_bootstrap": True,
                    "username": "admin",
                    "must_change": True,
                }
        except sqlite3.OperationalError:
            pass
        return {
            "has_bootstrap": False,
            "username": None,
            "must_change": False,
        }

    def bootstrap_admin(
        self,
        password: str,
        username: str = "admin",
        email: str = "admin@local.traceproof",
        display_name: str = "Administrator",
        must_change: bool = True,
    ) -> User:
        """Securely initialize administrator account with a hashed password.

        Never stores or returns plaintext passwords.
        """
        if len(password) < 8:
            raise WeakPasswordError("Administrator password must be at least 8 characters long.")

        cursor = self.conn.cursor()
        pw_hash = hash_password(password)
        now_str = self._now().isoformat()

        cursor.execute("SELECT user_id FROM users WHERE username = ?;", (username,))
        existing = cursor.fetchone()
        if existing:
            user_id = existing["user_id"]
            cursor.execute(
                """
                UPDATE users
                SET password_hash = ?, is_active = 1, role = 'admin', updated_at = ?
                WHERE user_id = ?;
                """,
                (pw_hash, now_str, user_id),
            )
        else:
            user_id = "usr_admin_bootstrap"
            cursor.execute(
                """
                INSERT INTO users (user_id, username, email, password_hash, display_name, role, is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'admin', 1, ?, ?);
                """,
                (user_id, username, email, pw_hash, display_name, now_str, now_str),
            )

        must_val = 1 if must_change else 0
        cleared_val = None if must_change else now_str
        cursor.execute(
            """
            INSERT OR REPLACE INTO bootstrap_credentials (username, initial_password, must_change, created_at, cleared_at)
            VALUES (?, NULL, ?, ?, ?);
            """,
            (username, must_val, now_str, cleared_val),
        )

        self.revoke_all_user_sessions(user_id)
        self.conn.commit()

        self.record_audit(
            event_type="auth_admin_bootstrapped",
            actor="local_cli",
            user_id=user_id,
            details={"username": username, "must_change": must_change},
        )
        return self.get_user_by_id(user_id)  # type: ignore

    def reset_admin_password(
        self,
        new_password: str,
        username: str = "admin",
        must_change: bool = False,
    ) -> bool:
        """Rotate or reset administrator password locally without altering application data."""
        if len(new_password) < 8:
            raise WeakPasswordError("Administrator password must be at least 8 characters long.")

        cursor = self.conn.cursor()
        cursor.execute("SELECT user_id FROM users WHERE username = ? AND role = 'admin';", (username,))
        row = cursor.fetchone()
        if not row:
            self.bootstrap_admin(new_password, username=username, must_change=must_change)
            return True

        user_id = row["user_id"]
        pw_hash = hash_password(new_password)
        now_str = self._now().isoformat()

        cursor.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?;",
            (pw_hash, now_str, user_id),
        )

        must_val = 1 if must_change else 0
        cleared_val = None if must_change else now_str
        cursor.execute(
            """
            INSERT OR REPLACE INTO bootstrap_credentials (username, initial_password, must_change, created_at, cleared_at)
            VALUES (?, NULL, ?, ?, ?);
            """,
            (username, must_val, now_str, cleared_val),
        )

        self.revoke_all_user_sessions(user_id)
        self.conn.commit()

        self.record_audit(
            event_type="auth_admin_password_reset",
            actor="local_cli",
            user_id=user_id,
            details={"username": username, "must_change": must_change},
        )
        return True

    def requires_password_change(self, user_id: str) -> bool:
        """Check if user must change password before full access."""
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                """
                SELECT b.must_change
                FROM bootstrap_credentials b
                JOIN users u ON b.username = u.username
                WHERE u.user_id = ?;
                """,
                (user_id,),
            )
            row = cursor.fetchone()
            if row and row["must_change"] == 1:
                return True
        except sqlite3.OperationalError:
            pass
        return False

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    # =========================================================================
    # Brute-force & Rate-limiting protection
    # =========================================================================

    def _check_rate_limit(self, key: str) -> None:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT attempts, first_attempt_at, locked_until FROM login_rate_limits WHERE rate_key = ?;",
            (key,),
        )
        row = cursor.fetchone()
        if not row:
            return

        now_str = self._now().isoformat()
        locked_until = row["locked_until"]
        if locked_until and locked_until > now_str:
            raise AccountLockedError(
                "Too many failed attempts. Access temporarily restricted. Please try again later."
            )

        # Expired window check: reset if older than window
        first_attempt = datetime.fromisoformat(row["first_attempt_at"])
        if (self._now() - first_attempt).total_seconds() > 300:  # 5 min window
            cursor.execute("DELETE FROM login_rate_limits WHERE rate_key = ?;", (key,))
            self.conn.commit()

    def _record_failed_attempt(self, key: str) -> None:
        cursor = self.conn.cursor()
        now = self._now()
        now_str = now.isoformat()
        cursor.execute(
            "SELECT attempts, first_attempt_at FROM login_rate_limits WHERE rate_key = ?;",
            (key,),
        )
        row = cursor.fetchone()
        if row:
            attempts = row["attempts"] + 1
            locked_until = None
            if attempts >= 5:  # Lock for 5 minutes after 5 consecutive failures
                locked_until = (now + timedelta(minutes=5)).isoformat()
            cursor.execute(
                "UPDATE login_rate_limits SET attempts = ?, locked_until = ? WHERE rate_key = ?;",
                (attempts, locked_until, key),
            )
        else:
            cursor.execute(
                "INSERT INTO login_rate_limits (rate_key, attempts, first_attempt_at, locked_until) VALUES (?, 1, ?, NULL);",
                (key, now_str),
            )
        self.conn.commit()

    def _clear_rate_limit(self, key: str) -> None:
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM login_rate_limits WHERE rate_key = ?;", (key,))
        self.conn.commit()

    # =========================================================================
    # Account Registration and Lifecycle
    # =========================================================================

    def register_user(
        self,
        username: str,
        email: str,
        password: str,
        display_name: str,
        role: str = "viewer",
        ip_address: Optional[str] = None,
        is_self_registration: bool = True,
    ) -> User:
        """Register a new account.
        
        Public registration can NEVER grant administrative privileges.
        Default role is 'analyst'.
        """
        username_clean = (username or "").strip().lower()
        email_clean = (email or "").strip().lower()
        display_clean = (display_name or "").strip() or username_clean

        if not USERNAME_REGEX.match(username_clean):
            raise InvalidIdentifierError(
                "Username must be 3-32 characters long and contain only letters, numbers, underscores, or hyphens."
            )

        if not EMAIL_REGEX.match(email_clean):
            raise InvalidIdentifierError("Invalid email address format.")

        if len(password) < 8:
            raise WeakPasswordError("Password must be at least 8 characters long.")

        # Public self-registration strictly assigns least-privileged 'viewer' role.
        # Operational roles ('analyst', 'admin') require a separate, authorized promotion process.
        assigned_role = "viewer"
        if role in ("viewer", "analyst", "admin") and not is_self_registration:
            assigned_role = role

        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT user_id FROM users WHERE username = ? OR email = ?;",
            (username_clean, email_clean),
        )
        if cursor.fetchone():
            raise UserAlreadyExistsError("An account with this username or email already exists.")

        user_id = f"usr_{uuid.uuid4().hex[:16]}"
        pw_hash = hash_password(password)
        now_str = self._now().isoformat()

        cursor.execute(
            """
            INSERT INTO users (user_id, username, email, password_hash, display_name, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?);
            """,
            (user_id, username_clean, email_clean, pw_hash, display_clean, assigned_role, now_str, now_str),
        )
        self.conn.commit()

        self.record_audit(
            event_type="auth_register",
            actor=username_clean,
            user_id=user_id,
            ip_address=ip_address,
            details={"role": assigned_role, "email": email_clean},
        )

        return self.get_user_by_id(user_id)  # type: ignore

    def authenticate(
        self,
        identifier: str,
        password: str,
        ip_address: Optional[str] = None,
    ) -> User:
        """Verify user credentials with rate-limiting and generic error responses."""
        ident_clean = (identifier or "").strip().lower()
        rate_key_ip = f"ip:{ip_address}" if ip_address else "ip:unknown"
        rate_key_user = f"user:{ident_clean}"

        self._check_rate_limit(rate_key_ip)
        self._check_rate_limit(rate_key_user)

        user = self.get_user_by_username_or_email(ident_clean)
        if not user or not user.is_active:
            self._record_failed_attempt(rate_key_ip)
            self._record_failed_attempt(rate_key_user)
            self.record_audit(
                event_type="auth_login_failed",
                actor=ident_clean,
                ip_address=ip_address,
                details={"reason": "User not found or inactive"},
            )
            raise AuthenticationFailedError("Invalid username/email or password.")

        if not verify_password(password, user.password_hash):
            self._record_failed_attempt(rate_key_ip)
            self._record_failed_attempt(rate_key_user)
            self.record_audit(
                event_type="auth_login_failed",
                actor=user.username,
                user_id=user.user_id,
                ip_address=ip_address,
                details={"reason": "Password mismatch"},
            )
            raise AuthenticationFailedError("Invalid username/email or password.")

        # Success - clear rate limits
        self._clear_rate_limit(rate_key_ip)
        self._clear_rate_limit(rate_key_user)

        self.record_audit(
            event_type="auth_login_success",
            actor=user.username,
            user_id=user.user_id,
            ip_address=ip_address,
            details={"role": user.role},
        )
        return user

    def get_user_by_id(self, user_id: str) -> Optional[User]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM users WHERE user_id = ?;", (user_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return self._row_to_user(row)

    def list_users(self) -> List[User]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM users ORDER BY created_at ASC;")
        rows = cursor.fetchall()
        return [self._row_to_user(r) for r in rows]

    def update_user_role(self, user_id: str, new_role: str, actor: str) -> User:
        """Promote or change user role via authorized administrative workflow."""
        target_role = (new_role or "").strip().lower()
        if target_role not in ("viewer", "analyst", "admin"):
            raise ValueError(f"Invalid role '{new_role}'. Must be viewer, analyst, or admin.")

        user = self.get_user_by_id(user_id)
        if not user:
            raise AuthError(f"User '{user_id}' not found.")

        now_str = self._now().isoformat()
        cursor = self.conn.cursor()
        cursor.execute(
            "UPDATE users SET role = ?, updated_at = ? WHERE user_id = ?;",
            (target_role, now_str, user_id),
        )
        self.conn.commit()

        self.record_audit(
            event_type="auth_role_promotion",
            actor=actor,
            user_id=user_id,
            details={"previous_role": user.role, "new_role": target_role},
        )
        return self.get_user_by_id(user_id)  # type: ignore

    def get_user_by_username_or_email(self, identifier: str) -> Optional[User]:
        ident_clean = (identifier or "").strip().lower()
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?;",
            (ident_clean, ident_clean),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return self._row_to_user(row)

    def _row_to_user(self, row: sqlite3.Row) -> User:
        return User(
            user_id=row["user_id"],
            username=row["username"],
            email=row["email"],
            password_hash=row["password_hash"],
            display_name=row["display_name"],
            role=row["role"],
            is_active=bool(row["is_active"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    # =========================================================================
    # Session Management
    # =========================================================================

    def create_session(
        self,
        user_id: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        duration_seconds: int = 86400,
    ) -> UserSession:
        """Create a new server-side session with an unpredictable token."""
        session_id = secrets.token_urlsafe(32)
        now = self._now()
        expires_at = now + timedelta(seconds=duration_seconds)

        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO sessions (session_id, user_id, created_at, expires_at, last_activity_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                session_id,
                user_id,
                now.isoformat(),
                expires_at.isoformat(),
                now.isoformat(),
                ip_address,
                user_agent,
            ),
        )
        self.conn.commit()

        return UserSession(
            session_id=session_id,
            user_id=user_id,
            created_at=now,
            expires_at=expires_at,
            last_activity_at=now,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    def get_session(self, session_id: str) -> Optional[UserSession]:
        """Retrieve active session, purging it if expired."""
        if not session_id or not isinstance(session_id, str):
            return None

        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM sessions WHERE session_id = ?;", (session_id,))
        row = cursor.fetchone()
        if not row:
            return None

        session = UserSession(
            session_id=row["session_id"],
            user_id=row["user_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
            last_activity_at=datetime.fromisoformat(row["last_activity_at"]),
            ip_address=row["ip_address"],
            user_agent=row["user_agent"],
        )

        if session.is_expired():
            self.revoke_session(session_id)
            return None

        # Update last activity
        now_str = self._now().isoformat()
        cursor.execute(
            "UPDATE sessions SET last_activity_at = ? WHERE session_id = ?;",
            (now_str, session_id),
        )
        self.conn.commit()
        return session

    def revoke_session(self, session_id: str) -> bool:
        """Invalidate a specific session."""
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE session_id = ?;", (session_id,))
        self.conn.commit()
        return cursor.rowcount > 0

    def revoke_all_user_sessions(
        self,
        user_id: str,
        except_session_id: Optional[str] = None,
    ) -> int:
        """Invalidate user sessions on password change or logout-all."""
        cursor = self.conn.cursor()
        if except_session_id:
            cursor.execute(
                "DELETE FROM sessions WHERE user_id = ? AND session_id != ?;",
                (user_id, except_session_id),
            )
        else:
            cursor.execute("DELETE FROM sessions WHERE user_id = ?;", (user_id,))
        self.conn.commit()
        return cursor.rowcount

    def list_user_sessions(self, user_id: str) -> List[UserSession]:
        """List active non-expired sessions for a user."""
        cursor = self.conn.cursor()
        now_str = self._now().isoformat()
        cursor.execute(
            "SELECT * FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_activity_at DESC;",
            (user_id, now_str),
        )
        rows = cursor.fetchall()
        return [
            UserSession(
                session_id=r["session_id"],
                user_id=r["user_id"],
                created_at=datetime.fromisoformat(r["created_at"]),
                expires_at=datetime.fromisoformat(r["expires_at"]),
                last_activity_at=datetime.fromisoformat(r["last_activity_at"]),
                ip_address=r["ip_address"],
                user_agent=r["user_agent"],
            )
            for r in rows
        ]

    # =========================================================================
    # Profile & Password Updates
    # =========================================================================

    def update_profile(
        self,
        user_id: str,
        display_name: Optional[str] = None,
        email: Optional[str] = None,
    ) -> User:
        """Update account profile.
        
        Strictly prevents modifying user_id, role, or permissions through this method.
        """
        user = self.get_user_by_id(user_id)
        if not user:
            raise AuthError("Account not found.")

        updates = []
        params = []

        if display_name is not None:
            clean_display = display_name.strip()
            if clean_display:
                updates.append("display_name = ?")
                params.append(clean_display)

        if email is not None:
            clean_email = email.strip().lower()
            if not EMAIL_REGEX.match(clean_email):
                raise InvalidIdentifierError("Invalid email address format.")
            if clean_email != user.email:
                cursor = self.conn.cursor()
                cursor.execute(
                    "SELECT user_id FROM users WHERE email = ? AND user_id != ?;",
                    (clean_email, user_id),
                )
                if cursor.fetchone():
                    raise UserAlreadyExistsError("This email is already in use by another account.")
                updates.append("email = ?")
                params.append(clean_email)

        if not updates:
            return user

        now_str = self._now().isoformat()
        updates.append("updated_at = ?")
        params.append(now_str)
        params.append(user_id)

        query = f"UPDATE users SET {', '.join(updates)} WHERE user_id = ?;"
        cursor = self.conn.cursor()
        cursor.execute(query, tuple(params))
        self.conn.commit()

        self.record_audit(
            event_type="auth_profile_update",
            actor=user.username,
            user_id=user_id,
            details={"updated_fields": [u.split(" = ")[0] for u in updates if u != "updated_at = ?"]},
        )

        return self.get_user_by_id(user_id)  # type: ignore

    def change_password(
        self,
        user_id: str,
        current_password: str,
        new_password: str,
        current_session_id: Optional[str] = None,
    ) -> bool:
        """Verify current password and update to new password.
        
        Invalidates other sessions upon password change.
        """
        user = self.get_user_by_id(user_id)
        if not user:
            raise AuthError("Account not found.")

        if not verify_password(current_password, user.password_hash):
            self.record_audit(
                event_type="auth_password_change_failed",
                actor=user.username,
                user_id=user_id,
                details={"reason": "Current password incorrect"},
            )
            raise AuthenticationFailedError("Current password is incorrect.")

        if len(new_password) < 8:
            raise WeakPasswordError("New password must be at least 8 characters long.")

        new_hash = hash_password(new_password)
        now_str = self._now().isoformat()

        cursor = self.conn.cursor()
        cursor.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?;",
            (new_hash, now_str, user_id),
        )
        self.conn.commit()

        # Invalidate all other sessions
        self.revoke_all_user_sessions(user_id, except_session_id=current_session_id)

        # Clear bootstrap credentials if this account had bootstrap status
        try:
            now_str = self._now().isoformat()
            cursor.execute(
                """
                UPDATE bootstrap_credentials
                SET initial_password = NULL, must_change = 0, cleared_at = ?
                WHERE username = (SELECT username FROM users WHERE user_id = ?);
                """,
                (now_str, user_id),
            )
            self.conn.commit()
        except sqlite3.OperationalError:
            pass

        self.record_audit(
            event_type="auth_password_change_success",
            actor=user.username,
            user_id=user_id,
        )
        return True

    # =========================================================================
    # Audit Trail
    # =========================================================================

    def record_audit(
        self,
        event_type: str,
        actor: str,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Append an entry to the append-only security audit log."""
        cursor = self.conn.cursor()
        now_str = self._now().isoformat()
        details_json = json.dumps(details or {})
        cursor.execute(
            """
            INSERT INTO security_audit_log (timestamp, event_type, user_id, actor, ip_address, details_json)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (now_str, event_type, user_id, actor, ip_address, details_json),
        )
        self.conn.commit()
