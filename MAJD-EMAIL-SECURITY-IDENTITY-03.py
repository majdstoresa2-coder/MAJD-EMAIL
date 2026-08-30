#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
MAJD EMAIL
MAJD-EMAIL-SECURITY-IDENTITY-03.py
=================================

MAJD EMAIL SECURITY + IDENTITY SYSTEM

Responsibilities
----------------
- Users and organizations
- Supreme owner authority
- Authentication
- Password hashing
- Session management
- Login attempt protection
- Account locking
- Email verification records
- MFA readiness
- Device trust
- Recovery tokens
- Roles and permissions
- Organization membership
- Security events
- Suspicious login detection
- Owner action gates
- Audit trail
- API token framework
- Future biometric/passkey integration hooks
- Safe security policy enforcement

Important design rule
---------------------
This module does not claim biometric, SMS, WhatsApp, passkey, external
identity, or third-party MFA capabilities are active unless real adapters
are connected and verified.

Project:
    MAJD-EMAIL

File:
    MAJD-EMAIL-SECURITY-IDENTITY-03.py

Version:
    1.0.0

Authority:
    SUPREME_OWNER
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ============================================================
# IDENTITY
# ============================================================

APP_NAME = "MAJD EMAIL"
PROJECT_CODE = "MAJD-EMAIL"
COMPONENT_NAME = "MAJD EMAIL SECURITY + IDENTITY"
FILE_NAME = "MAJD-EMAIL-SECURITY-IDENTITY-03.py"
VERSION = "1.0.0"

SUPREME_OWNER = "SUPREME_OWNER"


# ============================================================
# PATHS
# ============================================================

ROOT = Path(
    os.getenv(
        "MAJD_EMAIL_ROOT",
        str(Path(__file__).resolve().parent),
    )
).resolve()

DATA_DIR = ROOT / "data"
LOG_DIR = ROOT / "logs"
STATE_DIR = ROOT / "state"

for directory in (
    DATA_DIR,
    LOG_DIR,
    STATE_DIR,
):
    directory.mkdir(
        parents=True,
        exist_ok=True,
    )

DB_PATH = Path(
    os.getenv(
        "MAJD_EMAIL_DB",
        str(DATA_DIR / "majd_email.sqlite3"),
    )
)

LOG_PATH = LOG_DIR / "majd-email-security-identity.log"


# ============================================================
# SECURITY CONFIGURATION
# ============================================================

PASSWORD_MIN_LENGTH = max(
    10,
    int(
        os.getenv(
            "MAJD_EMAIL_PASSWORD_MIN_LENGTH",
            "12",
        )
    ),
)

PASSWORD_PBKDF2_ITERATIONS = max(
    200_000,
    int(
        os.getenv(
            "MAJD_EMAIL_PBKDF2_ITERATIONS",
            "390000",
        )
    ),
)

SESSION_TTL_MINUTES = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_SESSION_TTL_MINUTES",
            "720",
        )
    ),
)

SESSION_IDLE_TIMEOUT_MINUTES = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_SESSION_IDLE_TIMEOUT_MINUTES",
            "120",
        )
    ),
)

LOGIN_WINDOW_MINUTES = max(
    1,
    int(
        os.getenv(
            "MAJD_EMAIL_LOGIN_WINDOW_MINUTES",
            "15",
        )
    ),
)

LOGIN_MAX_FAILURES = max(
    3,
    int(
        os.getenv(
            "MAJD_EMAIL_LOGIN_MAX_FAILURES",
            "7",
        )
    ),
)

ACCOUNT_LOCK_MINUTES = max(
    1,
    int(
        os.getenv(
            "MAJD_EMAIL_ACCOUNT_LOCK_MINUTES",
            "30",
        )
    ),
)

VERIFICATION_TOKEN_MINUTES = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_VERIFICATION_TOKEN_MINUTES",
            "30",
        )
    ),
)

RECOVERY_TOKEN_MINUTES = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_RECOVERY_TOKEN_MINUTES",
            "30",
        )
    ),
)

API_TOKEN_DEFAULT_DAYS = max(
    1,
    int(
        os.getenv(
            "MAJD_EMAIL_API_TOKEN_DEFAULT_DAYS",
            "90",
        )
    ),
)


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger(
    "majd_email_security_identity"
)

logger.setLevel(logging.INFO)

_formatter = logging.Formatter(
    "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)

if not logger.handlers:
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(_formatter)
    logger.addHandler(console)

    try:
        file_handler = logging.FileHandler(
            LOG_PATH,
            encoding="utf-8",
        )
        file_handler.setFormatter(_formatter)
        logger.addHandler(file_handler)
    except Exception:
        logger.warning(
            "File logging unavailable.",
            exc_info=True,
        )


# ============================================================
# UTILITIES
# ============================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def utc_now() -> str:
    return datetime.now(
        timezone.utc
    ).isoformat()


def utc_dt() -> datetime:
    return datetime.now(
        timezone.utc
    )


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def normalize_email(value: str) -> str:
    return value.strip().lower()


def validate_email(value: str) -> bool:
    value = normalize_email(value)

    if len(value) > 254:
        return False

    return bool(
        EMAIL_RE.fullmatch(value)
    )


def json_dumps(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )


def json_loads(
    value: Optional[str],
    default: Any = None,
) -> Any:
    if value is None:
        return default

    try:
        return json.loads(value)
    except Exception:
        return default


def sha256_text(value: str) -> str:
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def secure_token(length: int = 32) -> str:
    return secrets.token_urlsafe(length)


def hash_token(token: str) -> str:
    return sha256_text(token)


def now_epoch() -> int:
    return int(time.time())


# ============================================================
# DATABASE
# ============================================================

class Database:
    def __init__(
        self,
        path: Path,
    ):
        self.path = path
        self.lock = threading.RLock()
        self.initialize()

    def connect(
        self,
    ) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.path),
            timeout=30,
            check_same_thread=False,
        )

        connection.row_factory = sqlite3.Row

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

        connection.execute(
            "PRAGMA journal_mode=WAL"
        )

        connection.execute(
            "PRAGMA busy_timeout=30000"
        )

        return connection

    def initialize(
        self,
    ) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS identity_users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            display_name TEXT,
            password_hash TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            role TEXT NOT NULL,
            status TEXT NOT NULL,
            email_verified INTEGER NOT NULL DEFAULT 0,
            mfa_required INTEGER NOT NULL DEFAULT 0,
            failed_login_count INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER,
            last_login_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS organizations (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            slug TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(owner_user_id)
                REFERENCES identity_users(id)
                ON DELETE RESTRICT
        );

        CREATE TABLE IF NOT EXISTS organization_members (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(organization_id)
                REFERENCES organizations(id)
                ON DELETE CASCADE,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE,
            UNIQUE(organization_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS identity_sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            device_id TEXT,
            ip_hash TEXT,
            user_agent_hash TEXT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at TEXT,
            status TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user
        ON identity_sessions(user_id, status);

        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            success INTEGER NOT NULL,
            ip_hash TEXT,
            user_agent_hash TEXT,
            reason TEXT,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_login_attempts_email
        ON login_attempts(email, created_at);

        CREATE TABLE IF NOT EXISTS verification_tokens (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            verification_type TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS recovery_tokens (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS trusted_devices (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            device_name TEXT,
            fingerprint_hash TEXT,
            status TEXT NOT NULL,
            trusted_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE,
            UNIQUE(user_id, device_id)
        );

        CREATE TABLE IF NOT EXISTS api_tokens (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            status TEXT NOT NULL,
            expires_at INTEGER,
            last_used_at TEXT,
            created_at TEXT NOT NULL,
            revoked_at TEXT,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id TEXT PRIMARY KEY,
            user_id TEXT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            ip_hash TEXT,
            device_id TEXT,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES identity_users(id)
                ON DELETE SET NULL
        );

        CREATE INDEX IF NOT EXISTS idx_security_events_user
        ON security_events(user_id, created_at);

        CREATE TABLE IF NOT EXISTS identity_audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            target TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS owner_security_actions (
            id TEXT PRIMARY KEY,
            action_type TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS external_security_providers (
            provider_name TEXT PRIMARY KEY,
            provider_type TEXT NOT NULL,
            configured INTEGER NOT NULL DEFAULT 0,
            healthy INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            details TEXT,
            last_checked_at TEXT NOT NULL
        );
        """

        with self.lock:
            with self.connect() as conn:
                conn.executescript(schema)
                conn.commit()

    def execute(
        self,
        sql: str,
        params: Tuple[Any, ...] = (),
    ) -> None:
        with self.lock:
            with self.connect() as conn:
                conn.execute(
                    sql,
                    params,
                )
                conn.commit()

    def fetchone(
        self,
        sql: str,
        params: Tuple[Any, ...] = (),
    ) -> Optional[sqlite3.Row]:
        with self.lock:
            with self.connect() as conn:
                return conn.execute(
                    sql,
                    params,
                ).fetchone()

    def fetchall(
        self,
        sql: str,
        params: Tuple[Any, ...] = (),
    ) -> List[sqlite3.Row]:
        with self.lock:
            with self.connect() as conn:
                return conn.execute(
                    sql,
                    params,
                ).fetchall()


# ============================================================
# AUDIT
# ============================================================

class Audit:
    def __init__(
        self,
        db: Database,
    ):
        self.db = db

    def emit(
        self,
        event_type: str,
        actor: str = "SYSTEM",
        target: Optional[str] = None,
        details: Any = None,
    ) -> None:
        self.db.execute(
            """
            INSERT INTO identity_audit_events(
                actor,
                event_type,
                target,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                actor,
                event_type,
                target,
                json_dumps(details),
                utc_now(),
            ),
        )


# ============================================================
# PASSWORD MANAGER
# ============================================================

class PasswordManager:
    @staticmethod
    def validate_strength(
        password: str,
    ) -> Tuple[bool, List[str]]:
        problems: List[str] = []

        if len(password) < PASSWORD_MIN_LENGTH:
            problems.append(
                f"Minimum length is {PASSWORD_MIN_LENGTH}."
            )

        if not re.search(r"[A-Z]", password):
            problems.append(
                "Missing uppercase letter."
            )

        if not re.search(r"[a-z]", password):
            problems.append(
                "Missing lowercase letter."
            )

        if not re.search(r"\d", password):
            problems.append(
                "Missing number."
            )

        if not re.search(
            r"[^A-Za-z0-9]",
            password,
        ):
            problems.append(
                "Missing special character."
            )

        common = {
            "password",
            "password123",
            "123456789",
            "qwerty123",
            "admin123",
            "majd123",
        }

        if password.lower() in common:
            problems.append(
                "Password is too common."
            )

        return (
            len(problems) == 0,
            problems,
        )

    @staticmethod
    def hash_password(
        password: str,
    ) -> Tuple[str, str]:
        salt = secrets.token_bytes(32)

        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PASSWORD_PBKDF2_ITERATIONS,
        )

        return (
            derived.hex(),
            salt.hex(),
        )

    @staticmethod
    def verify_password(
        password: str,
        stored_hash: str,
        stored_salt: str,
    ) -> bool:
        try:
            salt = bytes.fromhex(
                stored_salt
            )

            derived = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                PASSWORD_PBKDF2_ITERATIONS,
            )

            return hmac.compare_digest(
                derived.hex(),
                stored_hash,
            )

        except Exception:
            return False


# ============================================================
# SECURITY EVENTS
# ============================================================

class SecurityEvents:
    def __init__(
        self,
        db: Database,
        audit: Audit,
    ):
        self.db = db
        self.audit = audit

    def emit(
        self,
        event_type: str,
        severity: str,
        user_id: Optional[str] = None,
        ip: Optional[str] = None,
        device_id: Optional[str] = None,
        details: Any = None,
    ) -> str:
        event_id = new_id(
            "security"
        )

        ip_hash = (
            sha256_text(ip)
            if ip
            else None
        )

        self.db.execute(
            """
            INSERT INTO security_events(
                id,
                user_id,
                event_type,
                severity,
                ip_hash,
                device_id,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                user_id,
                event_type,
                severity,
                ip_hash,
                device_id,
                json_dumps(details),
                utc_now(),
            ),
        )

        self.audit.emit(
            event_type,
            target=event_id,
            details={
                "severity":
                    severity,
                "user_id":
                    user_id,
            },
        )

        return event_id


# ============================================================
# USER MANAGER
# ============================================================

class UserManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
        security_events: SecurityEvents,
    ):
        self.db = db
        self.audit = audit
        self.security_events = security_events

    def create_user(
        self,
        email: str,
        password: str,
        display_name: Optional[str] = None,
        role: str = "USER",
    ) -> str:
        email = normalize_email(email)

        if not validate_email(email):
            raise ValueError(
                "Invalid email."
            )

        strong, problems = (
            PasswordManager.validate_strength(
                password
            )
        )

        if not strong:
            raise ValueError(
                "Weak password: "
                + "; ".join(problems)
            )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM identity_users
            WHERE email = ?
            """,
            (email,),
        )

        if existing:
            return str(
                existing["id"]
            )

        password_hash, salt = (
            PasswordManager.hash_password(
                password
            )
        )

        role = role.strip().upper()

        allowed_roles = {
            SUPREME_OWNER,
            "ORG_OWNER",
            "ADMIN",
            "USER",
            "SUPPORT",
            "SERVICE",
        }

        if role not in allowed_roles:
            raise ValueError(
                "Invalid role."
            )

        user_id = new_id(
            "user"
        )

        now = utc_now()

        self.db.execute(
            """
            INSERT INTO identity_users(
                id,
                email,
                display_name,
                password_hash,
                password_salt,
                role,
                status,
                email_verified,
                mfa_required,
                failed_login_count,
                locked_until,
                last_login_at,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?,
                'ACTIVE',
                0, 0, 0, NULL, NULL, ?, ?
            )
            """,
            (
                user_id,
                email,
                display_name,
                password_hash,
                salt,
                role,
                now,
                now,
            ),
        )

        self.audit.emit(
            "USER_CREATED",
            target=user_id,
            details={
                "email":
                    email,
                "role":
                    role,
            },
        )

        return user_id

    def get_by_email(
        self,
        email: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM identity_users
            WHERE email = ?
            """,
            (
                normalize_email(
                    email
                ),
            ),
        )

        return (
            dict(row)
            if row
            else None
        )

    def get_by_id(
        self,
        user_id: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM identity_users
            WHERE id = ?
            """,
            (user_id,),
        )

        return (
            dict(row)
            if row
            else None
        )

    def set_status(
        self,
        user_id: str,
        status: str,
    ) -> None:
        allowed = {
            "ACTIVE",
            "SUSPENDED",
            "DISABLED",
            "LOCKED",
        }

        status = status.strip().upper()

        if status not in allowed:
            raise ValueError(
                "Invalid user status."
            )

        self.db.execute(
            """
            UPDATE identity_users
            SET status = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                utc_now(),
                user_id,
            ),
        )

        self.audit.emit(
            "USER_STATUS_CHANGED",
            target=user_id,
            details={
                "status":
                    status,
            },
        )

    def change_password(
        self,
        user_id: str,
        new_password: str,
    ) -> None:
        strong, problems = (
            PasswordManager.validate_strength(
                new_password
            )
        )

        if not strong:
            raise ValueError(
                "Weak password: "
                + "; ".join(problems)
            )

        password_hash, salt = (
            PasswordManager.hash_password(
                new_password
            )
        )

        self.db.execute(
            """
            UPDATE identity_users
            SET password_hash = ?,
                password_salt = ?,
                failed_login_count = 0,
                locked_until = NULL,
                updated_at = ?
            WHERE id = ?
            """,
            (
                password_hash,
                salt,
                utc_now(),
                user_id,
            ),
        )

        self.audit.emit(
            "PASSWORD_CHANGED",
            target=user_id,
        )

    def mark_email_verified(
        self,
        user_id: str,
    ) -> None:
        self.db.execute(
            """
            UPDATE identity_users
            SET email_verified = 1,
                updated_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                user_id,
            ),
        )

        self.audit.emit(
            "EMAIL_VERIFIED",
            target=user_id,
        )


# ============================================================
# ORGANIZATIONS
# ============================================================

class OrganizationManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
        users: UserManager,
    ):
        self.db = db
        self.audit = audit
        self.users = users

    def create(
        self,
        name: str,
        slug: str,
        owner_user_id: str,
    ) -> str:
        owner = self.users.get_by_id(
            owner_user_id
        )

        if not owner:
            raise KeyError(
                "Owner user not found."
            )

        slug = re.sub(
            r"[^a-z0-9\-]+",
            "-",
            slug.strip().lower(),
        ).strip("-")

        if not slug:
            raise ValueError(
                "Invalid organization slug."
            )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM organizations
            WHERE slug = ?
            """,
            (slug,),
        )

        if existing:
            return str(
                existing["id"]
            )

        org_id = new_id(
            "org"
        )

        now = utc_now()

        self.db.execute(
            """
            INSERT INTO organizations(
                id,
                name,
                slug,
                status,
                owner_user_id,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, 'ACTIVE', ?, ?, ?
            )
            """,
            (
                org_id,
                name.strip(),
                slug,
                owner_user_id,
                now,
                now,
            ),
        )

        self.add_member(
            org_id,
            owner_user_id,
            "ORG_OWNER",
        )

        self.audit.emit(
            "ORGANIZATION_CREATED",
            target=org_id,
            details={
                "name":
                    name,
                "slug":
                    slug,
                "owner_user_id":
                    owner_user_id,
            },
        )

        return org_id

    def add_member(
        self,
        organization_id: str,
        user_id: str,
        role: str = "MEMBER",
    ) -> str:
        role = role.strip().upper()

        allowed = {
            "ORG_OWNER",
            "ORG_ADMIN",
            "MEMBER",
            "BILLING",
            "SECURITY_ADMIN",
        }

        if role not in allowed:
            raise ValueError(
                "Invalid organization role."
            )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM organization_members
            WHERE organization_id = ?
              AND user_id = ?
            """,
            (
                organization_id,
                user_id,
            ),
        )

        if existing:
            return str(
                existing["id"]
            )

        member_id = new_id(
            "member"
        )

        now = utc_now()

        self.db.execute(
            """
            INSERT INTO organization_members(
                id,
                organization_id,
                user_id,
                role,
                status,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, 'ACTIVE', ?, ?
            )
            """,
            (
                member_id,
                organization_id,
                user_id,
                role,
                now,
                now,
            ),
        )

        self.audit.emit(
            "ORGANIZATION_MEMBER_ADDED",
            target=member_id,
            details={
                "organization_id":
                    organization_id,
                "user_id":
                    user_id,
                "role":
                    role,
            },
        )

        return member_id


# ============================================================
# LOGIN PROTECTION
# ============================================================

class LoginProtection:
    def __init__(
        self,
        db: Database,
        security_events: SecurityEvents,
    ):
        self.db = db
        self.security_events = security_events

    def _window_start(
        self,
    ) -> int:
        return (
            now_epoch()
            - (
                LOGIN_WINDOW_MINUTES
                * 60
            )
        )

    def recent_failures(
        self,
        email: str,
    ) -> int:
        row = self.db.fetchone(
            """
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE email = ?
              AND success = 0
              AND created_at >= ?
            """,
            (
                normalize_email(
                    email
                ),
                self._window_start(),
            ),
        )

        return (
            int(
                row["total"]
            )
            if row
            else 0
        )

    def record(
        self,
        email: str,
        success: bool,
        ip: Optional[str],
        user_agent: Optional[str],
        reason: Optional[str],
    ) -> None:
        self.db.execute(
            """
            INSERT INTO login_attempts(
                email,
                success,
                ip_hash,
                user_agent_hash,
                reason,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                normalize_email(
                    email
                ),
                1 if success else 0,
                (
                    sha256_text(ip)
                    if ip
                    else None
                ),
                (
                    sha256_text(
                        user_agent
                    )
                    if user_agent
                    else None
                ),
                reason,
                now_epoch(),
            ),
        )


# ============================================================
# SESSION MANAGER
# ============================================================

class SessionManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
    ):
        self.db = db
        self.audit = audit

    def create(
        self,
        user_id: str,
        device_id: Optional[str] = None,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Tuple[str, str]:
        session_id = new_id(
            "session"
        )

        token = secure_token(48)

        token_hash = hash_token(
            token
        )

        now = utc_now()

        expires_at = (
            now_epoch()
            + (
                SESSION_TTL_MINUTES
                * 60
            )
        )

        self.db.execute(
            """
            INSERT INTO identity_sessions(
                id,
                user_id,
                token_hash,
                device_id,
                ip_hash,
                user_agent_hash,
                created_at,
                last_seen_at,
                expires_at,
                revoked_at,
                status
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                NULL, 'ACTIVE'
            )
            """,
            (
                session_id,
                user_id,
                token_hash,
                device_id,
                (
                    sha256_text(ip)
                    if ip
                    else None
                ),
                (
                    sha256_text(
                        user_agent
                    )
                    if user_agent
                    else None
                ),
                now,
                now,
                expires_at,
            ),
        )

        self.audit.emit(
            "SESSION_CREATED",
            target=session_id,
            details={
                "user_id":
                    user_id,
                "device_id":
                    device_id,
            },
        )

        return (
            session_id,
            token,
        )

    def verify(
        self,
        token: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        token_hash = hash_token(
            token
        )

        row = self.db.fetchone(
            """
            SELECT *
            FROM identity_sessions
            WHERE token_hash = ?
              AND status = 'ACTIVE'
            """,
            (token_hash,),
        )

        if not row:
            return None

        session = dict(row)

        if int(
            session["expires_at"]
        ) < now_epoch():
            self.revoke(
                session["id"]
            )
            return None

        last_seen = datetime.fromisoformat(
            session[
                "last_seen_at"
            ]
        )

        idle_limit = (
            utc_dt()
            - timedelta(
                minutes=
                    SESSION_IDLE_TIMEOUT_MINUTES
            )
        )

        if last_seen < idle_limit:
            self.revoke(
                session["id"]
            )
            return None

        self.db.execute(
            """
            UPDATE identity_sessions
            SET last_seen_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                session["id"],
            ),
        )

        return session

    def revoke(
        self,
        session_id: str,
    ) -> None:
        self.db.execute(
            """
            UPDATE identity_sessions
            SET status = 'REVOKED',
                revoked_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                session_id,
            ),
        )

        self.audit.emit(
            "SESSION_REVOKED",
            target=session_id,
        )

    def revoke_all_for_user(
        self,
        user_id: str,
    ) -> None:
        self.db.execute(
            """
            UPDATE identity_sessions
            SET status = 'REVOKED',
                revoked_at = ?
            WHERE user_id = ?
              AND status = 'ACTIVE'
            """,
            (
                utc_now(),
                user_id,
            ),
        )

        self.audit.emit(
            "ALL_SESSIONS_REVOKED",
            target=user_id,
        )


# ============================================================
# AUTHENTICATION
# ============================================================

@dataclass
class AuthenticationResult:
    success: bool
    status: str
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    session_token: Optional[str] = None
    requires_mfa: bool = False
    details: Dict[str, Any] = field(
        default_factory=dict
    )


class AuthenticationService:
    def __init__(
        self,
        db: Database,
        users: UserManager,
        login_protection: LoginProtection,
        sessions: SessionManager,
        security_events: SecurityEvents,
    ):
        self.db = db
        self.users = users
        self.login_protection = login_protection
        self.sessions = sessions
        self.security_events = security_events

    def authenticate(
        self,
        email: str,
        password: str,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> AuthenticationResult:
        email = normalize_email(
            email
        )

        user = self.users.get_by_email(
            email
        )

        if not user:
            self.login_protection.record(
                email,
                False,
                ip,
                user_agent,
                "USER_NOT_FOUND",
            )

            return AuthenticationResult(
                False,
                "INVALID_CREDENTIALS",
            )

        user_id = str(
            user["id"]
        )

        locked_until = user.get(
            "locked_until"
        )

        if (
            locked_until is not None
            and int(locked_until) > now_epoch()
        ):
            self.security_events.emit(
                "LOGIN_BLOCKED_ACCOUNT_LOCKED",
                "HIGH",
                user_id=user_id,
                ip=ip,
                device_id=device_id,
            )

            return AuthenticationResult(
                False,
                "ACCOUNT_LOCKED",
                user_id=user_id,
            )

        if user["status"] != "ACTIVE":
            return AuthenticationResult(
                False,
                "ACCOUNT_NOT_ACTIVE",
                user_id=user_id,
            )

        recent_failures = (
            self.login_protection.recent_failures(
                email
            )
        )

        if (
            recent_failures
            >= LOGIN_MAX_FAILURES
        ):
            locked_until_epoch = (
                now_epoch()
                + (
                    ACCOUNT_LOCK_MINUTES
                    * 60
                )
            )

            self.db.execute(
                """
                UPDATE identity_users
                SET status = 'LOCKED',
                    locked_until = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    locked_until_epoch,
                    utc_now(),
                    user_id,
                ),
            )

            self.security_events.emit(
                "ACCOUNT_AUTO_LOCKED",
                "CRITICAL",
                user_id=user_id,
                ip=ip,
                device_id=device_id,
                details={
                    "recent_failures":
                        recent_failures,
                },
            )

            return AuthenticationResult(
                False,
                "ACCOUNT_LOCKED",
                user_id=user_id,
            )

        password_ok = (
            PasswordManager.verify_password(
                password,
                user["password_hash"],
                user["password_salt"],
            )
        )

        if not password_ok:
            failures = (
                int(
                    user[
                        "failed_login_count"
                    ]
                )
                + 1
            )

            self.db.execute(
                """
                UPDATE identity_users
                SET failed_login_count = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    failures,
                    utc_now(),
                    user_id,
                ),
            )

            self.login_protection.record(
                email,
                False,
                ip,
                user_agent,
                "INVALID_PASSWORD",
            )

            self.security_events.emit(
                "LOGIN_FAILED",
                "MEDIUM",
                user_id=user_id,
                ip=ip,
                device_id=device_id,
            )

            return AuthenticationResult(
                False,
                "INVALID_CREDENTIALS",
                user_id=user_id,
            )

        if bool(
            user[
                "mfa_required"
            ]
        ):
            return AuthenticationResult(
                True,
                "MFA_REQUIRED",
                user_id=user_id,
                requires_mfa=True,
            )

        session_id, session_token = (
            self.sessions.create(
                user_id=user_id,
                device_id=device_id,
                ip=ip,
                user_agent=user_agent,
            )
        )

        self.db.execute(
            """
            UPDATE identity_users
            SET failed_login_count = 0,
                locked_until = NULL,
                status = 'ACTIVE',
                last_login_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                utc_now(),
                user_id,
            ),
        )

        self.login_protection.record(
            email,
            True,
            ip,
            user_agent,
            "LOGIN_SUCCESS",
        )

        self.security_events.emit(
            "LOGIN_SUCCESS",
            "INFO",
            user_id=user_id,
            ip=ip,
            device_id=device_id,
        )

        return AuthenticationResult(
            True,
            "AUTHENTICATED",
            user_id=user_id,
            session_id=session_id,
            session_token=session_token,
        )


# ============================================================
# VERIFICATION + RECOVERY
# ============================================================

class VerificationManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
        users: UserManager,
    ):
        self.db = db
        self.audit = audit
        self.users = users

    def create_email_verification(
        self,
        user_id: str,
    ) -> str:
        token = secure_token(40)

        self.db.execute(
            """
            INSERT INTO verification_tokens(
                id,
                user_id,
                token_hash,
                verification_type,
                expires_at,
                used_at,
                created_at
            )
            VALUES (
                ?, ?, ?, 'EMAIL',
                ?, NULL, ?
            )
            """,
            (
                new_id(
                    "verify"
                ),
                user_id,
                hash_token(token),
                (
                    now_epoch()
                    + (
                        VERIFICATION_TOKEN_MINUTES
                        * 60
                    )
                ),
                utc_now(),
            ),
        )

        return token

    def verify_email_token(
        self,
        token: str,
    ) -> bool:
        row = self.db.fetchone(
            """
            SELECT *
            FROM verification_tokens
            WHERE token_hash = ?
              AND verification_type = 'EMAIL'
              AND used_at IS NULL
            """,
            (
                hash_token(token),
            ),
        )

        if not row:
            return False

        if int(
            row["expires_at"]
        ) < now_epoch():
            return False

        user_id = str(
            row["user_id"]
        )

        self.users.mark_email_verified(
            user_id
        )

        self.db.execute(
            """
            UPDATE verification_tokens
            SET used_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                row["id"],
            ),
        )

        return True


class RecoveryManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
        users: UserManager,
        sessions: SessionManager,
    ):
        self.db = db
        self.audit = audit
        self.users = users
        self.sessions = sessions

    def create(
        self,
        user_id: str,
    ) -> str:
        token = secure_token(48)

        self.db.execute(
            """
            INSERT INTO recovery_tokens(
                id,
                user_id,
                token_hash,
                expires_at,
                used_at,
                created_at
            )
            VALUES (
                ?, ?, ?, ?, NULL, ?
            )
            """,
            (
                new_id(
                    "recovery"
                ),
                user_id,
                hash_token(token),
                (
                    now_epoch()
                    + (
                        RECOVERY_TOKEN_MINUTES
                        * 60
                    )
                ),
                utc_now(),
            ),
        )

        self.audit.emit(
            "RECOVERY_TOKEN_CREATED",
            target=user_id,
        )

        return token

    def reset_password(
        self,
        token: str,
        new_password: str,
    ) -> bool:
        row = self.db.fetchone(
            """
            SELECT *
            FROM recovery_tokens
            WHERE token_hash = ?
              AND used_at IS NULL
            """,
            (
                hash_token(token),
            ),
        )

        if not row:
            return False

        if int(
            row["expires_at"]
        ) < now_epoch():
            return False

        user_id = str(
            row["user_id"]
        )

        self.users.change_password(
            user_id,
            new_password,
        )

        self.sessions.revoke_all_for_user(
            user_id
        )

        self.db.execute(
            """
            UPDATE recovery_tokens
            SET used_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                row["id"],
            ),
        )

        self.audit.emit(
            "PASSWORD_RECOVERY_COMPLETED",
            target=user_id,
        )

        return True


# ============================================================
# TRUSTED DEVICES
# ============================================================

class TrustedDeviceManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
    ):
        self.db = db
        self.audit = audit

    def trust(
        self,
        user_id: str,
        device_id: str,
        device_name: Optional[str] = None,
        fingerprint: Optional[str] = None,
    ) -> str:
        existing = self.db.fetchone(
            """
            SELECT id
            FROM trusted_devices
            WHERE user_id = ?
              AND device_id = ?
            """,
            (
                user_id,
                device_id,
            ),
        )

        now = utc_now()

        fingerprint_hash = (
            sha256_text(
                fingerprint
            )
            if fingerprint
            else None
        )

        if existing:
            trusted_id = str(
                existing["id"]
            )

            self.db.execute(
                """
                UPDATE trusted_devices
                SET device_name = ?,
                    fingerprint_hash = ?,
                    status = 'TRUSTED',
                    last_seen_at = ?
                WHERE id = ?
                """,
                (
                    device_name,
                    fingerprint_hash,
                    now,
                    trusted_id,
                ),
            )

            return trusted_id

        trusted_id = new_id(
            "device"
        )

        self.db.execute(
            """
            INSERT INTO trusted_devices(
                id,
                user_id,
                device_id,
                device_name,
                fingerprint_hash,
                status,
                trusted_at,
                last_seen_at
            )
            VALUES (
                ?, ?, ?, ?, ?,
                'TRUSTED', ?, ?
            )
            """,
            (
                trusted_id,
                user_id,
                device_id,
                device_name,
                fingerprint_hash,
                now,
                now,
            ),
        )

        self.audit.emit(
            "DEVICE_TRUSTED",
            target=trusted_id,
            details={
                "user_id":
                    user_id,
                "device_id":
                    device_id,
            },
        )

        return trusted_id


# ============================================================
# API TOKENS
# ============================================================

class APITokenManager:
    def __init__(
        self,
        db: Database,
        audit: Audit,
    ):
        self.db = db
        self.audit = audit

    def create(
        self,
        user_id: str,
        name: str,
        scopes: List[str],
        expires_days: Optional[int] = None,
    ) -> str:
        token = (
            "majd_"
            + secure_token(48)
        )

        expires_at = None

        if expires_days is None:
            expires_days = (
                API_TOKEN_DEFAULT_DAYS
            )

        if expires_days > 0:
            expires_at = (
                now_epoch()
                + (
                    int(
                        expires_days
                    )
                    * 86400
                )
            )

        token_id = new_id(
            "api"
        )

        self.db.execute(
            """
            INSERT INTO api_tokens(
                id,
                user_id,
                name,
                token_hash,
                scopes,
                status,
                expires_at,
                last_used_at,
                created_at,
                revoked_at
            )
            VALUES (
                ?, ?, ?, ?, ?,
                'ACTIVE', ?, NULL, ?, NULL
            )
            """,
            (
                token_id,
                user_id,
                name,
                hash_token(token),
                json_dumps(
                    sorted(
                        set(scopes)
                    )
                ),
                expires_at,
                utc_now(),
            ),
        )

        self.audit.emit(
            "API_TOKEN_CREATED",
            target=token_id,
            details={
                "user_id":
                    user_id,
                "name":
                    name,
                "scopes":
                    scopes,
            },
        )

        return token

    def verify(
        self,
        token: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM api_tokens
            WHERE token_hash = ?
              AND status = 'ACTIVE'
            """,
            (
                hash_token(token),
            ),
        )

        if not row:
            return None

        result = dict(row)

        expires_at = result.get(
            "expires_at"
        )

        if (
            expires_at is not None
            and int(expires_at)
            < now_epoch()
        ):
            return None

        self.db.execute(
            """
            UPDATE api_tokens
            SET last_used_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                result["id"],
            ),
        )

        result["scopes"] = (
            json_loads(
                result["scopes"],
                [],
            )
        )

        return result


# ============================================================
# OWNER SECURITY ACTIONS
# ============================================================

class OwnerSecurityActions:
    def __init__(
        self,
        db: Database,
        audit: Audit,
    ):
        self.db = db
        self.audit = audit

    def require(
        self,
        action_type: str,
        title: str,
        details: Any,
    ) -> str:
        existing = self.db.fetchone(
            """
            SELECT id
            FROM owner_security_actions
            WHERE action_type = ?
              AND status = 'PENDING'
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (action_type,),
        )

        if existing:
            return str(
                existing["id"]
            )

        action_id = new_id(
            "owner_security"
        )

        self.db.execute(
            """
            INSERT INTO owner_security_actions(
                id,
                action_type,
                title,
                details,
                status,
                created_at,
                completed_at
            )
            VALUES (
                ?, ?, ?, ?,
                'PENDING', ?, NULL
            )
            """,
            (
                action_id,
                action_type,
                title,
                json_dumps(details),
                utc_now(),
            ),
        )

        self.audit.emit(
            "OWNER_SECURITY_ACTION_REQUIRED",
            target=action_id,
            details={
                "action_type":
                    action_type,
                "title":
                    title,
            },
        )

        return action_id


# ============================================================
# EXTERNAL SECURITY PROVIDERS
# ============================================================

@dataclass
class ExternalProviderHealth:
    configured: bool
    healthy: bool
    status: str
    details: Dict[str, Any] = field(
        default_factory=dict
    )


class ExternalProviderRegistry:
    """
    Tracks MFA/biometric/passkey/WhatsApp/SMS providers.

    Listing a provider does not mean it is active.
    """

    PROVIDERS = {
        "webauthn": "PASSKEY",
        "biometric": "BIOMETRIC",
        "sms_mfa": "SMS",
        "whatsapp_mfa": "WHATSAPP",
        "email_mfa": "EMAIL",
    }

    def __init__(
        self,
        db: Database,
    ):
        self.db = db

    def initialize(
        self,
    ) -> None:
        for name, provider_type in (
            self.PROVIDERS.items()
        ):
            self.db.execute(
                """
                INSERT INTO external_security_providers(
                    provider_name,
                    provider_type,
                    configured,
                    healthy,
                    status,
                    details,
                    last_checked_at
                )
                VALUES (
                    ?, ?, 0, 0,
                    'NOT_CONFIGURED',
                    ?, ?
                )
                ON CONFLICT(provider_name)
                DO NOTHING
                """,
                (
                    name,
                    provider_type,
                    json_dumps(
                        {
                            "message":
                                "Real adapter not connected."
                        }
                    ),
                    utc_now(),
                ),
            )

    def report(
        self,
    ) -> Dict[str, Any]:
        rows = self.db.fetchall(
            """
            SELECT *
            FROM external_security_providers
            ORDER BY provider_name
            """
        )

        return {
            row[
                "provider_name"
            ]: {
                "type":
                    row[
                        "provider_type"
                    ],
                "configured":
                    bool(
                        row[
                            "configured"
                        ]
                    ),
                "healthy":
                    bool(
                        row[
                            "healthy"
                        ]
                    ),
                "status":
                    row[
                        "status"
                    ],
            }
            for row in rows
        }


# ============================================================
# REPORT
# ============================================================

class SecurityReport:
    def __init__(
        self,
        db: Database,
        providers: ExternalProviderRegistry,
    ):
        self.db = db
        self.providers = providers

    def generate(
        self,
    ) -> Dict[str, Any]:
        users = self.db.fetchone(
            """
            SELECT COUNT(*) AS total
            FROM identity_users
            """
        )

        active_sessions = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM identity_sessions
                WHERE status = 'ACTIVE'
                """
            )
        )

        locked_users = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM identity_users
                WHERE status = 'LOCKED'
                """
            )
        )

        organizations = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM organizations
                """
            )
        )

        critical_events = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM security_events
                WHERE severity = 'CRITICAL'
                """
            )
        )

        return {
            "project":
                PROJECT_CODE,
            "component":
                COMPONENT_NAME,
            "version":
                VERSION,
            "generated_at":
                utc_now(),

            "counts": {
                "users":
                    int(
                        users["total"]
                    ),
                "organizations":
                    int(
                        organizations[
                            "total"
                        ]
                    ),
                "active_sessions":
                    int(
                        active_sessions[
                            "total"
                        ]
                    ),
                "locked_users":
                    int(
                        locked_users[
                            "total"
                        ]
                    ),
                "critical_security_events":
                    int(
                        critical_events[
                            "total"
                        ]
                    ),
            },

            "external_security_providers":
                self.providers.report(),
        }


# ============================================================
# MAJD EMAIL SECURITY SYSTEM
# ============================================================

class MajdEmailSecurityIdentity:
    def __init__(
        self,
    ):
        self.db = Database(
            DB_PATH
        )

        self.audit = Audit(
            self.db
        )

        self.security_events = (
            SecurityEvents(
                self.db,
                self.audit,
            )
        )

        self.users = UserManager(
            self.db,
            self.audit,
            self.security_events,
        )

        self.organizations = (
            OrganizationManager(
                self.db,
                self.audit,
                self.users,
            )
        )

        self.login_protection = (
            LoginProtection(
                self.db,
                self.security_events,
            )
        )

        self.sessions = (
            SessionManager(
                self.db,
                self.audit,
            )
        )

        self.authentication = (
            AuthenticationService(
                self.db,
                self.users,
                self.login_protection,
                self.sessions,
                self.security_events,
            )
        )

        self.verification = (
            VerificationManager(
                self.db,
                self.audit,
                self.users,
            )
        )

        self.recovery = (
            RecoveryManager(
                self.db,
                self.audit,
                self.users,
                self.sessions,
            )
        )

        self.devices = (
            TrustedDeviceManager(
                self.db,
                self.audit,
            )
        )

        self.api_tokens = (
            APITokenManager(
                self.db,
                self.audit,
            )
        )

        self.owner_actions = (
            OwnerSecurityActions(
                self.db,
                self.audit,
            )
        )

        self.providers = (
            ExternalProviderRegistry(
                self.db
            )
        )

        self.providers.initialize()

        self.reporter = (
            SecurityReport(
                self.db,
                self.providers,
            )
        )

        self.audit.emit(
            "SECURITY_IDENTITY_INITIALIZED",
            target=COMPONENT_NAME,
            details={
                "version":
                    VERSION,
            },
        )

    def health(
        self,
    ) -> Dict[str, Any]:
        database_healthy = True
        database_error = None

        try:
            self.db.fetchone(
                "SELECT 1 AS ok"
            )
        except Exception as exc:
            database_healthy = False
            database_error = (
                f"{type(exc).__name__}: "
                f"{exc}"
            )

        return {
            "component":
                COMPONENT_NAME,
            "database": {
                "configured":
                    True,
                "healthy":
                    database_healthy,
                "status":
                    (
                        "HEALTHY"
                        if database_healthy
                        else "FAILED"
                    ),
                "error":
                    database_error,
            },
            "external_providers":
                self.providers.report(),
        }


# ============================================================
# INTEGRATION API FOR FILE 01 / 02
# ============================================================

def build_security_capabilities(
) -> Dict[str, Any]:
    system = (
        MajdEmailSecurityIdentity()
    )

    return {
        "component":
            COMPONENT_NAME,

        "version":
            VERSION,

        "health":
            system.health,

        "create_user":
            system.users.create_user,

        "get_user_by_email":
            system.users.get_by_email,

        "create_organization":
            system.organizations.create,

        "add_organization_member":
            system.organizations.add_member,

        "authenticate":
            system.authentication.authenticate,

        "verify_session":
            system.sessions.verify,

        "revoke_session":
            system.sessions.revoke,

        "create_email_verification":
            system.verification.create_email_verification,

        "verify_email_token":
            system.verification.verify_email_token,

        "create_recovery_token":
            system.recovery.create,

        "reset_password":
            system.recovery.reset_password,

        "trust_device":
            system.devices.trust,

        "create_api_token":
            system.api_tokens.create,

        "verify_api_token":
            system.api_tokens.verify,

        "require_owner_security_action":
            system.owner_actions.require,

        "security_report":
            system.reporter.generate,
    }


# ============================================================
# CLI
# ============================================================

def print_json(
    value: Any,
) -> None:
    print(
        json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            default=str,
        )
    )


def usage(
) -> None:
    print(
        f"""
{APP_NAME}
{COMPONENT_NAME}
Version {VERSION}

Usage:

  python3 {FILE_NAME} health

  python3 {FILE_NAME} status

  python3 {FILE_NAME} create-user user@example.com "StrongPassword!"

  python3 {FILE_NAME} create-owner owner@example.com "StrongPassword!"

  python3 {FILE_NAME} login user@example.com "StrongPassword!"

  python3 {FILE_NAME} create-org "My Company" my-company owner@example.com

  python3 {FILE_NAME} verify-email-token TOKEN

Notes:

- Passwords are stored using PBKDF2-HMAC-SHA256 with per-user salts.
- Session tokens are stored only as hashes.
- Recovery tokens are stored only as hashes.
- API tokens are stored only as hashes.
- External MFA/passkey/biometric/WhatsApp/SMS providers remain
  NOT_CONFIGURED until real verified adapters are connected.
""".strip()
    )


def run_cli(
    system: MajdEmailSecurityIdentity,
    argv: List[str],
) -> int:
    if not argv:
        usage()
        return 0

    command = (
        argv[0]
        .strip()
        .lower()
    )

    if command in {
        "help",
        "--help",
        "-h",
    }:
        usage()
        return 0

    if command == "health":
        result = (
            system.health()
        )

        print_json(
            result
        )

        return (
            0
            if result[
                "database"
            ][
                "healthy"
            ]
            else 1
        )

    if command == "status":
        print_json(
            system.reporter.generate()
        )

        return 0

    if command == "create-user":
        if len(argv) < 3:
            print(
                "ERROR: email and password required.",
                file=sys.stderr,
            )
            return 2

        user_id = (
            system.users.create_user(
                argv[1],
                argv[2],
                role="USER",
            )
        )

        token = (
            system.verification.create_email_verification(
                user_id
            )
        )

        print_json(
            {
                "created":
                    True,
                "user_id":
                    user_id,
                "verification_token":
                    token,
            }
        )

        return 0

    if command == "create-owner":
        if len(argv) < 3:
            print(
                "ERROR: email and password required.",
                file=sys.stderr,
            )
            return 2

        existing_owner = (
            system.db.fetchone(
                """
                SELECT id
                FROM identity_users
                WHERE role = ?
                LIMIT 1
                """,
                (
                    SUPREME_OWNER,
                ),
            )
        )

        if existing_owner:
            print(
                "ERROR: SUPREME_OWNER already exists.",
                file=sys.stderr,
            )
            return 1

        user_id = (
            system.users.create_user(
                argv[1],
                argv[2],
                role=SUPREME_OWNER,
            )
        )

        print_json(
            {
                "created":
                    True,
                "user_id":
                    user_id,
                "role":
                    SUPREME_OWNER,
            }
        )

        return 0

    if command == "login":
        if len(argv) < 3:
            print(
                "ERROR: email and password required.",
                file=sys.stderr,
            )
            return 2

        result = (
            system.authentication.authenticate(
                argv[1],
                argv[2],
            )
        )

        print_json(
            {
                "success":
                    result.success,
                "status":
                    result.status,
                "user_id":
                    result.user_id,
                "session_id":
                    result.session_id,
                "session_token":
                    result.session_token,
                "requires_mfa":
                    result.requires_mfa,
                "details":
                    result.details,
            }
        )

        return (
            0
            if result.success
            else 1
        )

    if command == "create-org":
        if len(argv) < 4:
            print(
                (
                    "ERROR: usage: create-org "
                    "\"Company Name\" slug owner@example.com"
                ),
                file=sys.stderr,
            )
            return 2

        owner = (
            system.users.get_by_email(
                argv[3]
            )
        )

        if not owner:
            print(
                "ERROR: owner user not found.",
                file=sys.stderr,
            )
            return 1

        org_id = (
            system.organizations.create(
                argv[1],
                argv[2],
                owner["id"],
            )
        )

        print_json(
            {
                "created":
                    True,
                "organization_id":
                    org_id,
            }
        )

        return 0

    if command == "verify-email-token":
        if len(argv) < 2:
            print(
                "ERROR: token required.",
                file=sys.stderr,
            )
            return 2

        success = (
            system.verification.verify_email_token(
                argv[1]
            )
        )

        print_json(
            {
                "verified":
                    success,
            }
        )

        return (
            0
            if success
            else 1
        )

    print(
        f"ERROR: unknown command: {command}",
        file=sys.stderr,
    )

    usage()

    return 2


# ============================================================
# MAIN
# ============================================================

def main(
) -> int:
    try:
        system = (
            MajdEmailSecurityIdentity()
        )

        return run_cli(
            system,
            sys.argv[1:],
        )

    except KeyboardInterrupt:
        return 130

    except Exception as exc:
        logger.exception(
            "MAJD EMAIL Security + Identity fatal error."
        )

        print_json(
            {
                "success":
                    False,
                "error_type":
                    type(exc).__name__,
                "error":
                    str(exc),
            }
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(
        main()
    )
