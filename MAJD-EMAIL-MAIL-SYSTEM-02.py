#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
MAJD EMAIL
MAJD-EMAIL-MAIL-SYSTEM-02.py
====================================

MAJD EMAIL REAL MAIL SYSTEM

File 02 is the real email-domain/mailbox/message layer of MAJD EMAIL.

Responsibilities
----------------
- Email domains
- Email accounts
- Mailboxes
- Folders
- Messages
- Threads
- Attachments metadata
- Outbound queue
- SMTP transport adapter
- IMAP verification adapter
- Local mailbox delivery
- Message state
- Read/unread
- Star/archive/trash
- Spam flags
- Phishing/security flags
- Email authentication configuration state
- DKIM/SPF/DMARC readiness tracking
- Quotas
- Audit events
- Safe delivery retries
- Provider health verification
- Future integration hooks for File 01

Important rule
--------------
An external SMTP, IMAP, DNS, DKIM, payment, AI, or third-party
capability is NEVER reported operational unless a real configured
adapter passes an actual health check.

Project:
    MAJD-EMAIL

File:
    MAJD-EMAIL-MAIL-SYSTEM-02.py

Version:
    1.0.0

Copyright:
    MAJD EMAIL
"""

from __future__ import annotations

import base64
import email
import hashlib
import hmac
import imaplib
import json
import logging
import mimetypes
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.header import Header
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ============================================================
# IDENTITY
# ============================================================

APP_NAME = "MAJD EMAIL"
PROJECT_CODE = "MAJD-EMAIL"

FILE_NAME = "MAJD-EMAIL-MAIL-SYSTEM-02.py"
COMPONENT_NAME = "MAJD EMAIL MAIL SYSTEM"
VERSION = "1.0.0"

OWNER_ROLE = "SUPREME_OWNER"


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
MAIL_DIR = DATA_DIR / "mail"
ATTACHMENTS_DIR = DATA_DIR / "attachments"
LOG_DIR = ROOT / "logs"
STATE_DIR = ROOT / "state"

for directory in (
    DATA_DIR,
    MAIL_DIR,
    ATTACHMENTS_DIR,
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
        str(
            DATA_DIR /
            "majd_email.sqlite3"
        ),
    )
)

LOG_PATH = (
    LOG_DIR /
    "majd-email-mail-system.log"
)


# ============================================================
# CONFIGURATION
# ============================================================

SMTP_HOST = os.getenv(
    "MAJD_EMAIL_SMTP_HOST",
    "",
).strip()

SMTP_PORT = int(
    os.getenv(
        "MAJD_EMAIL_SMTP_PORT",
        "587",
    )
)

SMTP_USERNAME = os.getenv(
    "MAJD_EMAIL_SMTP_USERNAME",
    "",
).strip()

SMTP_PASSWORD = os.getenv(
    "MAJD_EMAIL_SMTP_PASSWORD",
    "",
)

SMTP_SECURITY = os.getenv(
    "MAJD_EMAIL_SMTP_SECURITY",
    "starttls",
).strip().lower()

SMTP_TIMEOUT = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_SMTP_TIMEOUT",
            "30",
        )
    ),
)

SMTP_FROM_DOMAIN = os.getenv(
    "MAJD_EMAIL_SMTP_FROM_DOMAIN",
    "",
).strip().lower()


IMAP_HOST = os.getenv(
    "MAJD_EMAIL_IMAP_HOST",
    "",
).strip()

IMAP_PORT = int(
    os.getenv(
        "MAJD_EMAIL_IMAP_PORT",
        "993",
    )
)

IMAP_USERNAME = os.getenv(
    "MAJD_EMAIL_IMAP_USERNAME",
    "",
).strip()

IMAP_PASSWORD = os.getenv(
    "MAJD_EMAIL_IMAP_PASSWORD",
    "",
)

IMAP_SSL = os.getenv(
    "MAJD_EMAIL_IMAP_SSL",
    "1",
).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

IMAP_TIMEOUT = max(
    5,
    int(
        os.getenv(
            "MAJD_EMAIL_IMAP_TIMEOUT",
            "30",
        )
    ),
)


DEFAULT_MAILBOX_QUOTA_MB = max(
    100,
    int(
        os.getenv(
            "MAJD_EMAIL_DEFAULT_QUOTA_MB",
            "5120",
        )
    ),
)

MAX_ATTACHMENT_BYTES = max(
    1024 * 1024,
    int(
        os.getenv(
            "MAJD_EMAIL_MAX_ATTACHMENT_BYTES",
            str(25 * 1024 * 1024),
        )
    ),
)

OUTBOUND_MAX_ATTEMPTS = max(
    1,
    int(
        os.getenv(
            "MAJD_EMAIL_OUTBOUND_MAX_ATTEMPTS",
            "5",
        )
    ),
)

OUTBOUND_RETRY_SECONDS = max(
    10,
    int(
        os.getenv(
            "MAJD_EMAIL_OUTBOUND_RETRY_SECONDS",
            "60",
        )
    ),
)


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger(
    "majd_email_mail_system"
)

logger.setLevel(
    logging.INFO
)

_formatter = logging.Formatter(
    "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)

if not logger.handlers:
    console_handler = logging.StreamHandler(
        sys.stdout
    )
    console_handler.setFormatter(
        _formatter
    )
    logger.addHandler(
        console_handler
    )

    try:
        file_handler = logging.FileHandler(
            LOG_PATH,
            encoding="utf-8",
        )
        file_handler.setFormatter(
            _formatter
        )
        logger.addHandler(
            file_handler
        )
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


def unix_now() -> int:
    return int(
        time.time()
    )


def new_id(
    prefix: str,
) -> str:
    return (
        f"{prefix}_"
        f"{uuid.uuid4().hex}"
    )


def normalize_email(
    value: str,
) -> str:
    return value.strip().lower()


def normalize_domain(
    value: str,
) -> str:
    return value.strip().lower().rstrip(".")


def validate_email(
    value: str,
) -> bool:
    value = normalize_email(
        value
    )

    if len(value) > 254:
        return False

    return bool(
        EMAIL_RE.fullmatch(
            value
        )
    )


def validate_domain(
    domain: str,
) -> bool:
    domain = normalize_domain(
        domain
    )

    if not domain:
        return False

    if len(domain) > 253:
        return False

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    label_re = re.compile(
        r"^[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
    )

    return all(
        bool(
            label_re.fullmatch(
                label
            )
        )
        for label in labels
    )


def json_dumps(
    value: Any,
) -> str:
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
        return json.loads(
            value
        )
    except Exception:
        return default


def sha256_bytes(
    value: bytes,
) -> str:
    return hashlib.sha256(
        value
    ).hexdigest()


def sha256_text(
    value: str,
) -> str:
    return sha256_bytes(
        value.encode(
            "utf-8"
        )
    )


def secure_token(
    length: int = 32,
) -> str:
    return secrets.token_urlsafe(
        length
    )


def safe_filename(
    filename: str,
) -> str:
    filename = (
        filename
        .replace("\\", "_")
        .replace("/", "_")
        .replace("\x00", "")
        .strip()
    )

    filename = re.sub(
        r"[^A-Za-z0-9._()\- ]+",
        "_",
        filename,
    )

    return (
        filename[:180]
        or "attachment.bin"
    )


def split_email(
    address: str,
) -> Tuple[str, str]:
    address = normalize_email(
        address
    )

    if not validate_email(
        address
    ):
        raise ValueError(
            "Invalid email address."
        )

    local, domain = address.rsplit(
        "@",
        1,
    )

    return (
        local,
        domain,
    )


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

        connection.row_factory = (
            sqlite3.Row
        )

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
        CREATE TABLE IF NOT EXISTS mail_domains (
            id TEXT PRIMARY KEY,
            domain TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL,
            is_primary INTEGER NOT NULL DEFAULT 0,
            inbound_enabled INTEGER NOT NULL DEFAULT 1,
            outbound_enabled INTEGER NOT NULL DEFAULT 1,
            catch_all_enabled INTEGER NOT NULL DEFAULT 0,
            catch_all_account_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS domain_authentication (
            domain_id TEXT PRIMARY KEY,
            spf_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
            spf_record TEXT,
            dkim_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
            dkim_selector TEXT,
            dkim_public_key TEXT,
            dkim_private_key_ref TEXT,
            dmarc_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
            dmarc_record TEXT,
            mx_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
            mx_records TEXT,
            last_verified_at TEXT,
            verification_details TEXT,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(domain_id)
                REFERENCES mail_domains(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS mail_accounts (
            id TEXT PRIMARY KEY,
            domain_id TEXT NOT NULL,
            local_part TEXT NOT NULL,
            email_address TEXT NOT NULL UNIQUE,
            display_name TEXT,
            status TEXT NOT NULL,
            account_type TEXT NOT NULL DEFAULT 'USER',
            quota_bytes INTEGER NOT NULL,
            used_bytes INTEGER NOT NULL DEFAULT 0,
            forwarding_enabled INTEGER NOT NULL DEFAULT 0,
            forwarding_address TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(domain_id)
                REFERENCES mail_domains(id)
                ON DELETE CASCADE,
            UNIQUE(domain_id, local_part)
        );

        CREATE TABLE IF NOT EXISTS mail_aliases (
            id TEXT PRIMARY KEY,
            domain_id TEXT NOT NULL,
            alias_address TEXT NOT NULL UNIQUE,
            destination_account_id TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(domain_id)
                REFERENCES mail_domains(id)
                ON DELETE CASCADE,
            FOREIGN KEY(destination_account_id)
                REFERENCES mail_accounts(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS mail_folders (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            name TEXT NOT NULL,
            system_name TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(account_id)
                REFERENCES mail_accounts(id)
                ON DELETE CASCADE,
            UNIQUE(account_id, name)
        );

        CREATE TABLE IF NOT EXISTS mail_threads (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            subject_key TEXT NOT NULL,
            last_message_at TEXT NOT NULL,
            message_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(account_id)
                REFERENCES mail_accounts(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_threads_account
        ON mail_threads(account_id, last_message_at);

        CREATE TABLE IF NOT EXISTS mail_messages (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            folder_id TEXT NOT NULL,
            thread_id TEXT,
            internet_message_id TEXT,
            direction TEXT NOT NULL,
            sender_address TEXT NOT NULL,
            sender_name TEXT,
            recipients_to TEXT NOT NULL,
            recipients_cc TEXT,
            recipients_bcc TEXT,
            reply_to TEXT,
            subject TEXT,
            body_text TEXT,
            body_html TEXT,
            raw_headers TEXT,
            raw_size INTEGER NOT NULL DEFAULT 0,
            is_read INTEGER NOT NULL DEFAULT 0,
            is_starred INTEGER NOT NULL DEFAULT 0,
            is_spam INTEGER NOT NULL DEFAULT 0,
            is_phishing INTEGER NOT NULL DEFAULT 0,
            malware_status TEXT NOT NULL DEFAULT 'NOT_SCANNED',
            security_score INTEGER NOT NULL DEFAULT 0,
            delivery_status TEXT,
            provider_message_id TEXT,
            sent_at TEXT,
            received_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(account_id)
                REFERENCES mail_accounts(id)
                ON DELETE CASCADE,
            FOREIGN KEY(folder_id)
                REFERENCES mail_folders(id)
                ON DELETE CASCADE,
            FOREIGN KEY(thread_id)
                REFERENCES mail_threads(id)
                ON DELETE SET NULL
        );

        CREATE INDEX IF NOT EXISTS idx_messages_account_folder
        ON mail_messages(
            account_id,
            folder_id,
            created_at
        );

        CREATE INDEX IF NOT EXISTS idx_messages_thread
        ON mail_messages(
            thread_id,
            created_at
        );

        CREATE INDEX IF NOT EXISTS idx_messages_sender
        ON mail_messages(
            sender_address,
            created_at
        );

        CREATE TABLE IF NOT EXISTS mail_attachments (
            id TEXT PRIMARY KEY,
            message_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            content_type TEXT,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            malware_status TEXT NOT NULL DEFAULT 'NOT_SCANNED',
            created_at TEXT NOT NULL,
            FOREIGN KEY(message_id)
                REFERENCES mail_messages(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_attachments_message
        ON mail_attachments(message_id);

        CREATE TABLE IF NOT EXISTS outbound_queue (
            id TEXT PRIMARY KEY,
            message_id TEXT NOT NULL,
            sender_address TEXT NOT NULL,
            recipients TEXT NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL,
            next_attempt_at INTEGER NOT NULL,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT,
            FOREIGN KEY(message_id)
                REFERENCES mail_messages(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_outbound_pending
        ON outbound_queue(
            status,
            next_attempt_at
        );

        CREATE TABLE IF NOT EXISTS mail_security_events (
            id TEXT PRIMARY KEY,
            message_id TEXT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(message_id)
                REFERENCES mail_messages(id)
                ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS mail_provider_health (
            provider_name TEXT PRIMARY KEY,
            provider_type TEXT NOT NULL,
            configured INTEGER NOT NULL DEFAULT 0,
            healthy INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            details TEXT,
            last_checked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mail_audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            target TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        );
        """

        with self.lock:
            with self.connect() as conn:
                conn.executescript(
                    schema
                )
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

class MailAudit:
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
            INSERT INTO mail_audit_events(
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
                json_dumps(
                    details
                ),
                utc_now(),
            ),
        )


# ============================================================
# HEALTH RESULTS
# ============================================================

@dataclass
class ProviderHealth:
    configured: bool
    healthy: bool
    status: str
    details: Dict[str, Any] = field(
        default_factory=dict
    )


# ============================================================
# SMTP ADAPTER
# ============================================================

class SMTPAdapter:
    def configured(
        self,
    ) -> bool:
        return bool(
            SMTP_HOST
            and SMTP_PORT
        )

    def health(
        self,
    ) -> ProviderHealth:
        if not self.configured():
            return ProviderHealth(
                configured=False,
                healthy=False,
                status="NOT_CONFIGURED",
                details={
                    "message":
                        "SMTP host is not configured."
                },
            )

        try:
            if SMTP_SECURITY == "ssl":
                context = (
                    ssl.create_default_context()
                )

                with smtplib.SMTP_SSL(
                    SMTP_HOST,
                    SMTP_PORT,
                    timeout=SMTP_TIMEOUT,
                    context=context,
                ) as server:
                    code, message = server.noop()

            else:
                with smtplib.SMTP(
                    SMTP_HOST,
                    SMTP_PORT,
                    timeout=SMTP_TIMEOUT,
                ) as server:
                    server.ehlo()

                    if (
                        SMTP_SECURITY
                        == "starttls"
                    ):
                        context = (
                            ssl.create_default_context()
                        )

                        server.starttls(
                            context=context
                        )
                        server.ehlo()

                    code, message = server.noop()

            healthy = (
                200 <= int(code) < 400
            )

            return ProviderHealth(
                configured=True,
                healthy=healthy,
                status=(
                    "HEALTHY"
                    if healthy
                    else "SMTP_NOOP_FAILED"
                ),
                details={
                    "host":
                        SMTP_HOST,
                    "port":
                        SMTP_PORT,
                    "security":
                        SMTP_SECURITY,
                    "response_code":
                        int(code),
                    "response":
                        (
                            message.decode(
                                "utf-8",
                                errors="replace",
                            )
                            if isinstance(
                                message,
                                bytes,
                            )
                            else str(
                                message
                            )
                        ),
                },
            )

        except Exception as exc:
            return ProviderHealth(
                configured=True,
                healthy=False,
                status="UNREACHABLE",
                details={
                    "error":
                        f"{type(exc).__name__}: {exc}"
                },
            )

    def send(
        self,
        message: EmailMessage,
        recipients: List[str],
    ) -> Tuple[
        bool,
        Optional[str],
        Optional[str],
    ]:
        health = self.health()

        if not health.healthy:
            return (
                False,
                None,
                (
                    "SMTP provider is not "
                    f"healthy: {health.status}"
                ),
            )

        try:
            if SMTP_SECURITY == "ssl":
                context = (
                    ssl.create_default_context()
                )

                server = smtplib.SMTP_SSL(
                    SMTP_HOST,
                    SMTP_PORT,
                    timeout=SMTP_TIMEOUT,
                    context=context,
                )

            else:
                server = smtplib.SMTP(
                    SMTP_HOST,
                    SMTP_PORT,
                    timeout=SMTP_TIMEOUT,
                )

            try:
                server.ehlo()

                if (
                    SMTP_SECURITY
                    == "starttls"
                ):
                    context = (
                        ssl.create_default_context()
                    )

                    server.starttls(
                        context=context
                    )
                    server.ehlo()

                if SMTP_USERNAME:
                    if not SMTP_PASSWORD:
                        return (
                            False,
                            None,
                            "SMTP username exists but password is missing.",
                        )

                    server.login(
                        SMTP_USERNAME,
                        SMTP_PASSWORD,
                    )

                result = server.send_message(
                    message,
                    to_addrs=recipients,
                )

                if result:
                    return (
                        False,
                        None,
                        f"SMTP rejected recipients: {result}",
                    )

                provider_id = (
                    message.get(
                        "Message-ID"
                    )
                )

                return (
                    True,
                    provider_id,
                    None,
                )

            finally:
                try:
                    server.quit()
                except Exception:
                    pass

        except Exception as exc:
            return (
                False,
                None,
                f"{type(exc).__name__}: {exc}",
            )


# ============================================================
# IMAP ADAPTER
# ============================================================

class IMAPAdapter:
    def configured(
        self,
    ) -> bool:
        return bool(
            IMAP_HOST
            and IMAP_PORT
        )

    def health(
        self,
    ) -> ProviderHealth:
        if not self.configured():
            return ProviderHealth(
                configured=False,
                healthy=False,
                status="NOT_CONFIGURED",
                details={
                    "message":
                        "IMAP host is not configured."
                },
            )

        if (
            IMAP_USERNAME
            and not IMAP_PASSWORD
        ):
            return ProviderHealth(
                configured=True,
                healthy=False,
                status="CREDENTIALS_INCOMPLETE",
                details={
                    "message":
                        "IMAP password is missing."
                },
            )

        client = None

        try:
            if IMAP_SSL:
                client = (
                    imaplib.IMAP4_SSL(
                        IMAP_HOST,
                        IMAP_PORT,
                        timeout=IMAP_TIMEOUT,
                    )
                )

            else:
                client = (
                    imaplib.IMAP4(
                        IMAP_HOST,
                        IMAP_PORT,
                        timeout=IMAP_TIMEOUT,
                    )
                )

            if IMAP_USERNAME:
                status, _ = client.login(
                    IMAP_USERNAME,
                    IMAP_PASSWORD,
                )

                if status != "OK":
                    return ProviderHealth(
                        configured=True,
                        healthy=False,
                        status="AUTHENTICATION_FAILED",
                    )

            status, capabilities = (
                client.capability()
            )

            healthy = (
                status == "OK"
            )

            parsed = []

            for item in capabilities:
                if isinstance(
                    item,
                    bytes,
                ):
                    parsed.append(
                        item.decode(
                            "utf-8",
                            errors="replace",
                        )
                    )
                else:
                    parsed.append(
                        str(item)
                    )

            return ProviderHealth(
                configured=True,
                healthy=healthy,
                status=(
                    "HEALTHY"
                    if healthy
                    else "CAPABILITY_FAILED"
                ),
                details={
                    "host":
                        IMAP_HOST,
                    "port":
                        IMAP_PORT,
                    "ssl":
                        IMAP_SSL,
                    "capabilities":
                        parsed,
                },
            )

        except Exception as exc:
            return ProviderHealth(
                configured=True,
                healthy=False,
                status="UNREACHABLE",
                details={
                    "error":
                        f"{type(exc).__name__}: {exc}"
                },
            )

        finally:
            if client is not None:
                try:
                    client.logout()
                except Exception:
                    pass


# ============================================================
# DOMAIN MANAGER
# ============================================================

class DomainManager:
    def __init__(
        self,
        db: Database,
        audit: MailAudit,
    ):
        self.db = db
        self.audit = audit

    def create_domain(
        self,
        domain: str,
        primary: bool = False,
    ) -> str:
        domain = normalize_domain(
            domain
        )

        if not validate_domain(
            domain
        ):
            raise ValueError(
                "Invalid domain."
            )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM mail_domains
            WHERE domain = ?
            """,
            (domain,),
        )

        if existing:
            return str(
                existing["id"]
            )

        domain_id = new_id(
            "domain"
        )

        now = utc_now()

        if primary:
            self.db.execute(
                """
                UPDATE mail_domains
                SET is_primary = 0,
                    updated_at = ?
                """,
                (now,),
            )

        self.db.execute(
            """
            INSERT INTO mail_domains(
                id,
                domain,
                status,
                is_primary,
                inbound_enabled,
                outbound_enabled,
                catch_all_enabled,
                catch_all_account_id,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, 'PENDING_VERIFICATION',
                ?, 1, 1, 0, NULL, ?, ?
            )
            """,
            (
                domain_id,
                domain,
                1 if primary else 0,
                now,
                now,
            ),
        )

        self.db.execute(
            """
            INSERT INTO domain_authentication(
                domain_id,
                updated_at
            )
            VALUES (?, ?)
            """,
            (
                domain_id,
                now,
            ),
        )

        self.audit.emit(
            "DOMAIN_CREATED",
            target=domain_id,
            details={
                "domain":
                    domain,
                "primary":
                    primary,
            },
        )

        return domain_id

    def get_domain(
        self,
        domain: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM mail_domains
            WHERE domain = ?
            """,
            (
                normalize_domain(
                    domain
                ),
            ),
        )

        if not row:
            return None

        return dict(row)

    def list_domains(
        self,
    ) -> List[
        Dict[str, Any]
    ]:
        rows = self.db.fetchall(
            """
            SELECT *
            FROM mail_domains
            ORDER BY
                is_primary DESC,
                domain ASC
            """
        )

        return [
            dict(row)
            for row in rows
        ]

    def set_domain_status(
        self,
        domain: str,
        status: str,
    ) -> None:
        allowed = {
            "PENDING_VERIFICATION",
            "ACTIVE",
            "SUSPENDED",
            "DISABLED",
        }

        status = (
            status
            .strip()
            .upper()
        )

        if status not in allowed:
            raise ValueError(
                "Invalid domain status."
            )

        self.db.execute(
            """
            UPDATE mail_domains
            SET status = ?,
                updated_at = ?
            WHERE domain = ?
            """,
            (
                status,
                utc_now(),
                normalize_domain(
                    domain
                ),
            ),
        )

    def update_authentication(
        self,
        domain: str,
        *,
        spf_status: Optional[str] = None,
        spf_record: Optional[str] = None,
        dkim_status: Optional[str] = None,
        dkim_selector: Optional[str] = None,
        dkim_public_key: Optional[str] = None,
        dkim_private_key_ref: Optional[str] = None,
        dmarc_status: Optional[str] = None,
        dmarc_record: Optional[str] = None,
        mx_status: Optional[str] = None,
        mx_records: Optional[
            List[str]
        ] = None,
        verification_details: Any = None,
    ) -> None:
        row = self.db.fetchone(
            """
            SELECT id
            FROM mail_domains
            WHERE domain = ?
            """,
            (
                normalize_domain(
                    domain
                ),
            ),
        )

        if not row:
            raise KeyError(
                "Domain not found."
            )

        domain_id = str(
            row["id"]
        )

        current = self.db.fetchone(
            """
            SELECT *
            FROM domain_authentication
            WHERE domain_id = ?
            """,
            (domain_id,),
        )

        values = dict(
            current
        ) if current else {}

        def choose(
            key: str,
            new_value: Any,
        ) -> Any:
            return (
                new_value
                if new_value is not None
                else values.get(key)
            )

        self.db.execute(
            """
            INSERT INTO domain_authentication(
                domain_id,
                spf_status,
                spf_record,
                dkim_status,
                dkim_selector,
                dkim_public_key,
                dkim_private_key_ref,
                dmarc_status,
                dmarc_record,
                mx_status,
                mx_records,
                last_verified_at,
                verification_details,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            ON CONFLICT(domain_id)
            DO UPDATE SET
                spf_status = excluded.spf_status,
                spf_record = excluded.spf_record,
                dkim_status = excluded.dkim_status,
                dkim_selector = excluded.dkim_selector,
                dkim_public_key = excluded.dkim_public_key,
                dkim_private_key_ref = excluded.dkim_private_key_ref,
                dmarc_status = excluded.dmarc_status,
                dmarc_record = excluded.dmarc_record,
                mx_status = excluded.mx_status,
                mx_records = excluded.mx_records,
                last_verified_at = excluded.last_verified_at,
                verification_details = excluded.verification_details,
                updated_at = excluded.updated_at
            """,
            (
                domain_id,
                choose(
                    "spf_status",
                    spf_status,
                )
                or "UNCONFIGURED",
                choose(
                    "spf_record",
                    spf_record,
                ),
                choose(
                    "dkim_status",
                    dkim_status,
                )
                or "UNCONFIGURED",
                choose(
                    "dkim_selector",
                    dkim_selector,
                ),
                choose(
                    "dkim_public_key",
                    dkim_public_key,
                ),
                choose(
                    "dkim_private_key_ref",
                    dkim_private_key_ref,
                ),
                choose(
                    "dmarc_status",
                    dmarc_status,
                )
                or "UNCONFIGURED",
                choose(
                    "dmarc_record",
                    dmarc_record,
                ),
                choose(
                    "mx_status",
                    mx_status,
                )
                or "UNCONFIGURED",
                json_dumps(
                    mx_records
                    if mx_records is not None
                    else json_loads(
                        values.get(
                            "mx_records"
                        ),
                        [],
                    )
                ),
                utc_now(),
                json_dumps(
                    verification_details
                ),
                utc_now(),
            ),
        )

        self.audit.emit(
            "DOMAIN_AUTH_UPDATED",
            target=domain_id,
            details={
                "domain":
                    domain,
            },
        )


# ============================================================
# ACCOUNT MANAGER
# ============================================================

SYSTEM_FOLDERS = (
    ("Inbox", "INBOX"),
    ("Sent", "SENT"),
    ("Drafts", "DRAFTS"),
    ("Spam", "SPAM"),
    ("Trash", "TRASH"),
    ("Archive", "ARCHIVE"),
)


class AccountManager:
    def __init__(
        self,
        db: Database,
        audit: MailAudit,
    ):
        self.db = db
        self.audit = audit

    def create_account(
        self,
        email_address: str,
        display_name: Optional[
            str
        ] = None,
        account_type: str = "USER",
        quota_mb: int =
            DEFAULT_MAILBOX_QUOTA_MB,
    ) -> str:
        email_address = normalize_email(
            email_address
        )

        local_part, domain = split_email(
            email_address
        )

        domain_row = self.db.fetchone(
            """
            SELECT *
            FROM mail_domains
            WHERE domain = ?
            """,
            (domain,),
        )

        if not domain_row:
            raise KeyError(
                "Email domain has not been registered."
            )

        if (
            domain_row["status"]
            not in {
                "ACTIVE",
                "PENDING_VERIFICATION",
            }
        ):
            raise RuntimeError(
                "Domain is not available for account creation."
            )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM mail_accounts
            WHERE email_address = ?
            """,
            (email_address,),
        )

        if existing:
            return str(
                existing["id"]
            )

        account_type = (
            account_type
            .strip()
            .upper()
        )

        allowed_types = {
            "USER",
            "BUSINESS",
            "SYSTEM",
            "SERVICE",
        }

        if (
            account_type
            not in allowed_types
        ):
            raise ValueError(
                "Invalid account type."
            )

        account_id = new_id(
            "mailbox"
        )

        now = utc_now()

        quota_bytes = (
            int(quota_mb)
            * 1024
            * 1024
        )

        self.db.execute(
            """
            INSERT INTO mail_accounts(
                id,
                domain_id,
                local_part,
                email_address,
                display_name,
                status,
                account_type,
                quota_bytes,
                used_bytes,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?,
                'ACTIVE',
                ?, ?, 0, ?, ?
            )
            """,
            (
                account_id,
                domain_row["id"],
                local_part,
                email_address,
                display_name,
                account_type,
                quota_bytes,
                now,
                now,
            ),
        )

        for (
            folder_name,
            system_name,
        ) in SYSTEM_FOLDERS:
            self.db.execute(
                """
                INSERT INTO mail_folders(
                    id,
                    account_id,
                    name,
                    system_name,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id(
                        "folder"
                    ),
                    account_id,
                    folder_name,
                    system_name,
                    now,
                    now,
                ),
            )

        mailbox_path = (
            MAIL_DIR /
            account_id
        )

        mailbox_path.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.audit.emit(
            "MAIL_ACCOUNT_CREATED",
            target=account_id,
            details={
                "email":
                    email_address,
                "account_type":
                    account_type,
            },
        )

        return account_id

    def find_account(
        self,
        email_address: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM mail_accounts
            WHERE email_address = ?
            """,
            (
                normalize_email(
                    email_address
                ),
            ),
        )

        return (
            dict(row)
            if row
            else None
        )

    def get_account(
        self,
        account_id: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM mail_accounts
            WHERE id = ?
            """,
            (account_id,),
        )

        return (
            dict(row)
            if row
            else None
        )

    def folder(
        self,
        account_id: str,
        system_name: str,
    ) -> Dict[str, Any]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM mail_folders
            WHERE account_id = ?
              AND system_name = ?
            """,
            (
                account_id,
                system_name.upper(),
            ),
        )

        if not row:
            raise KeyError(
                f"Folder {system_name} not found."
            )

        return dict(row)

    def list_accounts(
        self,
    ) -> List[
        Dict[str, Any]
    ]:
        rows = self.db.fetchall(
            """
            SELECT *
            FROM mail_accounts
            ORDER BY email_address
            """
        )

        return [
            dict(row)
            for row in rows
        ]

    def create_alias(
        self,
        alias_address: str,
        destination_email: str,
    ) -> str:
        alias_address = normalize_email(
            alias_address
        )

        alias_local, alias_domain = (
            split_email(
                alias_address
            )
        )

        del alias_local

        domain = self.db.fetchone(
            """
            SELECT *
            FROM mail_domains
            WHERE domain = ?
            """,
            (alias_domain,),
        )

        if not domain:
            raise KeyError(
                "Alias domain not registered."
            )

        destination = (
            self.find_account(
                destination_email
            )
        )

        if not destination:
            raise KeyError(
                "Destination account not found."
            )

        alias_id = new_id(
            "alias"
        )

        now = utc_now()

        self.db.execute(
            """
            INSERT INTO mail_aliases(
                id,
                domain_id,
                alias_address,
                destination_account_id,
                enabled,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, 1, ?, ?
            )
            """,
            (
                alias_id,
                domain["id"],
                alias_address,
                destination["id"],
                now,
                now,
            ),
        )

        self.audit.emit(
            "MAIL_ALIAS_CREATED",
            target=alias_id,
            details={
                "alias":
                    alias_address,
                "destination":
                    destination_email,
            },
        )

        return alias_id

    def resolve_local_recipient(
        self,
        address: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        address = normalize_email(
            address
        )

        account = self.find_account(
            address
        )

        if (
            account
            and account["status"]
            == "ACTIVE"
        ):
            return account

        alias = self.db.fetchone(
            """
            SELECT destination_account_id
            FROM mail_aliases
            WHERE alias_address = ?
              AND enabled = 1
            """,
            (address,),
        )

        if alias:
            return self.get_account(
                str(
                    alias[
                        "destination_account_id"
                    ]
                )
            )

        try:
            _, domain_name = split_email(
                address
            )
        except ValueError:
            return None

        domain = self.db.fetchone(
            """
            SELECT *
            FROM mail_domains
            WHERE domain = ?
              AND status = 'ACTIVE'
              AND catch_all_enabled = 1
              AND catch_all_account_id IS NOT NULL
            """,
            (domain_name,),
        )

        if domain:
            return self.get_account(
                str(
                    domain[
                        "catch_all_account_id"
                    ]
                )
            )

        return None


# ============================================================
# ATTACHMENTS
# ============================================================

class AttachmentStore:
    def __init__(
        self,
        db: Database,
        audit: MailAudit,
    ):
        self.db = db
        self.audit = audit

    def save(
        self,
        message_id: str,
        filename: str,
        content: bytes,
        content_type: Optional[
            str
        ] = None,
    ) -> str:
        if (
            len(content)
            > MAX_ATTACHMENT_BYTES
        ):
            raise ValueError(
                "Attachment exceeds configured size limit."
            )

        attachment_id = new_id(
            "attachment"
        )

        filename = safe_filename(
            filename
        )

        digest = sha256_bytes(
            content
        )

        message_dir = (
            ATTACHMENTS_DIR /
            message_id
        )

        message_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        storage_name = (
            f"{attachment_id}_"
            f"{filename}"
        )

        path = (
            message_dir /
            storage_name
        )

        path.write_bytes(
            content
        )

        if not content_type:
            content_type = (
                mimetypes.guess_type(
                    filename
                )[0]
                or
                "application/octet-stream"
            )

        self.db.execute(
            """
            INSERT INTO mail_attachments(
                id,
                message_id,
                filename,
                content_type,
                size_bytes,
                sha256,
                storage_path,
                malware_status,
                created_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?,
                'NOT_SCANNED', ?
            )
            """,
            (
                attachment_id,
                message_id,
                filename,
                content_type,
                len(content),
                digest,
                str(path),
                utc_now(),
            ),
        )

        self.audit.emit(
            "ATTACHMENT_STORED",
            target=attachment_id,
            details={
                "message_id":
                    message_id,
                "filename":
                    filename,
                "size_bytes":
                    len(content),
            },
        )

        return attachment_id


# ============================================================
# SECURITY
# ============================================================

@dataclass
class SecurityEvaluation:
    spam: bool
    phishing: bool
    score: int
    reasons: List[str]


class MailSecurity:
    """
    Local baseline checks only.

    This is not presented as a replacement for a real anti-spam,
    antivirus, reputation, URL intelligence, or phishing engine.
    """

    SUSPICIOUS_PHRASES = (
        "verify your password",
        "confirm your password",
        "send your password",
        "urgent payment",
        "wire transfer immediately",
        "gift card",
        "account will be closed",
        "click immediately",
    )

    def evaluate(
        self,
        sender: str,
        subject: str,
        body_text: str,
    ) -> SecurityEvaluation:
        text = (
            f"{subject}\n"
            f"{body_text}"
        ).lower()

        reasons: List[str] = []
        score = 0

        for phrase in (
            self.SUSPICIOUS_PHRASES
        ):
            if phrase in text:
                score += 20

                reasons.append(
                    f"suspicious_phrase:{phrase}"
                )

        if text.count(
            "http://"
        ) >= 3:
            score += 15

            reasons.append(
                "multiple_plain_http_links"
            )

        if (
            subject.isupper()
            and len(subject) > 10
        ):
            score += 10

            reasons.append(
                "uppercase_subject"
            )

        if not validate_email(
            sender
        ):
            score += 30

            reasons.append(
                "invalid_sender_address"
            )

        score = min(
            100,
            score,
        )

        phishing = (
            score >= 50
        )

        spam = (
            score >= 35
        )

        return SecurityEvaluation(
            spam=spam,
            phishing=phishing,
            score=score,
            reasons=reasons,
        )


# ============================================================
# THREADING
# ============================================================

def normalize_subject_for_thread(
    subject: str,
) -> str:
    value = (
        subject
        .strip()
        .lower()
    )

    while True:
        new_value = re.sub(
            r"^(re|fw|fwd)\s*:\s*",
            "",
            value,
            flags=re.IGNORECASE,
        )

        if new_value == value:
            break

        value = new_value.strip()

    return (
        value[:300]
        or "(no subject)"
    )


class ThreadManager:
    def __init__(
        self,
        db: Database,
    ):
        self.db = db

    def resolve(
        self,
        account_id: str,
        subject: str,
    ) -> str:
        subject_key = (
            normalize_subject_for_thread(
                subject
            )
        )

        existing = self.db.fetchone(
            """
            SELECT id
            FROM mail_threads
            WHERE account_id = ?
              AND subject_key = ?
            ORDER BY last_message_at DESC
            LIMIT 1
            """,
            (
                account_id,
                subject_key,
            ),
        )

        now = utc_now()

        if existing:
            thread_id = str(
                existing["id"]
            )

            self.db.execute(
                """
                UPDATE mail_threads
                SET last_message_at = ?,
                    message_count =
                        message_count + 1,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    now,
                    now,
                    thread_id,
                ),
            )

            return thread_id

        thread_id = new_id(
            "thread"
        )

        self.db.execute(
            """
            INSERT INTO mail_threads(
                id,
                account_id,
                subject_key,
                last_message_at,
                message_count,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, 1, ?, ?
            )
            """,
            (
                thread_id,
                account_id,
                subject_key,
                now,
                now,
                now,
            ),
        )

        return thread_id


# ============================================================
# MESSAGE STORE
# ============================================================

class MessageStore:
    def __init__(
        self,
        db: Database,
        audit: MailAudit,
        accounts: AccountManager,
        attachments: AttachmentStore,
        security: MailSecurity,
        threads: ThreadManager,
    ):
        self.db = db
        self.audit = audit
        self.accounts = accounts
        self.attachments = attachments
        self.security = security
        self.threads = threads

    def create_message(
        self,
        *,
        account_id: str,
        folder_system_name: str,
        direction: str,
        sender_address: str,
        recipients_to: List[str],
        subject: str = "",
        body_text: str = "",
        body_html: str = "",
        recipients_cc: Optional[
            List[str]
        ] = None,
        recipients_bcc: Optional[
            List[str]
        ] = None,
        sender_name: Optional[
            str
        ] = None,
        reply_to: Optional[str] = None,
        internet_message_id: Optional[
            str
        ] = None,
        raw_headers: Optional[
            Dict[str, Any]
        ] = None,
        attachments: Optional[
            List[
                Tuple[
                    str,
                    bytes,
                    Optional[str],
                ]
            ]
        ] = None,
        delivery_status: Optional[
            str
        ] = None,
    ) -> str:
        account = (
            self.accounts.get_account(
                account_id
            )
        )

        if not account:
            raise KeyError(
                "Account not found."
            )

        if account["status"] != "ACTIVE":
            raise RuntimeError(
                "Mailbox account is not active."
            )

        folder = (
            self.accounts.folder(
                account_id,
                folder_system_name,
            )
        )

        direction = (
            direction
            .strip()
            .upper()
        )

        if direction not in {
            "INBOUND",
            "OUTBOUND",
            "LOCAL",
            "DRAFT",
        }:
            raise ValueError(
                "Invalid message direction."
            )

        sender_address = normalize_email(
            sender_address
        )

        if not validate_email(
            sender_address
        ):
            raise ValueError(
                "Invalid sender address."
            )

        recipients_to = [
            normalize_email(
                value
            )
            for value in recipients_to
        ]

        recipients_cc = [
            normalize_email(
                value
            )
            for value in (
                recipients_cc
                or []
            )
        ]

        recipients_bcc = [
            normalize_email(
                value
            )
            for value in (
                recipients_bcc
                or []
            )
        ]

        for address in (
            recipients_to
            + recipients_cc
            + recipients_bcc
        ):
            if not validate_email(
                address
            ):
                raise ValueError(
                    f"Invalid recipient: {address}"
                )

        internet_message_id = (
            internet_message_id
            or make_msgid(
                domain=(
                    sender_address
                    .split("@", 1)[1]
                )
            )
        )

        evaluation = (
            self.security.evaluate(
                sender_address,
                subject,
                body_text,
            )
        )

        thread_id = (
            self.threads.resolve(
                account_id,
                subject,
            )
        )

        message_id = new_id(
            "message"
        )

        now = utc_now()

        encoded_size = len(
            body_text.encode(
                "utf-8"
            )
        ) + len(
            body_html.encode(
                "utf-8"
            )
        )

        self.db.execute(
            """
            INSERT INTO mail_messages(
                id,
                account_id,
                folder_id,
                thread_id,
                internet_message_id,
                direction,
                sender_address,
                sender_name,
                recipients_to,
                recipients_cc,
                recipients_bcc,
                reply_to,
                subject,
                body_text,
                body_html,
                raw_headers,
                raw_size,
                is_read,
                is_starred,
                is_spam,
                is_phishing,
                malware_status,
                security_score,
                delivery_status,
                provider_message_id,
                sent_at,
                received_at,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, 0, 0, ?, ?,
                'NOT_SCANNED', ?, ?, NULL,
                ?, ?, ?, ?
            )
            """,
            (
                message_id,
                account_id,
                folder["id"],
                thread_id,
                internet_message_id,
                direction,
                sender_address,
                sender_name,
                json_dumps(
                    recipients_to
                ),
                json_dumps(
                    recipients_cc
                ),
                json_dumps(
                    recipients_bcc
                ),
                reply_to,
                subject,
                body_text,
                body_html,
                json_dumps(
                    raw_headers or {}
                ),
                encoded_size,
                1 if evaluation.spam else 0,
                1 if evaluation.phishing else 0,
                evaluation.score,
                delivery_status,
                (
                    now
                    if direction
                    == "OUTBOUND"
                    else None
                ),
                (
                    now
                    if direction
                    in {
                        "INBOUND",
                        "LOCAL",
                    }
                    else None
                ),
                now,
                now,
            ),
        )

        attachment_bytes = 0

        for item in (
            attachments or []
        ):
            filename, content, content_type = item

            self.attachments.save(
                message_id,
                filename,
                content,
                content_type,
            )

            attachment_bytes += len(
                content
            )

        total_size = (
            encoded_size
            + attachment_bytes
        )

        new_usage = (
            int(
                account[
                    "used_bytes"
                ]
            )
            + total_size
        )

        if new_usage > int(
            account[
                "quota_bytes"
            ]
        ):
            self.delete_message(
                message_id
            )

            raise RuntimeError(
                "Mailbox quota exceeded."
            )

        self.db.execute(
            """
            UPDATE mail_accounts
            SET used_bytes =
                    used_bytes + ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                total_size,
                now,
                account_id,
            ),
        )

        if evaluation.reasons:
            self.db.execute(
                """
                INSERT INTO mail_security_events(
                    id,
                    message_id,
                    event_type,
                    severity,
                    details,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id(
                        "security"
                    ),
                    message_id,
                    (
                        "PHISHING_SUSPECTED"
                        if evaluation.phishing
                        else "MESSAGE_RISK_SIGNAL"
                    ),
                    (
                        "HIGH"
                        if evaluation.phishing
                        else "MEDIUM"
                    ),
                    json_dumps(
                        {
                            "score":
                                evaluation.score,
                            "reasons":
                                evaluation.reasons,
                        }
                    ),
                    now,
                ),
            )

        self.audit.emit(
            "MESSAGE_CREATED",
            target=message_id,
            details={
                "account_id":
                    account_id,
                "direction":
                    direction,
                "folder":
                    folder_system_name,
                "subject":
                    subject,
            },
        )

        return message_id

    def get_message(
        self,
        message_id: str,
    ) -> Optional[
        Dict[str, Any]
    ]:
        row = self.db.fetchone(
            """
            SELECT *
            FROM mail_messages
            WHERE id = ?
            """,
            (message_id,),
        )

        if not row:
            return None

        value = dict(row)

        for key in (
            "recipients_to",
            "recipients_cc",
            "recipients_bcc",
            "raw_headers",
        ):
            value[key] = json_loads(
                value.get(key),
                (
                    {}
                    if key
                    == "raw_headers"
                    else []
                ),
            )

        attachments = (
            self.db.fetchall(
                """
                SELECT *
                FROM mail_attachments
                WHERE message_id = ?
                ORDER BY created_at
                """,
                (message_id,),
            )
        )

        value[
            "attachments"
        ] = [
            dict(item)
            for item in attachments
        ]

        return value

    def list_messages(
        self,
        account_id: str,
        folder_system_name: str = "INBOX",
        limit: int = 50,
        offset: int = 0,
    ) -> List[
        Dict[str, Any]
    ]:
        folder = (
            self.accounts.folder(
                account_id,
                folder_system_name,
            )
        )

        rows = self.db.fetchall(
            """
            SELECT *
            FROM mail_messages
            WHERE account_id = ?
              AND folder_id = ?
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (
                account_id,
                folder["id"],
                min(
                    max(
                        int(limit),
                        1,
                    ),
                    500,
                ),
                max(
                    int(offset),
                    0,
                ),
            ),
        )

        return [
            dict(row)
            for row in rows
        ]

    def mark_read(
        self,
        message_id: str,
        read: bool = True,
    ) -> None:
        self.db.execute(
            """
            UPDATE mail_messages
            SET is_read = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                1 if read else 0,
                utc_now(),
                message_id,
            ),
        )

    def star(
        self,
        message_id: str,
        starred: bool = True,
    ) -> None:
        self.db.execute(
            """
            UPDATE mail_messages
            SET is_starred = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                1
                if starred
                else 0,
                utc_now(),
                message_id,
            ),
        )

    def move(
        self,
        message_id: str,
        folder_system_name: str,
    ) -> None:
        row = self.db.fetchone(
            """
            SELECT account_id
            FROM mail_messages
            WHERE id = ?
            """,
            (message_id,),
        )

        if not row:
            raise KeyError(
                "Message not found."
            )

        folder = (
            self.accounts.folder(
                str(
                    row[
                        "account_id"
                    ]
                ),
                folder_system_name,
            )
        )

        self.db.execute(
            """
            UPDATE mail_messages
            SET folder_id = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                folder["id"],
                utc_now(),
                message_id,
            ),
        )

        self.audit.emit(
            "MESSAGE_MOVED",
            target=message_id,
            details={
                "folder":
                    folder_system_name,
            },
        )

    def delete_message(
        self,
        message_id: str,
    ) -> None:
        row = self.db.fetchone(
            """
            SELECT account_id, raw_size
            FROM mail_messages
            WHERE id = ?
            """,
            (message_id,),
        )

        if not row:
            return

        attachment_rows = (
            self.db.fetchall(
                """
                SELECT *
                FROM mail_attachments
                WHERE message_id = ?
                """,
                (message_id,),
            )
        )

        attachment_size = sum(
            int(
                item[
                    "size_bytes"
                ]
            )
            for item
            in attachment_rows
        )

        for item in (
            attachment_rows
        ):
            try:
                Path(
                    item[
                        "storage_path"
                    ]
                ).unlink(
                    missing_ok=True
                )
            except Exception:
                logger.warning(
                    "Could not remove attachment file.",
                    exc_info=True,
                )

        total_size = (
            int(
                row[
                    "raw_size"
                ]
            )
            + attachment_size
        )

        self.db.execute(
            """
            DELETE FROM mail_messages
            WHERE id = ?
            """,
            (message_id,),
        )

        self.db.execute(
            """
            UPDATE mail_accounts
            SET used_bytes =
                    MAX(
                        used_bytes - ?,
                        0
                    ),
                updated_at = ?
            WHERE id = ?
            """,
            (
                total_size,
                utc_now(),
                row["account_id"],
            ),
        )

        self.audit.emit(
            "MESSAGE_DELETED",
            target=message_id,
        )


# ============================================================
# MIME BUILDER
# ============================================================

class MIMEBuilder:
    def build(
        self,
        *,
        sender: str,
        sender_name: Optional[str],
        recipients_to: List[str],
        recipients_cc: List[str],
        subject: str,
        body_text: str,
        body_html: str,
        reply_to: Optional[str],
        internet_message_id: str,
        attachments: List[
            Dict[str, Any]
        ],
    ) -> EmailMessage:
        message = EmailMessage()

        if sender_name:
            message["From"] = (
                f"{str(Header(sender_name, 'utf-8'))} "
                f"<{sender}>"
            )
        else:
            message["From"] = sender

        message["To"] = ", ".join(
            recipients_to
        )

        if recipients_cc:
            message["Cc"] = ", ".join(
                recipients_cc
            )

        if reply_to:
            message["Reply-To"] = (
                reply_to
            )

        message["Subject"] = str(
            Header(
                subject,
                "utf-8",
            )
        )

        message["Date"] = formatdate(
            localtime=False
        )

        message["Message-ID"] = (
            internet_message_id
        )

        message["X-Mailer"] = (
            f"{APP_NAME}/{VERSION}"
        )

        if body_html:
            message.set_content(
                body_text
                or
                "This message contains HTML content."
            )

            message.add_alternative(
                body_html,
                subtype="html",
            )

        else:
            message.set_content(
                body_text
            )

        for attachment in (
            attachments
        ):
            path = Path(
                attachment[
                    "storage_path"
                ]
            )

            if not path.exists():
                raise FileNotFoundError(
                    f"Attachment not found: {path}"
                )

            content = path.read_bytes()

            content_type = (
                attachment[
                    "content_type"
                ]
                or
                "application/octet-stream"
            )

            if "/" in content_type:
                maintype, subtype = (
                    content_type.split(
                        "/",
                        1,
                    )
                )
            else:
                maintype = (
                    "application"
                )
                subtype = (
                    "octet-stream"
                )

            message.add_attachment(
                content,
                maintype=maintype,
                subtype=subtype,
                filename=attachment[
                    "filename"
                ],
            )

        return message


# ============================================================
# OUTBOUND DELIVERY
# ============================================================

class OutboundManager:
    def __init__(
        self,
        db: Database,
        audit: MailAudit,
        accounts: AccountManager,
        messages: MessageStore,
        smtp: SMTPAdapter,
    ):
        self.db = db
        self.audit = audit
        self.accounts = accounts
        self.messages = messages
        self.smtp = smtp
        self.mime = MIMEBuilder()

    def compose_and_queue(
        self,
        *,
        sender: str,
        recipients_to: List[str],
        subject: str,
        body_text: str,
        body_html: str = "",
        recipients_cc: Optional[
            List[str]
        ] = None,
        recipients_bcc: Optional[
            List[str]
        ] = None,
        reply_to: Optional[str] = None,
        attachments: Optional[
            List[
                Tuple[
                    str,
                    bytes,
                    Optional[str],
                ]
            ]
        ] = None,
    ) -> str:
        sender = normalize_email(
            sender
        )

        account = (
            self.accounts.find_account(
                sender
            )
        )

        if not account:
            raise KeyError(
                "Sender mailbox does not exist."
            )

        if account["status"] != "ACTIVE":
            raise RuntimeError(
                "Sender mailbox is not active."
            )

        domain = sender.split(
            "@",
            1,
        )[1]

        domain_row = self.db.fetchone(
            """
            SELECT *
            FROM mail_domains
            WHERE domain = ?
            """,
            (domain,),
        )

        if not domain_row:
            raise RuntimeError(
                "Sender domain not registered."
            )

        if not bool(
            domain_row[
                "outbound_enabled"
            ]
        ):
            raise RuntimeError(
                "Outbound email is disabled for this domain."
            )

        internet_message_id = (
            make_msgid(
                domain=domain
            )
        )

        message_id = (
            self.messages.create_message(
                account_id=
                    account["id"],
                folder_system_name=
                    "SENT",
                direction=
                    "OUTBOUND",
                sender_address=
                    sender,
                sender_name=
                    account.get(
                        "display_name"
                    ),
                recipients_to=
                    recipients_to,
                recipients_cc=
                    recipients_cc or [],
                recipients_bcc=
                    recipients_bcc or [],
                reply_to=
                    reply_to,
                subject=
                    subject,
                body_text=
                    body_text,
                body_html=
                    body_html,
                internet_message_id=
                    internet_message_id,
                attachments=
                    attachments,
                delivery_status=
                    "QUEUED",
            )
        )

        recipients = (
            recipients_to
            + (recipients_cc or [])
            + (recipients_bcc or [])
        )

        queue_id = new_id(
            "outbound"
        )

        now = utc_now()

        self.db.execute(
            """
            INSERT INTO outbound_queue(
                id,
                message_id,
                sender_address,
                recipients,
                status,
                attempts,
                max_attempts,
                next_attempt_at,
                last_error,
                created_at,
                updated_at,
                completed_at
            )
            VALUES (
                ?, ?, ?, ?, 'QUEUED',
                0, ?, ?, NULL, ?, ?, NULL
            )
            """,
            (
                queue_id,
                message_id,
                sender,
                json_dumps(
                    recipients
                ),
                OUTBOUND_MAX_ATTEMPTS,
                unix_now(),
                now,
                now,
            ),
        )

        self.audit.emit(
            "OUTBOUND_QUEUED",
            target=queue_id,
            details={
                "message_id":
                    message_id,
                "sender":
                    sender,
                "recipient_count":
                    len(recipients),
            },
        )

        return message_id

    def process_one(
        self,
    ) -> bool:
        row = self.db.fetchone(
            """
            SELECT *
            FROM outbound_queue
            WHERE status IN (
                'QUEUED',
                'RETRY'
            )
              AND next_attempt_at <= ?
            ORDER BY created_at
            LIMIT 1
            """,
            (
                unix_now(),
            ),
        )

        if not row:
            return False

        queue_id = str(
            row["id"]
        )

        message_id = str(
            row["message_id"]
        )

        attempts = (
            int(
                row[
                    "attempts"
                ]
            )
            + 1
        )

        max_attempts = int(
            row[
                "max_attempts"
            ]
        )

        self.db.execute(
            """
            UPDATE outbound_queue
            SET status = 'SENDING',
                attempts = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                attempts,
                utc_now(),
                queue_id,
            ),
        )

        message_data = (
            self.messages.get_message(
                message_id
            )
        )

        if not message_data:
            self._fail(
                queue_id,
                message_id,
                attempts,
                max_attempts,
                "Message missing.",
            )

            return True

        recipients_to = (
            message_data[
                "recipients_to"
            ]
        )

        recipients_cc = (
            message_data[
                "recipients_cc"
            ]
        )

        recipients_bcc = (
            message_data[
                "recipients_bcc"
            ]
        )

        recipients = (
            recipients_to
            + recipients_cc
            + recipients_bcc
        )

        try:
            mime = self.mime.build(
                sender=
                    message_data[
                        "sender_address"
                    ],
                sender_name=
                    message_data[
                        "sender_name"
                    ],
                recipients_to=
                    recipients_to,
                recipients_cc=
                    recipients_cc,
                subject=
                    message_data[
                        "subject"
                    ]
                    or "",
                body_text=
                    message_data[
                        "body_text"
                    ]
                    or "",
                body_html=
                    message_data[
                        "body_html"
                    ]
                    or "",
                reply_to=
                    message_data[
                        "reply_to"
                    ],
                internet_message_id=
                    message_data[
                        "internet_message_id"
                    ],
                attachments=
                    message_data[
                        "attachments"
                    ],
            )

            success, provider_id, error = (
                self.smtp.send(
                    mime,
                    recipients,
                )
            )

            if success:
                now = utc_now()

                self.db.execute(
                    """
                    UPDATE outbound_queue
                    SET status = 'SENT',
                        last_error = NULL,
                        updated_at = ?,
                        completed_at = ?
                    WHERE id = ?
                    """,
                    (
                        now,
                        now,
                        queue_id,
                    ),
                )

                self.db.execute(
                    """
                    UPDATE mail_messages
                    SET delivery_status = 'SENT',
                        provider_message_id = ?,
                        sent_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        provider_id,
                        now,
                        now,
                        message_id,
                    ),
                )

                self.audit.emit(
                    "OUTBOUND_SENT",
                    target=message_id,
                    details={
                        "provider_message_id":
                            provider_id,
                    },
                )

                return True

            self._fail(
                queue_id,
                message_id,
                attempts,
                max_attempts,
                error
                or
                "SMTP delivery failed.",
            )

            return True

        except Exception as exc:
            self._fail(
                queue_id,
                message_id,
                attempts,
                max_attempts,
                (
                    f"{type(exc).__name__}: "
                    f"{exc}"
                ),
            )

            return True

    def _fail(
        self,
        queue_id: str,
        message_id: str,
        attempts: int,
        max_attempts: int,
        error: str,
    ) -> None:
        exhausted = (
            attempts
            >= max_attempts
        )

        status = (
            "FAILED"
            if exhausted
            else "RETRY"
        )

        next_attempt = (
            unix_now()
            + (
                OUTBOUND_RETRY_SECONDS
                * max(
                    attempts,
                    1,
                )
            )
        )

        self.db.execute(
            """
            UPDATE outbound_queue
            SET status = ?,
                next_attempt_at = ?,
                last_error = ?,
                updated_at = ?,
                completed_at = ?
            WHERE id = ?
            """,
            (
                status,
                next_attempt,
                error,
                utc_now(),
                (
                    utc_now()
                    if exhausted
                    else None
                ),
                queue_id,
            ),
        )

        self.db.execute(
            """
            UPDATE mail_messages
            SET delivery_status = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                utc_now(),
                message_id,
            ),
        )

        self.audit.emit(
            (
                "OUTBOUND_FAILED"
                if exhausted
                else "OUTBOUND_RETRY"
            ),
            target=message_id,
            details={
                "attempts":
                    attempts,
                "max_attempts":
                    max_attempts,
                "error":
                    error,
            },
        )

    def process_pending(
        self,
        limit: int = 100,
    ) -> int:
        processed = 0

        while (
            processed < limit
            and self.process_one()
        ):
            processed += 1

        return processed


# ============================================================
# LOCAL DELIVERY
# ============================================================

class LocalDelivery:
    def __init__(
        self,
        accounts: AccountManager,
        messages: MessageStore,
        audit: MailAudit,
    ):
        self.accounts = accounts
        self.messages = messages
        self.audit = audit

    def deliver(
        self,
        *,
        sender: str,
        recipient: str,
        subject: str,
        body_text: str,
        body_html: str = "",
        sender_name: Optional[
            str
        ] = None,
        attachments: Optional[
            List[
                Tuple[
                    str,
                    bytes,
                    Optional[str],
                ]
            ]
        ] = None,
        internet_message_id: Optional[
            str
        ] = None,
    ) -> Optional[str]:
        destination = (
            self.accounts.resolve_local_recipient(
                recipient
            )
        )

        if not destination:
            return None

        folder_name = "INBOX"

        message_id = (
            self.messages.create_message(
                account_id=
                    destination["id"],
                folder_system_name=
                    folder_name,
                direction=
                    "LOCAL",
                sender_address=
                    sender,
                sender_name=
                    sender_name,
                recipients_to=[
                    recipient
                ],
                subject=
                    subject,
                body_text=
                    body_text,
                body_html=
                    body_html,
                internet_message_id=
                    internet_message_id,
                attachments=
                    attachments,
                delivery_status=
                    "DELIVERED_LOCAL",
            )
        )

        message = (
            self.messages.get_message(
                message_id
            )
        )

        if (
            message
            and bool(
                message[
                    "is_spam"
                ]
            )
        ):
            self.messages.move(
                message_id,
                "SPAM",
            )

        self.audit.emit(
            "LOCAL_DELIVERY",
            target=message_id,
            details={
                "sender":
                    sender,
                "recipient":
                    recipient,
            },
        )

        return message_id


# ============================================================
# PROVIDER HEALTH REGISTRY
# ============================================================

class ProviderMonitor:
    def __init__(
        self,
        db: Database,
        smtp: SMTPAdapter,
        imap: IMAPAdapter,
    ):
        self.db = db
        self.smtp = smtp
        self.imap = imap

    def _persist(
        self,
        name: str,
        provider_type: str,
        health: ProviderHealth,
    ) -> None:
        self.db.execute(
            """
            INSERT INTO mail_provider_health(
                provider_name,
                provider_type,
                configured,
                healthy,
                status,
                details,
                last_checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(provider_name)
            DO UPDATE SET
                provider_type =
                    excluded.provider_type,
                configured =
                    excluded.configured,
                healthy =
                    excluded.healthy,
                status =
                    excluded.status,
                details =
                    excluded.details,
                last_checked_at =
                    excluded.last_checked_at
            """,
            (
                name,
                provider_type,
                1
                if health.configured
                else 0,
                1
                if health.healthy
                else 0,
                health.status,
                json_dumps(
                    health.details
                ),
                utc_now(),
            ),
        )

    def check_all(
        self,
    ) -> Dict[
        str,
        ProviderHealth
    ]:
        smtp_health = (
            self.smtp.health()
        )

        imap_health = (
            self.imap.health()
        )

        self._persist(
            "smtp",
            "SMTP",
            smtp_health,
        )

        self._persist(
            "imap",
            "IMAP",
            imap_health,
        )

        return {
            "smtp":
                smtp_health,
            "imap":
                imap_health,
        }


# ============================================================
# SYSTEM REPORT
# ============================================================

class MailSystemReport:
    def __init__(
        self,
        db: Database,
    ):
        self.db = db

    def generate(
        self,
    ) -> Dict[str, Any]:
        domain_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM mail_domains
                """
            )
        )

        account_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM mail_accounts
                """
            )
        )

        message_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM mail_messages
                """
            )
        )

        unread_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM mail_messages
                WHERE is_read = 0
                """
            )
        )

        queued_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM outbound_queue
                WHERE status IN (
                    'QUEUED',
                    'RETRY',
                    'SENDING'
                )
                """
            )
        )

        failed_count = (
            self.db.fetchone(
                """
                SELECT COUNT(*) AS total
                FROM outbound_queue
                WHERE status = 'FAILED'
                """
            )
        )

        provider_rows = (
            self.db.fetchall(
                """
                SELECT *
                FROM mail_provider_health
                ORDER BY provider_name
                """
            )
        )

        return {
            "project":
                PROJECT_CODE,
            "component":
                COMPONENT_NAME,
            "file":
                FILE_NAME,
            "version":
                VERSION,
            "generated_at":
                utc_now(),

            "counts": {
                "domains":
                    int(
                        domain_count[
                            "total"
                        ]
                    ),
                "accounts":
                    int(
                        account_count[
                            "total"
                        ]
                    ),
                "messages":
                    int(
                        message_count[
                            "total"
                        ]
                    ),
                "unread":
                    int(
                        unread_count[
                            "total"
                        ]
                    ),
                "outbound_pending":
                    int(
                        queued_count[
                            "total"
                        ]
                    ),
                "outbound_failed":
                    int(
                        failed_count[
                            "total"
                        ]
                    ),
            },

            "providers": {
                row[
                    "provider_name"
                ]: {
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
                    "last_checked_at":
                        row[
                            "last_checked_at"
                        ],
                }
                for row
                in provider_rows
            },
        }


# ============================================================
# MAIN MAJD MAIL SYSTEM
# ============================================================

class MajdMailSystem:
    def __init__(
        self,
    ):
        self.db = Database(
            DB_PATH
        )

        self.audit = MailAudit(
            self.db
        )

        self.domains = DomainManager(
            self.db,
            self.audit,
        )

        self.accounts = AccountManager(
            self.db,
            self.audit,
        )

        self.attachments = (
            AttachmentStore(
                self.db,
                self.audit,
            )
        )

        self.security = (
            MailSecurity()
        )

        self.threads = (
            ThreadManager(
                self.db
            )
        )

        self.messages = (
            MessageStore(
                self.db,
                self.audit,
                self.accounts,
                self.attachments,
                self.security,
                self.threads,
            )
        )

        self.smtp = SMTPAdapter()
        self.imap = IMAPAdapter()

        self.outbound = (
            OutboundManager(
                self.db,
                self.audit,
                self.accounts,
                self.messages,
                self.smtp,
            )
        )

        self.local_delivery = (
            LocalDelivery(
                self.accounts,
                self.messages,
                self.audit,
            )
        )

        self.providers = (
            ProviderMonitor(
                self.db,
                self.smtp,
                self.imap,
            )
        )

        self.reporter = (
            MailSystemReport(
                self.db
            )
        )

        self.audit.emit(
            "MAIL_SYSTEM_INITIALIZED",
            target=COMPONENT_NAME,
            details={
                "version":
                    VERSION,
            },
        )

    def health(
        self,
    ) -> Dict[str, Any]:
        providers = (
            self.providers.check_all()
        )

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

            "smtp": {
                "configured":
                    providers[
                        "smtp"
                    ].configured,
                "healthy":
                    providers[
                        "smtp"
                    ].healthy,
                "status":
                    providers[
                        "smtp"
                    ].status,
                "details":
                    providers[
                        "smtp"
                    ].details,
            },

            "imap": {
                "configured":
                    providers[
                        "imap"
                    ].configured,
                "healthy":
                    providers[
                        "imap"
                    ].healthy,
                "status":
                    providers[
                        "imap"
                    ].status,
                "details":
                    providers[
                        "imap"
                    ].details,
            },
        }

    def process_once(
        self,
    ) -> Dict[str, Any]:
        provider_health = (
            self.providers.check_all()
        )

        outbound_processed = (
            self.outbound.process_pending(
                limit=100
            )
        )

        return {
            "timestamp":
                utc_now(),

            "providers": {
                name: {
                    "configured":
                        result.configured,
                    "healthy":
                        result.healthy,
                    "status":
                        result.status,
                }
                for name, result
                in provider_health.items()
            },

            "outbound_processed":
                outbound_processed,
        }


# ============================================================
# INTEGRATION API FOR FILE 01
# ============================================================

def build_core_capabilities(
) -> Dict[str, Any]:
    """
    File 01 can import this function later.

    Example:

        from ... import build_core_capabilities

    It returns verified runtime functions rather than claiming
    external mail functionality exists.
    """

    system = MajdMailSystem()

    return {
        "component":
            COMPONENT_NAME,

        "version":
            VERSION,

        "health":
            system.health,

        "process_once":
            system.process_once,

        "create_domain":
            system.domains.create_domain,

        "create_account":
            system.accounts.create_account,

        "create_alias":
            system.accounts.create_alias,

        "send_email":
            system.outbound.compose_and_queue,

        "deliver_local":
            system.local_delivery.deliver,

        "get_message":
            system.messages.get_message,

        "list_messages":
            system.messages.list_messages,

        "mark_read":
            system.messages.mark_read,

        "star_message":
            system.messages.star,

        "move_message":
            system.messages.move,

        "system_report":
            system.reporter.generate,
    }


# ============================================================
# CLI HELPERS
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

  python3 {FILE_NAME} once

  python3 {FILE_NAME} create-domain example.com

  python3 {FILE_NAME} activate-domain example.com

  python3 {FILE_NAME} create-account user@example.com

  python3 {FILE_NAME} list-domains

  python3 {FILE_NAME} list-accounts

  python3 {FILE_NAME} inbox user@example.com

  python3 {FILE_NAME} send sender@example.com recipient@example.com "Subject" "Message"

Notes:

- SMTP will not be reported healthy unless a real configured SMTP
  endpoint passes its health check.

- IMAP will not be reported healthy unless a real configured IMAP
  endpoint passes its health check.

- Domain DNS authentication status is stored separately and should
  only be marked VERIFIED after a real DNS verification layer exists.

Environment:

  MAJD_EMAIL_ROOT
  MAJD_EMAIL_DB

  MAJD_EMAIL_SMTP_HOST
  MAJD_EMAIL_SMTP_PORT
  MAJD_EMAIL_SMTP_USERNAME
  MAJD_EMAIL_SMTP_PASSWORD
  MAJD_EMAIL_SMTP_SECURITY
  MAJD_EMAIL_SMTP_TIMEOUT

  MAJD_EMAIL_IMAP_HOST
  MAJD_EMAIL_IMAP_PORT
  MAJD_EMAIL_IMAP_USERNAME
  MAJD_EMAIL_IMAP_PASSWORD
  MAJD_EMAIL_IMAP_SSL
  MAJD_EMAIL_IMAP_TIMEOUT

  MAJD_EMAIL_DEFAULT_QUOTA_MB
  MAJD_EMAIL_MAX_ATTACHMENT_BYTES
  MAJD_EMAIL_OUTBOUND_MAX_ATTEMPTS
  MAJD_EMAIL_OUTBOUND_RETRY_SECONDS
""".strip()
    )


# ============================================================
# CLI
# ============================================================

def run_cli(
    system: MajdMailSystem,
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
        system.providers.check_all()

        print_json(
            system.reporter.generate()
        )

        return 0

    if command == "once":
        print_json(
            system.process_once()
        )

        return 0

    if command == "create-domain":
        if len(argv) < 2:
            print(
                "ERROR: domain required.",
                file=sys.stderr,
            )
            return 2

        domain_id = (
            system.domains.create_domain(
                argv[1]
            )
        )

        print_json(
            {
                "created":
                    True,
                "domain_id":
                    domain_id,
                "domain":
                    normalize_domain(
                        argv[1]
                    ),
            }
        )

        return 0

    if command == "activate-domain":
        if len(argv) < 2:
            print(
                "ERROR: domain required.",
                file=sys.stderr,
            )
            return 2

        system.domains.set_domain_status(
            argv[1],
            "ACTIVE",
        )

        print_json(
            {
                "updated":
                    True,
                "domain":
                    normalize_domain(
                        argv[1]
                    ),
                "status":
                    "ACTIVE",
            }
        )

        return 0

    if command == "create-account":
        if len(argv) < 2:
            print(
                "ERROR: email address required.",
                file=sys.stderr,
            )
            return 2

        account_id = (
            system.accounts.create_account(
                argv[1]
            )
        )

        print_json(
            {
                "created":
                    True,
                "account_id":
                    account_id,
                "email":
                    normalize_email(
                        argv[1]
                    ),
            }
        )

        return 0

    if command == "list-domains":
        print_json(
            system.domains.list_domains()
        )

        return 0

    if command == "list-accounts":
        print_json(
            system.accounts.list_accounts()
        )

        return 0

    if command == "inbox":
        if len(argv) < 2:
            print(
                "ERROR: account email required.",
                file=sys.stderr,
            )
            return 2

        account = (
            system.accounts.find_account(
                argv[1]
            )
        )

        if not account:
            print(
                "ERROR: account not found.",
                file=sys.stderr,
            )
            return 1

        print_json(
            system.messages.list_messages(
                account["id"],
                "INBOX",
            )
        )

        return 0

    if command == "send":
        if len(argv) < 5:
            print(
                (
                    "ERROR: usage: send "
                    "sender@example.com "
                    "recipient@example.com "
                    "\"Subject\" "
                    "\"Message\""
                ),
                file=sys.stderr,
            )
            return 2

        sender = argv[1]
        recipient = argv[2]
        subject = argv[3]
        body = argv[4]

        local_account = (
            system.accounts.resolve_local_recipient(
                recipient
            )
        )

        if local_account:
            message_id = (
                system.local_delivery.deliver(
                    sender=sender,
                    recipient=recipient,
                    subject=subject,
                    body_text=body,
                )
            )

            print_json(
                {
                    "accepted":
                        True,
                    "delivery":
                        "LOCAL",
                    "message_id":
                        message_id,
                }
            )

            return 0

        message_id = (
            system.outbound.compose_and_queue(
                sender=sender,
                recipients_to=[
                    recipient
                ],
                subject=subject,
                body_text=body,
            )
        )

        print_json(
            {
                "accepted":
                    True,
                "delivery":
                    "OUTBOUND_QUEUE",
                "message_id":
                    message_id,
            }
        )

        return 0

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
        system = MajdMailSystem()

        return run_cli(
            system,
            sys.argv[1:],
        )

    except KeyboardInterrupt:
        return 130

    except Exception as exc:
        logger.exception(
            "MAJD EMAIL Mail System fatal error."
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
