#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
MAJD EMAIL
MAJD-EMAIL-AI-CORE-01.py
========================

MAJD EMAIL AI CORE
Sovereign AI-powered Email Company Core Runtime.

Purpose
-------
This file is the central orchestration core for MAJD EMAIL.

It provides:
- Company runtime identity
- Persistent SQLite state
- Service registry
- Task/job orchestration
- Automation engine
- Health monitoring
- Incident tracking
- Safe self-repair orchestration
- Audit events
- AI provider abstraction
- Local Ollama integration
- Email capability registry
- Future expansion hooks
- Owner-action gates
- Background runtime loop

Important design rule
---------------------
MAJD EMAIL never reports an external capability as operational unless
a real adapter/provider is configured and its health check succeeds.

This core does NOT pretend to be an SMTP server, IMAP server, DNS
provider, payment processor, or external AI provider.

Those capabilities are registered and verified when their real
adapters are connected.

Project:
    MAJD-EMAIL

Core:
    MAJD-EMAIL-AI-CORE-01.py

Version:
    1.0.0

Architecture:
    AI + Automation + Verified Capabilities + Persistent Runtime

Owner authority:
    SUPREME_OWNER

Copyright:
    MAJD EMAIL
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import queue
import secrets
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


# ============================================================
# VERSION / IDENTITY
# ============================================================

APP_NAME = "MAJD EMAIL"
APP_CODE = "MAJD-EMAIL"
CORE_NAME = "MAJD EMAIL AI CORE"
CORE_FILE = "MAJD-EMAIL-AI-CORE-01.py"
VERSION = "1.0.0"

OWNER_ROLE = "SUPREME_OWNER"

PROJECT_ROOT = Path(
    os.getenv(
        "MAJD_EMAIL_ROOT",
        str(Path(__file__).resolve().parent),
    )
).resolve()

DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"
STATE_DIR = PROJECT_ROOT / "state"
BACKUP_DIR = PROJECT_ROOT / "backups"

DB_PATH = Path(
    os.getenv(
        "MAJD_EMAIL_DB",
        str(DATA_DIR / "majd_email.sqlite3"),
    )
)

LOG_PATH = LOG_DIR / "majd-email-core.log"

DEFAULT_AUTOMATION_INTERVAL = max(
    5,
    int(os.getenv("MAJD_EMAIL_AUTOMATION_INTERVAL", "30")),
)

DEFAULT_HEALTH_INTERVAL = max(
    10,
    int(os.getenv("MAJD_EMAIL_HEALTH_INTERVAL", "60")),
)

DEFAULT_REPAIR_COOLDOWN = max(
    30,
    int(os.getenv("MAJD_EMAIL_REPAIR_COOLDOWN", "300")),
)

OLLAMA_BASE_URL = os.getenv(
    "OLLAMA_BASE_URL",
    "http://127.0.0.1:11434",
).rstrip("/")

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "llama3.2:3b",
)

AI_TIMEOUT_SECONDS = max(
    5,
    int(os.getenv("MAJD_EMAIL_AI_TIMEOUT", "60")),
)

MAX_JOB_ATTEMPTS = max(
    1,
    int(os.getenv("MAJD_EMAIL_MAX_JOB_ATTEMPTS", "3")),
)


# ============================================================
# DIRECTORIES
# ============================================================

for directory in (
    DATA_DIR,
    LOG_DIR,
    STATE_DIR,
    BACKUP_DIR,
):
    directory.mkdir(parents=True, exist_ok=True)


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger("majd_email_core")
logger.setLevel(logging.INFO)

_formatter = logging.Formatter(
    "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)

if not logger.handlers:
    _console_handler = logging.StreamHandler(sys.stdout)
    _console_handler.setFormatter(_formatter)
    logger.addHandler(_console_handler)

    try:
        _file_handler = logging.FileHandler(
            LOG_PATH,
            encoding="utf-8",
        )
        _file_handler.setFormatter(_formatter)
        logger.addHandler(_file_handler)
    except Exception:
        logger.warning(
            "Could not initialize file logging.",
            exc_info=True,
        )


# ============================================================
# UTILITIES
# ============================================================

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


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


def safe_exception(exc: BaseException) -> str:
    return f"{exc.__class__.__name__}: {exc}"


def env_bool(
    name: str,
    default: bool = False,
) -> bool:
    value = os.getenv(name)

    if value is None:
        return default

    return value.strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


# ============================================================
# DATABASE
# ============================================================

class Database:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.path),
            timeout=30,
            check_same_thread=False,
        )

        connection.row_factory = sqlite3.Row

        connection.execute(
            "PRAGMA journal_mode=WAL"
        )

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

        connection.execute(
            "PRAGMA busy_timeout=30000"
        )

        return connection

    def initialize(self) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS system_state (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS services (
            service_name TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            configured INTEGER NOT NULL DEFAULT 0,
            healthy INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            details TEXT,
            last_check_at TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY,
            job_type TEXT NOT NULL,
            status TEXT NOT NULL,
            priority INTEGER NOT NULL DEFAULT 100,
            payload TEXT,
            result TEXT,
            error TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 3,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_jobs_status
        ON jobs(status, priority, created_at);

        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            service_name TEXT,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT,
            status TEXT NOT NULL,
            repair_attempts INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            resolved_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_incidents_status
        ON incidents(status, created_at);

        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS owner_actions (
            id TEXT PRIMARY KEY,
            action_type TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS ai_events (
            id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            model TEXT,
            purpose TEXT,
            prompt_hash TEXT,
            success INTEGER NOT NULL DEFAULT 0,
            response_preview TEXT,
            error TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS automation_runs (
            id TEXT PRIMARY KEY,
            automation_name TEXT NOT NULL,
            status TEXT NOT NULL,
            details TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT
        );

        CREATE TABLE IF NOT EXISTS capability_events (
            id TEXT PRIMARY KEY,
            capability TEXT NOT NULL,
            event_type TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        """

        with self._lock:
            with self.connect() as conn:
                conn.executescript(schema)
                conn.commit()

    def execute(
        self,
        sql: str,
        params: Tuple[Any, ...] = (),
    ) -> None:
        with self._lock:
            with self.connect() as conn:
                conn.execute(sql, params)
                conn.commit()

    def execute_many(
        self,
        sql: str,
        values: List[Tuple[Any, ...]],
    ) -> None:
        with self._lock:
            with self.connect() as conn:
                conn.executemany(sql, values)
                conn.commit()

    def fetchone(
        self,
        sql: str,
        params: Tuple[Any, ...] = (),
    ) -> Optional[sqlite3.Row]:
        with self._lock:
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
        with self._lock:
            with self.connect() as conn:
                return conn.execute(
                    sql,
                    params,
                ).fetchall()

    def set_state(
        self,
        key: str,
        value: Any,
    ) -> None:
        now = utc_now()

        self.execute(
            """
            INSERT INTO system_state(
                key,
                value,
                updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(key)
            DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (
                key,
                json_dumps(value),
                now,
            ),
        )

    def get_state(
        self,
        key: str,
        default: Any = None,
    ) -> Any:
        row = self.fetchone(
            """
            SELECT value
            FROM system_state
            WHERE key = ?
            """,
            (key,),
        )

        if not row:
            return default

        return json_loads(
            row["value"],
            default,
        )


# ============================================================
# AUDIT
# ============================================================

class AuditLog:
    def __init__(self, db: Database):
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
            INSERT INTO audit_events(
                event_type,
                actor,
                target,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                event_type,
                actor,
                target,
                json_dumps(details),
                utc_now(),
            ),
        )


# ============================================================
# SERVICE / CAPABILITY MODEL
# ============================================================

@dataclass
class HealthResult:
    healthy: bool
    status: str
    details: Dict[str, Any] = field(
        default_factory=dict
    )


@dataclass
class ServiceDefinition:
    name: str
    category: str
    configured: Callable[[], bool]
    health_check: Callable[[], HealthResult]
    repair: Optional[
        Callable[[], Tuple[bool, str]]
    ] = None
    critical: bool = False
    description: str = ""


class ServiceRegistry:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
    ):
        self.db = db
        self.audit = audit
        self._services: Dict[
            str,
            ServiceDefinition
        ] = {}
        self._lock = threading.RLock()

    def register(
        self,
        definition: ServiceDefinition,
    ) -> None:
        with self._lock:
            self._services[
                definition.name
            ] = definition

        self.db.execute(
            """
            INSERT INTO services(
                service_name,
                category,
                configured,
                healthy,
                status,
                details,
                last_check_at,
                updated_at
            )
            VALUES (?, ?, 0, 0, ?, ?, NULL, ?)
            ON CONFLICT(service_name)
            DO UPDATE SET
                category = excluded.category,
                updated_at = excluded.updated_at
            """,
            (
                definition.name,
                definition.category,
                "REGISTERED",
                json_dumps(
                    {
                        "description":
                            definition.description,
                        "critical":
                            definition.critical,
                    }
                ),
                utc_now(),
            ),
        )

    def get(
        self,
        name: str,
    ) -> Optional[ServiceDefinition]:
        with self._lock:
            return self._services.get(name)

    def names(self) -> List[str]:
        with self._lock:
            return sorted(
                self._services.keys()
            )

    def check(
        self,
        name: str,
    ) -> HealthResult:
        definition = self.get(name)

        if definition is None:
            return HealthResult(
                healthy=False,
                status="UNKNOWN_SERVICE",
                details={
                    "service": name,
                },
            )

        try:
            configured = bool(
                definition.configured()
            )
        except Exception as exc:
            configured = False

            result = HealthResult(
                healthy=False,
                status="CONFIG_CHECK_FAILED",
                details={
                    "error":
                        safe_exception(exc),
                },
            )

            self._persist_health(
                definition,
                configured,
                result,
            )

            return result

        if not configured:
            result = HealthResult(
                healthy=False,
                status="NOT_CONFIGURED",
                details={
                    "message":
                        "Real adapter/provider is not configured."
                },
            )

            self._persist_health(
                definition,
                False,
                result,
            )

            return result

        try:
            result = definition.health_check()

            if not isinstance(
                result,
                HealthResult,
            ):
                raise TypeError(
                    "health_check must return HealthResult"
                )

        except Exception as exc:
            result = HealthResult(
                healthy=False,
                status="HEALTH_CHECK_FAILED",
                details={
                    "error":
                        safe_exception(exc),
                },
            )

        self._persist_health(
            definition,
            True,
            result,
        )

        return result

    def _persist_health(
        self,
        definition: ServiceDefinition,
        configured: bool,
        result: HealthResult,
    ) -> None:
        now = utc_now()

        self.db.execute(
            """
            INSERT INTO services(
                service_name,
                category,
                configured,
                healthy,
                status,
                details,
                last_check_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(service_name)
            DO UPDATE SET
                category = excluded.category,
                configured = excluded.configured,
                healthy = excluded.healthy,
                status = excluded.status,
                details = excluded.details,
                last_check_at = excluded.last_check_at,
                updated_at = excluded.updated_at
            """,
            (
                definition.name,
                definition.category,
                1 if configured else 0,
                1 if result.healthy else 0,
                result.status,
                json_dumps(result.details),
                now,
                now,
            ),
        )

    def check_all(
        self,
    ) -> Dict[str, HealthResult]:
        results: Dict[
            str,
            HealthResult
        ] = {}

        for name in self.names():
            results[name] = self.check(name)

        return results


# ============================================================
# OWNER ACTION GATE
# ============================================================

class OwnerActionManager:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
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
            FROM owner_actions
            WHERE action_type = ?
              AND status = 'PENDING'
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (action_type,),
        )

        if existing:
            return str(existing["id"])

        action_id = new_id("owner")

        self.db.execute(
            """
            INSERT INTO owner_actions(
                id,
                action_type,
                title,
                details,
                status,
                created_at,
                completed_at
            )
            VALUES (?, ?, ?, ?, 'PENDING', ?, NULL)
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
            "OWNER_ACTION_REQUIRED",
            actor="SYSTEM",
            target=action_id,
            details={
                "action_type":
                    action_type,
                "title":
                    title,
            },
        )

        return action_id

    def complete(
        self,
        action_id: str,
    ) -> bool:
        row = self.db.fetchone(
            """
            SELECT id
            FROM owner_actions
            WHERE id = ?
              AND status = 'PENDING'
            """,
            (action_id,),
        )

        if not row:
            return False

        self.db.execute(
            """
            UPDATE owner_actions
            SET status = 'COMPLETED',
                completed_at = ?
            WHERE id = ?
            """,
            (
                utc_now(),
                action_id,
            ),
        )

        self.audit.emit(
            "OWNER_ACTION_COMPLETED",
            actor=OWNER_ROLE,
            target=action_id,
        )

        return True


# ============================================================
# INCIDENT MANAGEMENT
# ============================================================

class IncidentManager:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
    ):
        self.db = db
        self.audit = audit

    def open_or_update(
        self,
        service_name: str,
        severity: str,
        title: str,
        details: Any,
    ) -> str:
        existing = self.db.fetchone(
            """
            SELECT id
            FROM incidents
            WHERE service_name = ?
              AND status IN ('OPEN', 'REPAIRING')
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (service_name,),
        )

        now = utc_now()

        if existing:
            incident_id = str(
                existing["id"]
            )

            self.db.execute(
                """
                UPDATE incidents
                SET severity = ?,
                    title = ?,
                    details = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    severity,
                    title,
                    json_dumps(details),
                    now,
                    incident_id,
                ),
            )

            return incident_id

        incident_id = new_id("incident")

        self.db.execute(
            """
            INSERT INTO incidents(
                id,
                service_name,
                severity,
                title,
                details,
                status,
                repair_attempts,
                created_at,
                updated_at,
                resolved_at
            )
            VALUES (
                ?, ?, ?, ?, ?,
                'OPEN', 0, ?, ?, NULL
            )
            """,
            (
                incident_id,
                service_name,
                severity,
                title,
                json_dumps(details),
                now,
                now,
            ),
        )

        self.audit.emit(
            "INCIDENT_OPENED",
            target=incident_id,
            details={
                "service":
                    service_name,
                "severity":
                    severity,
                "title":
                    title,
            },
        )

        return incident_id

    def resolve_service(
        self,
        service_name: str,
    ) -> None:
        now = utc_now()

        rows = self.db.fetchall(
            """
            SELECT id
            FROM incidents
            WHERE service_name = ?
              AND status IN ('OPEN', 'REPAIRING')
            """,
            (service_name,),
        )

        for row in rows:
            incident_id = str(
                row["id"]
            )

            self.db.execute(
                """
                UPDATE incidents
                SET status = 'RESOLVED',
                    updated_at = ?,
                    resolved_at = ?
                WHERE id = ?
                """,
                (
                    now,
                    now,
                    incident_id,
                ),
            )

            self.audit.emit(
                "INCIDENT_RESOLVED",
                target=incident_id,
                details={
                    "service":
                        service_name,
                },
            )


# ============================================================
# AI PROVIDERS
# ============================================================

class AIProvider:
    name = "base"

    def configured(self) -> bool:
        return False

    def health(self) -> HealthResult:
        return HealthResult(
            False,
            "NOT_CONFIGURED",
        )

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
    ) -> str:
        raise RuntimeError(
            "AI provider is not configured."
        )


class OllamaProvider(AIProvider):
    name = "ollama"

    def __init__(
        self,
        base_url: str,
        model: str,
        timeout: int,
    ):
        self.base_url = base_url
        self.model = model
        self.timeout = timeout

    def configured(self) -> bool:
        return bool(
            self.base_url and self.model
        )

    def _request(
        self,
        path: str,
        method: str = "GET",
        payload: Optional[
            Dict[str, Any]
        ] = None,
    ) -> Any:
        data = None

        headers = {
            "Content-Type":
                "application/json",
        }

        if payload is not None:
            data = json.dumps(
                payload
            ).encode("utf-8")

        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )

        with urllib.request.urlopen(
            request,
            timeout=self.timeout,
        ) as response:
            raw = response.read().decode(
                "utf-8"
            )

        return json.loads(raw)

    def health(self) -> HealthResult:
        try:
            response = self._request(
                "/api/tags"
            )

            models = response.get(
                "models",
                [],
            )

            model_names = {
                str(
                    item.get("name", "")
                )
                for item in models
            }

            exact = self.model in model_names

            prefix = any(
                name.startswith(
                    self.model + ":"
                )
                for name in model_names
            )

            available = exact or prefix

            if not available:
                return HealthResult(
                    False,
                    "MODEL_NOT_AVAILABLE",
                    {
                        "configured_model":
                            self.model,
                        "available_models":
                            sorted(model_names),
                    },
                )

            return HealthResult(
                True,
                "HEALTHY",
                {
                    "provider":
                        self.name,
                    "model":
                        self.model,
                },
            )

        except Exception as exc:
            return HealthResult(
                False,
                "UNREACHABLE",
                {
                    "error":
                        safe_exception(exc),
                },
            )

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
    ) -> str:
        final_prompt = prompt

        if system_prompt:
            final_prompt = (
                f"SYSTEM:\n"
                f"{system_prompt}\n\n"
                f"USER:\n"
                f"{prompt}"
            )

        response = self._request(
            "/api/generate",
            method="POST",
            payload={
                "model":
                    self.model,
                "prompt":
                    final_prompt,
                "stream":
                    False,
            },
        )

        text = response.get(
            "response"
        )

        if not isinstance(
            text,
            str,
        ):
            raise RuntimeError(
                "Invalid response from Ollama."
            )

        return text.strip()


class AIManager:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
    ):
        self.db = db
        self.audit = audit

        self.providers: Dict[
            str,
            AIProvider
        ] = {}

        self.register(
            OllamaProvider(
                base_url=
                    OLLAMA_BASE_URL,
                model=
                    OLLAMA_MODEL,
                timeout=
                    AI_TIMEOUT_SECONDS,
            )
        )

    def register(
        self,
        provider: AIProvider,
    ) -> None:
        self.providers[
            provider.name
        ] = provider

    def best_provider(
        self,
    ) -> Optional[AIProvider]:
        for provider in (
            self.providers.values()
        ):
            if not provider.configured():
                continue

            health = provider.health()

            if health.healthy:
                return provider

        return None

    def generate(
        self,
        purpose: str,
        prompt: str,
        system_prompt: Optional[
            str
        ] = None,
    ) -> str:
        provider = self.best_provider()

        if provider is None:
            raise RuntimeError(
                "No verified healthy AI provider is available."
            )

        event_id = new_id("ai")

        try:
            response = provider.generate(
                prompt=prompt,
                system_prompt=
                    system_prompt,
            )

            self.db.execute(
                """
                INSERT INTO ai_events(
                    id,
                    provider,
                    model,
                    purpose,
                    prompt_hash,
                    success,
                    response_preview,
                    error,
                    created_at
                )
                VALUES (
                    ?, ?, ?, ?, ?,
                    1, ?, NULL, ?
                )
                """,
                (
                    event_id,
                    provider.name,
                    getattr(
                        provider,
                        "model",
                        None,
                    ),
                    purpose,
                    sha256_text(prompt),
                    response[:500],
                    utc_now(),
                ),
            )

            return response

        except Exception as exc:
            self.db.execute(
                """
                INSERT INTO ai_events(
                    id,
                    provider,
                    model,
                    purpose,
                    prompt_hash,
                    success,
                    response_preview,
                    error,
                    created_at
                )
                VALUES (
                    ?, ?, ?, ?, ?,
                    0, NULL, ?, ?
                )
                """,
                (
                    event_id,
                    provider.name,
                    getattr(
                        provider,
                        "model",
                        None,
                    ),
                    purpose,
                    sha256_text(prompt),
                    safe_exception(exc),
                    utc_now(),
                ),
            )

            raise


# ============================================================
# EMAIL CAPABILITY DEFINITIONS
# ============================================================

class EmailCapabilityCatalog:
    """
    Central catalog for MAJD EMAIL capabilities.

    A capability being listed here does NOT mean it is active.
    Real adapters must later register and pass health checks.
    """

    CAPABILITIES = {
        "smtp_outbound": {
            "category":
                "mail_transport",
            "description":
                "Outbound email delivery.",
        },

        "smtp_inbound": {
            "category":
                "mail_transport",
            "description":
                "Inbound SMTP reception.",
        },

        "imap": {
            "category":
                "mail_access",
            "description":
                "Mailbox access and synchronization.",
        },

        "mailbox_storage": {
            "category":
                "storage",
            "description":
                "Persistent mailbox/message storage.",
        },

        "attachment_storage": {
            "category":
                "storage",
            "description":
                "Secure attachment storage.",
        },

        "spam_filter": {
            "category":
                "security",
            "description":
                "Spam detection and filtering.",
        },

        "phishing_detection": {
            "category":
                "security",
            "description":
                "Phishing and malicious message detection.",
        },

        "malware_scanning": {
            "category":
                "security",
            "description":
                "Attachment and content malware scanning.",
        },

        "dkim": {
            "category":
                "email_authentication",
            "description":
                "DKIM signing and verification.",
        },

        "spf": {
            "category":
                "email_authentication",
            "description":
                "SPF verification and configuration.",
        },

        "dmarc": {
            "category":
                "email_authentication",
            "description":
                "DMARC policy and reporting.",
        },

        "dns": {
            "category":
                "infrastructure",
            "description":
                "Email-related DNS management.",
        },

        "webmail": {
            "category":
                "application",
            "description":
                "MAJD EMAIL user web interface.",
        },

        "accounts": {
            "category":
                "identity",
            "description":
                "User and organization email accounts.",
        },

        "domains": {
            "category":
                "identity",
            "description":
                "Custom email domain management.",
        },

        "contacts": {
            "category":
                "productivity",
            "description":
                "Contacts and address books.",
        },

        "calendar": {
            "category":
                "productivity",
            "description":
                "Calendar and email scheduling integration.",
        },

        "search": {
            "category":
                "productivity",
            "description":
                "Mailbox full-text search.",
        },

        "archive": {
            "category":
                "storage",
            "description":
                "Email archival and retention.",
        },

        "ai_compose": {
            "category":
                "ai",
            "description":
                "AI email composition.",
        },

        "ai_reply": {
            "category":
                "ai",
            "description":
                "AI reply suggestions.",
        },

        "ai_summary": {
            "category":
                "ai",
            "description":
                "AI message/thread summarization.",
        },

        "ai_translation": {
            "category":
                "ai",
            "description":
                "AI translation.",
        },

        "ai_priority": {
            "category":
                "ai",
            "description":
                "AI inbox prioritization.",
        },

        "ai_automation": {
            "category":
                "ai",
            "description":
                "AI workflow automation.",
        },

        "subscriptions": {
            "category":
                "commerce",
            "description":
                "Plans and subscriptions.",
        },

        "billing": {
            "category":
                "commerce",
            "description":
                "Billing and payment integration.",
        },

        "api": {
            "category":
                "developer",
            "description":
                "MAJD EMAIL developer API.",
        },

        "mobile": {
            "category":
                "application",
            "description":
                "Mobile application integration.",
        },

        "notifications": {
            "category":
                "application",
            "description":
                "User and owner notifications.",
        },

        "backup": {
            "category":
                "infrastructure",
            "description":
                "Mailbox and configuration backups.",
        },

        "monitoring": {
            "category":
                "infrastructure",
            "description":
                "Operational monitoring.",
        },
    }

    @classmethod
    def all(
        cls,
    ) -> Dict[str, Dict[str, str]]:
        return dict(cls.CAPABILITIES)


# ============================================================
# JOB SYSTEM
# ============================================================

@dataclass
class JobResult:
    success: bool
    result: Any = None
    error: Optional[str] = None


class JobManager:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
    ):
        self.db = db
        self.audit = audit

        self.handlers: Dict[
            str,
            Callable[
                [Dict[str, Any]],
                JobResult
            ]
        ] = {}

        self._lock = threading.RLock()

    def register_handler(
        self,
        job_type: str,
        handler: Callable[
            [Dict[str, Any]],
            JobResult
        ],
    ) -> None:
        with self._lock:
            self.handlers[
                job_type
            ] = handler

    def submit(
        self,
        job_type: str,
        payload: Optional[
            Dict[str, Any]
        ] = None,
        priority: int = 100,
        max_attempts: int =
            MAX_JOB_ATTEMPTS,
    ) -> str:
        job_id = new_id("job")
        now = utc_now()

        self.db.execute(
            """
            INSERT INTO jobs(
                id,
                job_type,
                status,
                priority,
                payload,
                result,
                error,
                attempts,
                max_attempts,
                created_at,
                started_at,
                finished_at,
                updated_at
            )
            VALUES (
                ?, ?, 'PENDING', ?, ?,
                NULL, NULL, 0, ?,
                ?, NULL, NULL, ?
            )
            """,
            (
                job_id,
                job_type,
                int(priority),
                json_dumps(
                    payload or {}
                ),
                int(max_attempts),
                now,
                now,
            ),
        )

        self.audit.emit(
            "JOB_SUBMITTED",
            target=job_id,
            details={
                "job_type":
                    job_type,
                "priority":
                    priority,
            },
        )

        return job_id

    def next_pending(
        self,
    ) -> Optional[sqlite3.Row]:
        return self.db.fetchone(
            """
            SELECT *
            FROM jobs
            WHERE status = 'PENDING'
            ORDER BY priority ASC,
                     created_at ASC
            LIMIT 1
            """
        )

    def process_one(self) -> bool:
        row = self.next_pending()

        if row is None:
            return False

        job_id = str(row["id"])
        job_type = str(
            row["job_type"]
        )

        payload = json_loads(
            row["payload"],
            {},
        )

        attempts = int(
            row["attempts"]
        ) + 1

        max_attempts = int(
            row["max_attempts"]
        )

        now = utc_now()

        self.db.execute(
            """
            UPDATE jobs
            SET status = 'RUNNING',
                attempts = ?,
                started_at =
                    COALESCE(
                        started_at,
                        ?
                    ),
                updated_at = ?
            WHERE id = ?
              AND status = 'PENDING'
            """,
            (
                attempts,
                now,
                now,
                job_id,
            ),
        )

        handler = self.handlers.get(
            job_type
        )

        if handler is None:
            self._fail_job(
                job_id,
                attempts,
                max_attempts,
                f"No handler registered for {job_type}",
            )

            return True

        try:
            result = handler(payload)

            if not isinstance(
                result,
                JobResult,
            ):
                raise TypeError(
                    "Job handler must return JobResult"
                )

            if result.success:
                self.db.execute(
                    """
                    UPDATE jobs
                    SET status = 'COMPLETED',
                        result = ?,
                        error = NULL,
                        finished_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        json_dumps(
                            result.result
                        ),
                        utc_now(),
                        utc_now(),
                        job_id,
                    ),
                )

                self.audit.emit(
                    "JOB_COMPLETED",
                    target=job_id,
                    details={
                        "job_type":
                            job_type,
                    },
                )

            else:
                self._fail_job(
                    job_id,
                    attempts,
                    max_attempts,
                    result.error
                    or "Job failed",
                )

        except Exception as exc:
            self._fail_job(
                job_id,
                attempts,
                max_attempts,
                safe_exception(exc),
            )

        return True

    def _fail_job(
        self,
        job_id: str,
        attempts: int,
        max_attempts: int,
        error: str,
    ) -> None:
        retry = attempts < max_attempts

        status = (
            "PENDING"
            if retry
            else "FAILED"
        )

        finished_at = (
            None
            if retry
            else utc_now()
        )

        self.db.execute(
            """
            UPDATE jobs
            SET status = ?,
                error = ?,
                finished_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                error,
                finished_at,
                utc_now(),
                job_id,
            ),
        )

        self.audit.emit(
            (
                "JOB_RETRY"
                if retry
                else "JOB_FAILED"
            ),
            target=job_id,
            details={
                "attempts":
                    attempts,
                "max_attempts":
                    max_attempts,
                "error":
                    error,
            },
        )


# ============================================================
# AUTOMATION ENGINE
# ============================================================

class AutomationEngine:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
    ):
        self.db = db
        self.audit = audit

        self.automations: Dict[
            str,
            Callable[[], Any]
        ] = {}

    def register(
        self,
        name: str,
        callback: Callable[
            [],
            Any
        ],
    ) -> None:
        self.automations[
            name
        ] = callback

    def run(
        self,
        name: str,
    ) -> bool:
        callback = self.automations.get(
            name
        )

        if callback is None:
            return False

        run_id = new_id("automation")

        self.db.execute(
            """
            INSERT INTO automation_runs(
                id,
                automation_name,
                status,
                details,
                started_at,
                finished_at
            )
            VALUES (
                ?, ?, 'RUNNING',
                NULL, ?, NULL
            )
            """,
            (
                run_id,
                name,
                utc_now(),
            ),
        )

        try:
            result = callback()

            self.db.execute(
                """
                UPDATE automation_runs
                SET status = 'COMPLETED',
                    details = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (
                    json_dumps(result),
                    utc_now(),
                    run_id,
                ),
            )

            return True

        except Exception as exc:
            self.db.execute(
                """
                UPDATE automation_runs
                SET status = 'FAILED',
                    details = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (
                    json_dumps(
                        {
                            "error":
                                safe_exception(
                                    exc
                                ),
                            "traceback":
                                traceback.format_exc(),
                        }
                    ),
                    utc_now(),
                    run_id,
                ),
            )

            logger.exception(
                "Automation failed: %s",
                name,
            )

            return False

    def run_all(self) -> None:
        for name in sorted(
            self.automations.keys()
        ):
            self.run(name)


# ============================================================
# SAFE REPAIR ENGINE
# ============================================================

class RepairEngine:
    """
    Performs only registered, explicit repair actions.

    It does not execute arbitrary AI-generated shell commands.
    This keeps autonomous repair auditable and bounded.
    """

    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        registry: ServiceRegistry,
        incidents: IncidentManager,
    ):
        self.db = db
        self.audit = audit
        self.registry = registry
        self.incidents = incidents

        self._last_attempt: Dict[
            str,
            float
        ] = {}

    def repair_service(
        self,
        service_name: str,
    ) -> Tuple[bool, str]:
        definition = self.registry.get(
            service_name
        )

        if definition is None:
            return (
                False,
                "Unknown service.",
            )

        if definition.repair is None:
            return (
                False,
                "No safe repair adapter registered.",
            )

        now_monotonic = time.monotonic()

        previous = self._last_attempt.get(
            service_name,
            0.0,
        )

        if (
            now_monotonic - previous
            < DEFAULT_REPAIR_COOLDOWN
        ):
            return (
                False,
                "Repair cooldown active.",
            )

        self._last_attempt[
            service_name
        ] = now_monotonic

        self.audit.emit(
            "REPAIR_STARTED",
            target=service_name,
        )

        try:
            success, message = (
                definition.repair()
            )

            health = self.registry.check(
                service_name
            )

            verified = (
                success
                and health.healthy
            )

            self.audit.emit(
                (
                    "REPAIR_VERIFIED"
                    if verified
                    else "REPAIR_NOT_VERIFIED"
                ),
                target=service_name,
                details={
                    "adapter_success":
                        success,
                    "health":
                        health.status,
                    "message":
                        message,
                },
            )

            if verified:
                self.incidents.resolve_service(
                    service_name
                )

            return (
                verified,
                message,
            )

        except Exception as exc:
            error = safe_exception(exc)

            self.audit.emit(
                "REPAIR_FAILED",
                target=service_name,
                details={
                    "error":
                        error,
                },
            )

            return (
                False,
                error,
            )


# ============================================================
# LOCAL CORE HEALTH
# ============================================================

def core_configured() -> bool:
    return True


def core_health() -> HealthResult:
    try:
        DB_PATH.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        test_file = (
            STATE_DIR
            / ".majd-email-health"
        )

        token = secrets.token_hex(8)

        test_file.write_text(
            token,
            encoding="utf-8",
        )

        read_back = (
            test_file.read_text(
                encoding="utf-8"
            )
        )

        test_file.unlink(
            missing_ok=True
        )

        if read_back != token:
            return HealthResult(
                False,
                "STORAGE_VERIFY_FAILED",
            )

        return HealthResult(
            True,
            "HEALTHY",
            {
                "python":
                    sys.version.split()[0],
                "platform":
                    platform.system(),
                "database":
                    str(DB_PATH),
            },
        )

    except Exception as exc:
        return HealthResult(
            False,
            "CORE_HEALTH_FAILED",
            {
                "error":
                    safe_exception(exc),
            },
        )


# ============================================================
# MAJD EMAIL CORE
# ============================================================

class MajdEmailCore:
    def __init__(self):
        self.db = Database(DB_PATH)

        self.audit = AuditLog(
            self.db
        )

        self.owner_actions = (
            OwnerActionManager(
                self.db,
                self.audit,
            )
        )

        self.incidents = (
            IncidentManager(
                self.db,
                self.audit,
            )
        )

        self.registry = (
            ServiceRegistry(
                self.db,
                self.audit,
            )
        )

        self.ai = AIManager(
            self.db,
            self.audit,
        )

        self.jobs = JobManager(
            self.db,
            self.audit,
        )

        self.automation = (
            AutomationEngine(
                self.db,
                self.audit,
            )
        )

        self.repair = RepairEngine(
            self.db,
            self.audit,
            self.registry,
            self.incidents,
        )

        self.stop_event = (
            threading.Event()
        )

        self.started_at: Optional[
            str
        ] = None

        self._register_services()
        self._register_jobs()
        self._register_automations()
        self._initialize_state()

    # --------------------------------------------------------
    # INITIALIZATION
    # --------------------------------------------------------

    def _initialize_state(
        self,
    ) -> None:
        self.db.set_state(
            "company",
            {
                "name":
                    APP_NAME,
                "code":
                    APP_CODE,
                "core":
                    CORE_NAME,
                "version":
                    VERSION,
                "owner_role":
                    OWNER_ROLE,
                "architecture":
                    "AI_AUTOMATION",
            },
        )

        self.db.set_state(
            "email_capabilities",
            EmailCapabilityCatalog.all(),
        )

    def _register_services(
        self,
    ) -> None:
        self.registry.register(
            ServiceDefinition(
                name="majd_email_core",
                category="core",
                configured=
                    core_configured,
                health_check=
                    core_health,
                critical=True,
                description=
                    "MAJD EMAIL central runtime.",
            )
        )

        ollama = self.ai.providers.get(
            "ollama"
        )

        if ollama:
            self.registry.register(
                ServiceDefinition(
                    name="ai_ollama",
                    category="ai",
                    configured=
                        ollama.configured,
                    health_check=
                        ollama.health,
                    critical=False,
                    description=
                        "Local Ollama AI provider.",
                )
            )

        self._register_placeholder(
            "smtp_outbound",
            "mail_transport",
            "Outbound SMTP delivery adapter.",
            critical=True,
        )

        self._register_placeholder(
            "smtp_inbound",
            "mail_transport",
            "Inbound SMTP adapter.",
            critical=True,
        )

        self._register_placeholder(
            "imap",
            "mail_access",
            "IMAP mailbox access adapter.",
            critical=True,
        )

        self._register_placeholder(
            "mailbox_storage",
            "storage",
            "Mailbox storage adapter.",
            critical=True,
        )

        self._register_placeholder(
            "spam_filter",
            "security",
            "Spam filtering engine.",
        )

        self._register_placeholder(
            "malware_scanning",
            "security",
            "Malware scanning engine.",
        )

        self._register_placeholder(
            "dns",
            "infrastructure",
            "DNS management adapter.",
        )

        self._register_placeholder(
            "billing",
            "commerce",
            "Billing/payment adapter.",
        )

        self._register_placeholder(
            "notifications",
            "application",
            "Notification adapter.",
        )

    def _register_placeholder(
        self,
        name: str,
        category: str,
        description: str,
        critical: bool = False,
    ) -> None:
        env_name = (
            "MAJD_EMAIL_"
            + name.upper()
            + "_ENABLED"
        )

        def configured() -> bool:
            return env_bool(
                env_name,
                False,
            )

        def health() -> HealthResult:
            return HealthResult(
                False,
                "ADAPTER_NOT_IMPLEMENTED",
                {
                    "message":
                        (
                            "Capability flag exists "
                            "but a verified real adapter "
                            "has not been registered."
                        )
                },
            )

        self.registry.register(
            ServiceDefinition(
                name=name,
                category=category,
                configured=configured,
                health_check=health,
                critical=critical,
                description=description,
            )
        )

    def _register_jobs(
        self,
    ) -> None:
        self.jobs.register_handler(
            "HEALTH_CHECK",
            self._job_health_check,
        )

        self.jobs.register_handler(
            "AI_OBJECTIVE",
            self._job_ai_objective,
        )

        self.jobs.register_handler(
            "REPAIR_SERVICE",
            self._job_repair_service,
        )

        self.jobs.register_handler(
            "SYSTEM_REPORT",
            self._job_system_report,
        )

    def _register_automations(
        self,
    ) -> None:
        self.automation.register(
            "health_monitor",
            self.monitor_services,
        )

        self.automation.register(
            "incident_repair",
            self.repair_open_incidents,
        )

        self.automation.register(
            "runtime_state",
            self.persist_runtime_state,
        )

    # --------------------------------------------------------
    # JOB HANDLERS
    # --------------------------------------------------------

    def _job_health_check(
        self,
        payload: Dict[str, Any],
    ) -> JobResult:
        service = payload.get(
            "service"
        )

        if service:
            result = self.registry.check(
                str(service)
            )

            return JobResult(
                success=True,
                result={
                    "service":
                        service,
                    "healthy":
                        result.healthy,
                    "status":
                        result.status,
                    "details":
                        result.details,
                },
            )

        results = self.registry.check_all()

        return JobResult(
            success=True,
            result={
                name: {
                    "healthy":
                        value.healthy,
                    "status":
                        value.status,
                    "details":
                        value.details,
                }
                for name, value
                in results.items()
            },
        )

    def _job_ai_objective(
        self,
        payload: Dict[str, Any],
    ) -> JobResult:
        objective = str(
            payload.get(
                "objective",
                "",
            )
        ).strip()

        if not objective:
            return JobResult(
                False,
                error=
                    "Missing objective.",
            )

        system_prompt = """
You are the internal planning intelligence for MAJD EMAIL.

MAJD EMAIL is an independent AI-powered email company.

Your task is to analyze objectives and produce safe, concrete,
auditable implementation plans.

Rules:
1. Never claim an unavailable capability is operational.
2. Never expose secrets.
3. Never generate destructive actions without explicit authorization.
4. Prefer verified adapters and reversible operations.
5. Owner-only identity, legal, payment, DNS ownership, and secret
   approvals must be marked OWNER_ACTION_REQUIRED.
6. Keep MAJD EMAIL independent from other projects.
7. Respect intellectual property and security requirements.
8. Return practical technical planning information.
""".strip()

        try:
            response = self.ai.generate(
                purpose="objective_planning",
                prompt=objective,
                system_prompt=
                    system_prompt,
            )

            return JobResult(
                True,
                result={
                    "objective":
                        objective,
                    "plan":
                        response,
                },
            )

        except Exception as exc:
            return JobResult(
                False,
                error=
                    safe_exception(exc),
            )

    def _job_repair_service(
        self,
        payload: Dict[str, Any],
    ) -> JobResult:
        service = str(
            payload.get(
                "service",
                "",
            )
        ).strip()

        if not service:
            return JobResult(
                False,
                error=
                    "Missing service.",
            )

        success, message = (
            self.repair.repair_service(
                service
            )
        )

        return JobResult(
            success=success,
            result={
                "service":
                    service,
                "message":
                    message,
            },
            error=(
                None
                if success
                else message
            ),
        )

    def _job_system_report(
        self,
        payload: Dict[str, Any],
    ) -> JobResult:
        return JobResult(
            True,
            result=self.system_report(),
        )

    # --------------------------------------------------------
    # MONITORING
    # --------------------------------------------------------

    def monitor_services(
        self,
    ) -> Dict[str, Any]:
        results = (
            self.registry.check_all()
        )

        summary: Dict[str, Any] = {}

        for service_name, result in (
            results.items()
        ):
            definition = (
                self.registry.get(
                    service_name
                )
            )

            summary[service_name] = {
                "healthy":
                    result.healthy,
                "status":
                    result.status,
            }

            if result.healthy:
                self.incidents.resolve_service(
                    service_name
                )
                continue

            if result.status in {
                "NOT_CONFIGURED",
                "ADAPTER_NOT_IMPLEMENTED",
                "MODEL_NOT_AVAILABLE",
            }:
                continue

            severity = (
                "CRITICAL"
                if (
                    definition
                    and definition.critical
                )
                else "WARNING"
            )

            self.incidents.open_or_update(
                service_name=
                    service_name,
                severity=
                    severity,
                title=
                    (
                        f"{service_name} "
                        f"is unhealthy"
                    ),
                details={
                    "status":
                        result.status,
                    "details":
                        result.details,
                },
            )

        return summary

    def repair_open_incidents(
        self,
    ) -> Dict[str, Any]:
        rows = self.db.fetchall(
            """
            SELECT *
            FROM incidents
            WHERE status = 'OPEN'
            ORDER BY created_at ASC
            """
        )

        repaired: List[str] = []
        pending: List[str] = []

        for row in rows:
            service_name = str(
                row["service_name"]
                or ""
            )

            definition = (
                self.registry.get(
                    service_name
                )
            )

            if (
                definition is None
                or definition.repair
                is None
            ):
                pending.append(
                    service_name
                )
                continue

            success, _ = (
                self.repair.repair_service(
                    service_name
                )
            )

            if success:
                repaired.append(
                    service_name
                )
            else:
                pending.append(
                    service_name
                )

        return {
            "repaired":
                repaired,
            "pending":
                pending,
        }

    # --------------------------------------------------------
    # REPORTING
    # --------------------------------------------------------

    def system_report(
        self,
    ) -> Dict[str, Any]:
        services = self.db.fetchall(
            """
            SELECT *
            FROM services
            ORDER BY service_name
            """
        )

        jobs = self.db.fetchall(
            """
            SELECT status, COUNT(*) AS total
            FROM jobs
            GROUP BY status
            """
        )

        incidents = self.db.fetchall(
            """
            SELECT severity, COUNT(*) AS total
            FROM incidents
            WHERE status IN (
                'OPEN',
                'REPAIRING'
            )
            GROUP BY severity
            """
        )

        owner_actions = self.db.fetchone(
            """
            SELECT COUNT(*) AS total
            FROM owner_actions
            WHERE status = 'PENDING'
            """
        )

        service_data = []

        for row in services:
            service_data.append(
                {
                    "name":
                        row["service_name"],
                    "category":
                        row["category"],
                    "configured":
                        bool(
                            row["configured"]
                        ),
                    "healthy":
                        bool(
                            row["healthy"]
                        ),
                    "status":
                        row["status"],
                    "last_check_at":
                        row["last_check_at"],
                }
            )

        return {
            "company":
                APP_NAME,
            "project":
                APP_CODE,
            "core":
                CORE_NAME,
            "version":
                VERSION,
            "started_at":
                self.started_at,
            "generated_at":
                utc_now(),

            "services":
                service_data,

            "jobs": {
                row["status"]:
                    row["total"]
                for row in jobs
            },

            "incidents": {
                row["severity"]:
                    row["total"]
                for row in incidents
            },

            "pending_owner_actions":
                (
                    int(
                        owner_actions[
                            "total"
                        ]
                    )
                    if owner_actions
                    else 0
                ),
        }

    def persist_runtime_state(
        self,
    ) -> Dict[str, Any]:
        state = {
            "pid":
                os.getpid(),
            "started_at":
                self.started_at,
            "heartbeat_at":
                utc_now(),
            "version":
                VERSION,
        }

        self.db.set_state(
            "runtime",
            state,
        )

        runtime_file = (
            STATE_DIR
            / "runtime.json"
        )

        runtime_file.write_text(
            json.dumps(
                state,
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

        return state

    # --------------------------------------------------------
    # PUBLIC CORE COMMANDS
    # --------------------------------------------------------

    def submit_objective(
        self,
        objective: str,
    ) -> str:
        return self.jobs.submit(
            "AI_OBJECTIVE",
            {
                "objective":
                    objective,
            },
            priority=50,
        )

    def request_health_check(
        self,
        service: Optional[
            str
        ] = None,
    ) -> str:
        payload: Dict[
            str,
            Any
        ] = {}

        if service:
            payload[
                "service"
            ] = service

        return self.jobs.submit(
            "HEALTH_CHECK",
            payload,
            priority=10,
        )

    def request_repair(
        self,
        service: str,
    ) -> str:
        return self.jobs.submit(
            "REPAIR_SERVICE",
            {
                "service":
                    service,
            },
            priority=20,
        )

    # --------------------------------------------------------
    # MAIN LOOP
    # --------------------------------------------------------

    def start(self) -> None:
        self.started_at = utc_now()

        self.audit.emit(
            "CORE_STARTED",
            actor="SYSTEM",
            target=CORE_NAME,
            details={
                "version":
                    VERSION,
                "pid":
                    os.getpid(),
            },
        )

        logger.info(
            "%s %s starting...",
            CORE_NAME,
            VERSION,
        )

        self.persist_runtime_state()

        last_health = 0.0
        last_automation = 0.0

        while not self.stop_event.is_set():
            now = time.monotonic()

            try:
                processed = (
                    self.jobs.process_one()
                )

                if (
                    now - last_health
                    >= DEFAULT_HEALTH_INTERVAL
                ):
                    self.monitor_services()
                    last_health = now

                if (
                    now - last_automation
                    >= DEFAULT_AUTOMATION_INTERVAL
                ):
                    self.automation.run(
                        "incident_repair"
                    )

                    self.automation.run(
                        "runtime_state"
                    )

                    last_automation = now

                if not processed:
                    self.stop_event.wait(
                        1.0
                    )

            except KeyboardInterrupt:
                self.stop()
                break

            except Exception:
                logger.exception(
                    "Unhandled runtime loop error."
                )

                self.audit.emit(
                    "RUNTIME_LOOP_ERROR",
                    details={
                        "traceback":
                            traceback.format_exc(),
                    },
                )

                self.stop_event.wait(
                    3.0
                )

        self.audit.emit(
            "CORE_STOPPED",
            actor="SYSTEM",
            target=CORE_NAME,
        )

        logger.info(
            "%s stopped.",
            CORE_NAME,
        )

    def stop(self) -> None:
        self.stop_event.set()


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


def command_status(
    core: MajdEmailCore,
) -> int:
    core.started_at = (
        core.db.get_state(
            "runtime",
            {},
        ).get(
            "started_at"
        )
    )

    print_json(
        core.system_report()
    )

    return 0


def command_health(
    core: MajdEmailCore,
) -> int:
    results = (
        core.registry.check_all()
    )

    print_json(
        {
            name: {
                "healthy":
                    result.healthy,
                "status":
                    result.status,
                "details":
                    result.details,
            }
            for name, result
            in results.items()
        }
    )

    core_result = results.get(
        "majd_email_core"
    )

    if (
        core_result
        and core_result.healthy
    ):
        return 0

    return 1


def command_objective(
    core: MajdEmailCore,
    objective: str,
) -> int:
    job_id = core.submit_objective(
        objective
    )

    print_json(
        {
            "accepted":
                True,
            "job_id":
                job_id,
            "objective":
                objective,
        }
    )

    return 0


def command_once(
    core: MajdEmailCore,
) -> int:
    core.started_at = utc_now()

    health = (
        core.monitor_services()
    )

    core.automation.run(
        "incident_repair"
    )

    core.persist_runtime_state()

    processed = 0

    while core.jobs.process_one():
        processed += 1

        if processed >= 100:
            break

    print_json(
        {
            "health":
                health,
            "jobs_processed":
                processed,
            "report":
                core.system_report(),
        }
    )

    return 0


def usage() -> None:
    print(
        f"""
{APP_NAME} — {CORE_NAME} {VERSION}

Usage:

  python3 {CORE_FILE} run
  python3 {CORE_FILE} once
  python3 {CORE_FILE} status
  python3 {CORE_FILE} health
  python3 {CORE_FILE} objective "your objective"

Commands:

  run
      Start the continuous MAJD EMAIL AI automation runtime.

  once
      Run one monitoring/automation cycle and process pending jobs.

  status
      Print current persisted system status.

  health
      Execute verified health checks.

  objective
      Submit an objective to the AI orchestration queue.

Environment:

  MAJD_EMAIL_ROOT
  MAJD_EMAIL_DB
  MAJD_EMAIL_AUTOMATION_INTERVAL
  MAJD_EMAIL_HEALTH_INTERVAL
  MAJD_EMAIL_REPAIR_COOLDOWN
  MAJD_EMAIL_MAX_JOB_ATTEMPTS

  OLLAMA_BASE_URL
  OLLAMA_MODEL
  MAJD_EMAIL_AI_TIMEOUT
""".strip()
    )


# ============================================================
# SIGNALS
# ============================================================

_ACTIVE_CORE: Optional[
    MajdEmailCore
] = None


def handle_signal(
    signum: int,
    frame: Any,
) -> None:
    del frame

    logger.info(
        "Received signal %s",
        signum,
    )

    if _ACTIVE_CORE is not None:
        _ACTIVE_CORE.stop()


# ============================================================
# MAIN
# ============================================================

def main() -> int:
    global _ACTIVE_CORE

    core = MajdEmailCore()
    _ACTIVE_CORE = core

    signal.signal(
        signal.SIGINT,
        handle_signal,
    )

    signal.signal(
        signal.SIGTERM,
        handle_signal,
    )

    args = sys.argv[1:]

    if not args:
        usage()
        return 0

    command = args[0].lower()

    if command == "run":
        core.start()
        return 0

    if command == "once":
        return command_once(core)

    if command == "status":
        return command_status(core)

    if command == "health":
        return command_health(core)

    if command == "objective":
        if len(args) < 2:
            print(
                "ERROR: objective text is required.",
                file=sys.stderr,
            )
            return 2

        objective = " ".join(
            args[1:]
        )

        return command_objective(
            core,
            objective,
        )

    if command in {
        "-h",
        "--help",
        "help",
    }:
        usage()
        return 0

    print(
        f"Unknown command: {command}",
        file=sys.stderr,
    )

    usage()

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
