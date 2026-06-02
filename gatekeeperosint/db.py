# gatekeeperosint/db.py
"""Database persistence layer for GatekeeperOSINT using SQLAlchemy & aiosqlite."""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy import Column, String, DateTime, Float, ForeignKey, JSON
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncAttrs
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

DATABASE_URL = "sqlite+aiosqlite:///gatekeeperosint.db"

async_engine = create_async_engine(DATABASE_URL, echo=False, connect_args={"timeout": 60.0})
AsyncSessionLocal = async_sessionmaker(async_engine, expire_on_commit=False)

class Base(AsyncAttrs, DeclarativeBase):
    """Base class for async models."""
    pass

def generate_uuid() -> str:
    """Generate a string representation of UUID4."""
    return str(uuid.uuid4())

def utc_now_naive() -> datetime:
    """Generate a timezone-naive datetime representing UTC time."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

class SearchJob(Base):
    """Represents a discrete query lookup job against multiple OSINT sources."""

    __tablename__ = "search_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)
    status: Mapped[str] = mapped_column(String(50), default="processing")

    results: Mapped[List["RawProviderResult"]] = relationship(
        "RawProviderResult", back_populates="job", cascade="all, delete-orphan"
    )

class RawProviderResult(Base):
    """Stores verbatim JSON payloads returned by individual providers."""

    __tablename__ = "raw_provider_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    job_id: Mapped[str] = mapped_column(String(36), ForeignKey("search_jobs.id"), nullable=False)
    provider_name: Mapped[str] = mapped_column(String(100), nullable=False)
    raw_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

    job: Mapped["SearchJob"] = relationship("SearchJob", back_populates="results")

class Entity(Base):
    """Normalized repository of unique OSINT identifiers/assets."""

    __tablename__ = "entities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    value: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

    # Compliance metadata tags
    source_name: Mapped[str] = mapped_column(String(100), default="unknown", nullable=True)
    source_url: Mapped[str] = mapped_column(String(255), nullable=True)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive, nullable=True)
    license: Mapped[str] = mapped_column(String(255), nullable=True)
    permitted_use: Mapped[str] = mapped_column(String(50), default="general", nullable=True)

class EntityLink(Base):
    """Relational links between resolved entities forming the threat graph."""

    __tablename__ = "entity_links"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    entity_a: Mapped[str] = mapped_column(String(36), ForeignKey("entities.id"), nullable=False)
    entity_b: Mapped[str] = mapped_column(String(36), ForeignKey("entities.id"), nullable=False)
    connection_type: Mapped[str] = mapped_column(String(100), nullable=False)
    discovered_via_provider: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, default=1.0)

    # Compliance metadata tags
    source_name: Mapped[str] = mapped_column(String(100), default="unknown", nullable=True)
    source_url: Mapped[str] = mapped_column(String(255), nullable=True)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive, nullable=True)
    license: Mapped[str] = mapped_column(String(255), nullable=True)
    permitted_use: Mapped[str] = mapped_column(String(50), default="general", nullable=True)

class LocalBreach(Base):
    """Stores local records of credential exposures for fast offline lookup and caching."""

    __tablename__ = "local_breaches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(255), index=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=True)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    leak_date: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

class PrincipalModel(Base):
    """Database record for authenticated Principal."""

    __tablename__ = "principals"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    organization: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(100), nullable=False)
    is_verified: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

    purposes: Mapped[List["PrincipalPurposeModel"]] = relationship(
        "PrincipalPurposeModel", back_populates="principal", cascade="all, delete-orphan"
    )

class PrincipalPurposeModel(Base):
    """Permissible purposes credentialed for a Principal."""

    __tablename__ = "principal_purposes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    principal_id: Mapped[str] = mapped_column(String(100), ForeignKey("principals.id"), nullable=False)
    purpose_code: Mapped[str] = mapped_column(String(100), nullable=False)
    credentialed_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

    principal: Mapped["PrincipalModel"] = relationship("PrincipalModel", back_populates="purposes")

class APIKeyModel(Base):
    """Secure hashed representation of Principal API Keys."""

    __tablename__ = "api_keys"

    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(100), ForeignKey("principals.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

from sqlalchemy import Column, String, DateTime, Float, ForeignKey, JSON, event, select, desc, text, DDL
import json
import hashlib

class AuditLog(Base):
    """Immutable audit record of executed permissible-purpose queries."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    principal_id: Mapped[str] = mapped_column(String(100), nullable=False)
    purpose: Mapped[str] = mapped_column(String(50), nullable=False)
    subject_target: Mapped[str] = mapped_column(String(255), nullable=False)
    sources_requested: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    sources_executed: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    fields_returned: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=True)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive)

    # New Taxonomy Fields
    event_type: Mapped[str] = mapped_column(String(50), default="QUERY", nullable=True)
    actor: Mapped[str] = mapped_column(String(100), nullable=True)
    schema_version: Mapped[str] = mapped_column(String(10), default="1.0", nullable=True)
    event_body: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=True)

event.listen(
    AuditLog.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS audit_log_block_update
        BEFORE UPDATE ON audit_logs
        BEGIN
            SELECT RAISE(FAIL, 'Mutation not allowed: audit_logs table is append-only.');
        END;
    """)
)

event.listen(
    AuditLog.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS audit_log_block_delete
        BEFORE DELETE ON audit_logs
        BEGIN
            SELECT RAISE(FAIL, 'Mutation not allowed: audit_logs table is append-only.');
        END;
    """)
)

@event.listens_for(AuditLog, 'before_insert')
def before_insert_audit_log(mapper, connection, target):
    if not target.prev_hash:
        target.prev_hash = "GENESIS_HASH"
    
    if not target.actor:
        target.actor = "SYSTEM"
        
    canonical_data = {
        "prev_hash": target.prev_hash,
        "principal_id": target.principal_id,
        "purpose": target.purpose,
        "subject_target": target.subject_target,
        "sources_requested": target.sources_requested,
        "sources_executed": target.sources_executed,
        "fields_returned": target.fields_returned,
        "event_type": target.event_type or "QUERY",
        "actor": target.actor or "SYSTEM",
        "schema_version": target.schema_version or "1.0",
        "event_body": target.event_body or {},
    }
    serialized = json.dumps(canonical_data, sort_keys=True)
    target.record_hash = hashlib.sha256(serialized.encode('utf-8')).hexdigest()


async def init_db() -> None:
    """Initialize SQLite database tables asynchronously."""
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # Create triggers to block UPDATE/DELETE on audit_logs table
        await conn.execute(text("""
            CREATE TRIGGER IF NOT EXISTS audit_log_block_update
            BEFORE UPDATE ON audit_logs
            BEGIN
                SELECT RAISE(FAIL, 'Mutation not allowed: audit_logs table is append-only.');
            END;
        """))
        await conn.execute(text("""
            CREATE TRIGGER IF NOT EXISTS audit_log_block_delete
            BEFORE DELETE ON audit_logs
            BEGIN
                SELECT RAISE(FAIL, 'Mutation not allowed: audit_logs table is append-only.');
            END;
        """))
        
        # Self-healing schema migration: add event_type, schema_version, and event_body columns if they do not exist
        try:
            await conn.execute(text("SELECT event_type FROM audit_logs LIMIT 1;"))
        except Exception:
            # Table exists but lacks the columns, run migration
            await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN event_type VARCHAR(50) DEFAULT 'QUERY';"))
            await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN schema_version VARCHAR(10) DEFAULT '1.0';"))
            await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN event_body TEXT DEFAULT '{}';"))


def make_subject_token(subject: str) -> str:
    """Generate an opaque, irreversible hash token for a query target seed."""
    return hashlib.sha256(f"gatekeeper_salt_{subject}".encode('utf-8')).hexdigest()


def payload_digest(payload: Any) -> str:
    """Generate a SHA-256 hash of a JSON-serializable payload."""
    serialized = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()


async def create_audit_log_entry(
    db_session,
    event_type: str,
    actor: str,
    event_body: Dict[str, Any],
    principal_id: str = "SYSTEM",
    purpose: str = "PUBLIC_RECORD_GENERAL",
    subject_target: str = "SYSTEM",
    sources_requested: Dict[str, Any] = None,
    sources_executed: Dict[str, Any] = None,
    fields_returned: Dict[str, Any] = None,
) -> AuditLog:
    """Helper to create and stage a new chain-linked compliance audit log entry."""
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy import select, desc
    
    # Find the previous hash
    stmt_prev = select(AuditLog.record_hash).order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).limit(1)
    res_prev = await db_session.execute(stmt_prev)
    prev_hash_val = res_prev.scalar_one_or_none()
    prev_hash = prev_hash_val if prev_hash_val else "GENESIS_HASH"

    log_entry = AuditLog(
        event_type=event_type,
        actor=actor,
        schema_version="1.0",
        event_body=event_body,
        principal_id=principal_id,
        purpose=purpose,
        subject_target=subject_target,
        sources_requested=sources_requested or {},
        sources_executed=sources_executed or {},
        fields_returned=fields_returned or {},
        prev_hash=prev_hash
    )
    db_session.add(log_entry)
    return log_entry

