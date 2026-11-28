from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncAttrs, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from soc_alert_analyst.schemas import (
    Alert,
    AnalysisStatus,
    Report,
    StoredAlert,
)
from soc_alert_analyst.security import mask_sensitive


def sqlalchemy_url(url: str) -> str:
    if url.startswith("sqlite:///") and "+aiosqlite" not in url:
        return url.replace("sqlite:///", "sqlite+aiosqlite:///", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


class Base(AsyncAttrs, DeclarativeBase):
    pass


class AlertRecord(Base):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("fingerprint", name="uq_alert_fingerprint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    external_id: Mapped[str] = mapped_column(String(512))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rule_name: Mapped[str] = mapped_column(Text)
    asset: Mapped[str | None] = mapped_column(String(512), nullable=True)
    alert_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ReportRecord(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(Integer, index=True, unique=True)
    report_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class LLMRequestRecord(Base):
    __tablename__ = "llm_requests"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Repository:
    def __init__(self, url: str) -> None:
        self.url = url
        if url.startswith("sqlite:///"):
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_async_engine(sqlalchemy_url(url))
        self.session_factory = async_sessionmaker(self.engine, expire_on_commit=False)

    async def initialize(self) -> None:
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self.engine.dispose()

    def session(self) -> AsyncSession:
        return self.session_factory()

    @staticmethod
    def _stored(record: AlertRecord) -> StoredAlert:
        return StoredAlert(
            id=record.id,
            fingerprint=record.fingerprint,
            status=AnalysisStatus(record.status),
            alert=Alert.model_validate_json(record.alert_json),
            created_at=record.created_at,
            updated_at=record.updated_at,
            error=record.error,
        )

    async def add_alert(self, alert: Alert) -> tuple[StoredAlert, bool]:
        alert = alert.model_copy(deep=True)
        alert.raw_payload = mask_sensitive(alert.raw_payload)
        try:
            async with self.session() as session, session.begin():
                existing = await session.scalar(
                    select(AlertRecord).where(AlertRecord.fingerprint == alert.fingerprint)
                )
                if existing:
                    return self._stored(existing), False
                record = AlertRecord(
                    fingerprint=alert.fingerprint,
                    status=AnalysisStatus.pending.value,
                    external_id=alert.id,
                    timestamp=alert.timestamp,
                    rule_name=alert.rule_name,
                    asset=alert.asset,
                    alert_json=alert.model_dump_json(),
                )
                session.add(record)
                await session.flush()
                return self._stored(record), True
        except IntegrityError as exc:
            # A concurrent worker may win the unique fingerprint constraint.
            if "fingerprint" not in str(exc).lower() and "unique" not in str(exc).lower():
                raise
            async with self.session() as session:
                existing = await session.scalar(
                    select(AlertRecord).where(AlertRecord.fingerprint == alert.fingerprint)
                )
                if existing:
                    return self._stored(existing), False
                raise

    async def get_alert(self, alert_id: int) -> StoredAlert | None:
        async with self.session() as session:
            record = await session.get(AlertRecord, alert_id)
            return self._stored(record) if record else None

    async def list_recoverable_alerts(self, limit: int = 10_000) -> list[StoredAlert]:
        """Return unfinished work left by a restart or an isolated failed analysis."""
        async with self.session() as session:
            result = await session.scalars(
                select(AlertRecord)
                .where(
                    AlertRecord.status.in_(
                        [
                            AnalysisStatus.pending.value,
                            AnalysisStatus.processing.value,
                            AnalysisStatus.failed.value,
                        ]
                    )
                )
                .order_by(AlertRecord.id)
                .limit(limit)
            )
            return [self._stored(record) for record in result]

    async def recover_incomplete(self) -> int:
        records = await self.list_recoverable_alerts()
        count = 0
        for record in records:
            if not await self.get_report(record.id):
                await self.set_status(record.id, AnalysisStatus.pending)
                count += 1
        return count

    async def list_alerts(self, limit: int = 100, offset: int = 0) -> list[StoredAlert]:
        async with self.session() as session:
            result = await session.scalars(
                select(AlertRecord).order_by(AlertRecord.id.desc()).offset(offset).limit(limit)
            )
            return [self._stored(record) for record in result]

    async def set_status(
        self, alert_id: int, status: AnalysisStatus, error: str | None = None
    ) -> None:
        async with self.session() as session, session.begin():
            record = await session.get(AlertRecord, alert_id)
            if record:
                record.status = status.value
                record.error = mask_sensitive(error)
                record.updated_at = datetime.now(UTC)

    async def save_report(self, report: Report) -> Report:
        safe_report = report.model_copy(deep=True)
        safe_report.analysis = report.analysis.model_validate(
            mask_sensitive(report.analysis.model_dump(mode="json"))
        )
        safe_report.llm_error = mask_sensitive(report.llm_error)
        safe_report.alert.raw_payload = mask_sensitive(report.alert.raw_payload)
        report = safe_report
        async with self.session() as session, session.begin():
            existing = await session.scalar(
                select(ReportRecord).where(ReportRecord.alert_id == report.alert_id)
            )
            if existing:
                report.id = existing.id
                existing.report_json = report.model_dump_json()
                existing.created_at = report.created_at
            else:
                record = ReportRecord(
                    alert_id=report.alert_id, report_json=report.model_dump_json()
                )
                session.add(record)
                await session.flush()
                report.id = record.id
                existing = record
                existing.report_json = report.model_dump_json()
            alert_record = await session.get(AlertRecord, report.alert_id)
            if alert_record:
                alert_record.status = AnalysisStatus.completed.value
                alert_record.updated_at = datetime.now(UTC)
        return report

    async def get_report(self, alert_id: int) -> Report | None:
        async with self.session() as session:
            record = await session.scalar(
                select(ReportRecord).where(ReportRecord.alert_id == alert_id)
            )
            return Report.model_validate_json(record.report_json) if record else None

    async def similar_alerts(
        self, alert: Alert, days: int = 30, limit: int = 20
    ) -> list[dict[str, Any]]:
        candidates = await self.list_alerts(limit=1000)
        cutoff = datetime.now(UTC).timestamp() - days * 86400
        result = []
        for candidate in candidates:
            if (
                candidate.alert.fingerprint == alert.fingerprint
                or candidate.alert.timestamp.timestamp() < cutoff
            ):
                continue
            same = (
                candidate.alert.rule_id == alert.rule_id
                or (alert.asset and candidate.alert.asset == alert.asset)
                or (alert.user and candidate.alert.user == alert.user)
            )
            if same:
                report = await self.get_report(candidate.id)
                result.append(
                    {
                        "id": candidate.id,
                        "external_id": candidate.alert.id,
                        "timestamp": candidate.alert.timestamp.isoformat(),
                        "rule_name": candidate.alert.rule_name,
                        "asset": candidate.alert.asset,
                        "user": candidate.alert.user,
                        "verdict": report.analysis.verdict.value if report else None,
                        "severity": report.analysis.severity.value if report else None,
                    }
                )
                if len(result) >= limit:
                    break
        return result

    async def record_llm_request(self, alert_id: int | None = None) -> None:
        async with self.session() as session, session.begin():
            session.add(LLMRequestRecord(alert_id=alert_id))

    async def llm_requests_since(self, since: datetime) -> int:
        from sqlalchemy import func

        async with self.session() as session:
            return int(
                await session.scalar(
                    select(func.count(LLMRequestRecord.id)).where(
                        LLMRequestRecord.created_at >= since
                    )
                )
                or 0
            )
