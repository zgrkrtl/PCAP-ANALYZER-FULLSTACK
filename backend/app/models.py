from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now():
    return datetime.now(timezone.utc)


# Her yüklenen pcap için bir satır.
# "| None" olan kolonlar boş (NULL) olabilir: analiz bitene kadar değerleri yok.
class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    size_bytes: Mapped[int]
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    # pending -> processing -> done / failed
    status: Mapped[str] = mapped_column(String(20), default="pending")
    progress: Mapped[int] = mapped_column(default=0)  # yüzde, 0-100
    error_message: Mapped[str | None]
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    packet_count: Mapped[int | None]
    duration_sec: Mapped[float | None]
    summary: Mapped[dict | None] = mapped_column(JSON)

    # Kolon değil, Python tarafında bir kısayol: analysis.findings yazınca
    # SQLAlchemy "SELECT ... FROM findings WHERE analysis_id = ?" çalıştırır.
    # Analiz silinince bulguları da silinsin (cascade).
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"))
    type: Mapped[str] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(10))
    description: Mapped[str]
    evidence: Mapped[dict] = mapped_column(JSON)

    analysis: Mapped["Analysis"] = relationship(back_populates="findings")