# app/models/audit.py
import uuid
import enum
from datetime import datetime
from sqlalchemy import String, DateTime, ForeignKey ,  Enum as SAEnum, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.config.database import Base


class AuditSeverity(str, enum.Enum):
    INFO     = "INFO"
    WARNING  = "WARNING"
    CRITICAL = "CRITICAL"


class AuditResult(str, enum.Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id:         Mapped[str]             = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str|None] = mapped_column(String, ForeignKey("users.id"), nullable=True)
    action:     Mapped[str]             = mapped_column(String, nullable=False)
    resource:   Mapped[str|None]        = mapped_column(String, nullable=True)
    result:     Mapped[AuditResult]     = mapped_column(SAEnum(AuditResult))
    severity:   Mapped[AuditSeverity]   = mapped_column(SAEnum(AuditSeverity), default=AuditSeverity.INFO)
    ip_address: Mapped[str|None]        = mapped_column(String, nullable=True)
    user_agent: Mapped[str|None]        = mapped_column(String, nullable=True)
    extra_data:   Mapped[dict|None]       = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime]        = mapped_column(DateTime, default=datetime.utcnow)

    # Append-Only — لا يوجد update أو delete
    user: Mapped["User|None"] = relationship("User", back_populates="audit_logs")
