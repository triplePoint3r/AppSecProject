# app/models/session.py
import uuid
import enum
from datetime import datetime
from sqlalchemy import String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.config.database import Base


class Session(Base):
    __tablename__ = "sessions"

    id:                Mapped[str]  = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    refresh_token_hash:Mapped[str]  = mapped_column(String, unique=True, nullable=False)
    device_fingerprint:Mapped[str|None] = mapped_column(String, nullable=True)
    ip_address:        Mapped[str|None] = mapped_column(String, nullable=True)
    user_agent:        Mapped[str|None] = mapped_column(String, nullable=True)
    is_valid:          Mapped[bool] = mapped_column(Boolean, default=True)
    is_current:        Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at:        Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at:        Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["User"] = relationship("User", back_populates="sessions")


class TokenBlacklist(Base):
    __tablename__ = "token_blacklist"

    id:         Mapped[str]      = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    token_jti:  Mapped[str]      = mapped_column(String, unique=True, nullable=False)
    user_id: Mapped[str] = mapped_column(String, ForeignKey("users.id"), nullable=False)
    reason:     Mapped[str|None] = mapped_column(String, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["User"] = relationship("User", back_populates="token_blacklist")
