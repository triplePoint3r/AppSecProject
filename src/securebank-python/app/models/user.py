import uuid
import enum
from datetime import datetime
from sqlalchemy import String, Boolean, Integer, DateTime, Enum as SAEnum, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.config.database import Base


class Role(str, enum.Enum):
    CUSTOMER = "CUSTOMER"
    MANAGER  = "MANAGER"
    AUDITOR  = "AUDITOR"


class User(Base):
    __tablename__ = "users"

    id:               Mapped[str]           = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    email:            Mapped[str]           = mapped_column(String, unique=True, nullable=False)
    password_hash:    Mapped[str]           = mapped_column(String, nullable=False)
    full_name:        Mapped[str]           = mapped_column(String, nullable=False)
    role:             Mapped[Role]          = mapped_column(SAEnum(Role), default=Role.CUSTOMER)
    is_active:        Mapped[bool]          = mapped_column(Boolean, default=True)
    is_email_verified:Mapped[bool]          = mapped_column(Boolean, default=False)
    failed_attempts:  Mapped[int]           = mapped_column(Integer, default=0)
    locked_until:     Mapped[datetime|None] = mapped_column(DateTime, nullable=True)
    last_login_at:    Mapped[datetime|None] = mapped_column(DateTime, nullable=True)
    last_login_ip:    Mapped[str|None]      = mapped_column(String, nullable=True)
    notify_login:     Mapped[bool]          = mapped_column(Boolean, default=True)
    notify_location:  Mapped[bool]          = mapped_column(Boolean, default=True)
    auto_logout:      Mapped[bool]          = mapped_column(Boolean, default=True)
    mfa_transfers:    Mapped[bool]          = mapped_column(Boolean, default=True)
    created_at:       Mapped[datetime]      = mapped_column(DateTime, default=datetime.utcnow)
    updated_at:       Mapped[datetime]      = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    mfa_config:      Mapped["MfaConfig|None"]      = relationship("MfaConfig",      back_populates="user", uselist=False)
    accounts:        Mapped[list["Account"]]        = relationship("Account",        back_populates="user")
    sessions:        Mapped[list["Session"]]        = relationship("Session",        back_populates="user")
    token_blacklist: Mapped[list["TokenBlacklist"]] = relationship("TokenBlacklist", back_populates="user")
    audit_logs:      Mapped[list["AuditLog"]]       = relationship("AuditLog",       back_populates="user")
    password_resets: Mapped[list["PasswordReset"]]  = relationship("PasswordReset",  back_populates="user")
    beneficiaries:   Mapped[list["Beneficiary"]]    = relationship("Beneficiary",    back_populates="user")


class MfaConfig(Base):
    __tablename__ = "mfa_configs"

    id:         Mapped[str]      = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id:    Mapped[str]      = mapped_column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True)
    secret:     Mapped[str]      = mapped_column(String, nullable=False)
    is_enabled: Mapped[bool]     = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["User"] = relationship("User", back_populates="mfa_config")


class PasswordReset(Base):
    __tablename__ = "password_resets"

    id:         Mapped[str]      = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id:    Mapped[str]      = mapped_column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    otp_hash:   Mapped[str]      = mapped_column(String, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    is_used:    Mapped[bool]     = mapped_column(Boolean, default=False)
    ip_address: Mapped[str|None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["User"] = relationship("User", back_populates="password_resets")