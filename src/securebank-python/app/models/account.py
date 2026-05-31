# app/models/account.py
import uuid
import enum
from datetime import datetime
from decimal import Decimal
from sqlalchemy import String, Boolean, DateTime, Enum as SAEnum, Numeric, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.config.database import Base


class AccountType(str, enum.Enum):
    CHECKING = "CHECKING"
    SAVINGS  = "SAVINGS"


class AccountStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    FROZEN = "FROZEN"
    CLOSED = "CLOSED"


class Account(Base):
    __tablename__ = "accounts"

    id:               Mapped[str]          = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String, ForeignKey("users.id"), nullable=False)
    account_number:   Mapped[str]          = mapped_column(String, unique=True, nullable=False)
    type:             Mapped[AccountType]  = mapped_column(SAEnum(AccountType), default=AccountType.CHECKING)
    status:           Mapped[AccountStatus]= mapped_column(SAEnum(AccountStatus), default=AccountStatus.ACTIVE)
    balance_encrypted:Mapped[str]          = mapped_column(String, nullable=False)   # AES-256
    balance_iv:       Mapped[str]          = mapped_column(String, nullable=False)
    currency:         Mapped[str]          = mapped_column(String, default="USD")
    daily_limit:      Mapped[Decimal]      = mapped_column(Numeric(15,2), default=Decimal("10000"))
    used_today:       Mapped[Decimal]      = mapped_column(Numeric(15,2), default=Decimal("0"))
    limit_reset_at:   Mapped[datetime|None]= mapped_column(DateTime, nullable=True)
    frozen_reason:    Mapped[str|None]     = mapped_column(String, nullable=True)
    frozen_by:        Mapped[str|None]     = mapped_column(String, nullable=True)
    created_at:       Mapped[datetime]     = mapped_column(DateTime, default=datetime.utcnow)
    updated_at:       Mapped[datetime]     = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user:        Mapped["User"]            = relationship("User", back_populates="accounts")
    sent_tx:     Mapped[list["Transaction"]] = relationship("Transaction", foreign_keys="Transaction.from_account_id", back_populates="from_account")
    received_tx: Mapped[list["Transaction"]] = relationship("Transaction", foreign_keys="Transaction.to_account_id",   back_populates="to_account")


class Beneficiary(Base):
    __tablename__ = "beneficiaries"

    id:             Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name:           Mapped[str] = mapped_column(String, nullable=False)
    account_number: Mapped[str] = mapped_column(String, nullable=False)
    created_at:     Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["User"] = relationship("User", back_populates="beneficiaries")
