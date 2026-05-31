# app/models/transaction.py
import uuid
import enum
from datetime import datetime
from sqlalchemy import String, Boolean, DateTime, Enum as SAEnum, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.config.database import Base


class TransactionType(str, enum.Enum):
    TRANSFER_IN  = "TRANSFER_IN"
    TRANSFER_OUT = "TRANSFER_OUT"
    DEPOSIT      = "DEPOSIT"
    WITHDRAWAL   = "WITHDRAWAL"


class TransactionStatus(str, enum.Enum):
    PENDING   = "PENDING"
    COMPLETED = "COMPLETED"
    FAILED    = "FAILED"
    REJECTED  = "REJECTED"


class Transaction(Base):
    __tablename__ = "transactions"

    id:               Mapped[str]               = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    from_account_id: Mapped[str|None] = mapped_column(String, ForeignKey("accounts.id"), nullable=True)
    to_account_id:   Mapped[str|None] = mapped_column(String, ForeignKey("accounts.id"), nullable=True)
    type:             Mapped[TransactionType]   = mapped_column(SAEnum(TransactionType))
    status:           Mapped[TransactionStatus] = mapped_column(SAEnum(TransactionStatus), default=TransactionStatus.PENDING)
    amount_encrypted: Mapped[str]              = mapped_column(String, nullable=False)   # AES
    amount_iv:        Mapped[str]              = mapped_column(String, nullable=False)
    currency:         Mapped[str]              = mapped_column(String, default="USD")
    reference:        Mapped[str]              = mapped_column(String, unique=True, nullable=False)
    note_sanitized:   Mapped[str|None]         = mapped_column(String, nullable=True)
    integrity_hash:   Mapped[str]              = mapped_column(String, nullable=False)   # SHA-256
    mfa_verified:     Mapped[bool]             = mapped_column(Boolean, default=False)
    ip_address:       Mapped[str|None]         = mapped_column(String, nullable=True)
    processed_at:     Mapped[datetime|None]    = mapped_column(DateTime, nullable=True)
    created_at:       Mapped[datetime]         = mapped_column(DateTime, default=datetime.utcnow)

    from_account: Mapped["Account|None"] = relationship("Account", foreign_keys=[from_account_id], back_populates="sent_tx")
    to_account:   Mapped["Account|None"] = relationship("Account", foreign_keys=[to_account_id],   back_populates="received_tx")
