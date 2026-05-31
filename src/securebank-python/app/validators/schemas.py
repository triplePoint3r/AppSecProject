# app/validators/schemas.py
# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
# Pydantic Schemas â€” Ù…Ø«Ù„ express-validator ÙÙŠ JS
# ØªØªØ­Ù‚Ù‚ Ù…Ù† Ø§Ù„Ø¨ÙŠØ§Ù†Ø§Øª ØªÙ„Ù‚Ø§Ø¦ÙŠØ§Ù‹ Ù‚Ø¨Ù„ Ø§Ù„ÙˆØµÙˆÙ„ Ù„Ù„Ù€ Controller
# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
from pydantic import BaseModel, EmailStr, field_validator, Field
from typing   import Optional
import re


# â”€â”€ ØµÙØ­Ø© Login â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class LoginRequest(BaseModel):
    model_config = {"populate_by_name": True}
    email    : EmailStr          # ÙŠØªØ­Ù‚Ù‚ Ù…Ù† ØµØ­Ø© Ø§Ù„Ø¨Ø±ÙŠØ¯ ØªÙ„Ù‚Ø§Ø¦ÙŠØ§Ù‹
    password : str
    captcha_token: Optional[str] = Field(default=None, alias="captchaToken")

    @field_validator("password")
    @classmethod
    def password_not_empty(cls, v):
        if not v or not v.strip():
            raise ValueError("ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ù…Ø·Ù„ÙˆØ¨Ø©")
        return v


# â”€â”€ ØªØ³Ø¬ÙŠÙ„ Ù…Ø³ØªØ®Ø¯Ù… Ø¬Ø¯ÙŠØ¯ â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class RegisterRequest(BaseModel):
    model_config = {"populate_by_name": True}
    full_name: str = Field(alias="fullName")
    email    : EmailStr
    password : str

    @field_validator("full_name")
    @classmethod
    def name_length(cls, v):
        if len(v.strip()) < 2:
            raise ValueError("Ø§Ù„Ø§Ø³Ù… ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø­Ø±ÙÙŠÙ† Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„")
        return v.strip()

    @field_validator("password")
    @classmethod
    def password_strong(cls, v):
        if len(v) < 8:
            raise ValueError("ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± 8 Ø£Ø­Ø±Ù Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„")
        if not re.search(r"[A-Z]", v):
            raise ValueError("ÙŠØ¬Ø¨ Ø£Ù† ØªØ­ØªÙˆÙŠ Ø¹Ù„Ù‰ Ø­Ø±Ù ÙƒØ¨ÙŠØ±")
        if not re.search(r"[0-9]", v):
            raise ValueError("ÙŠØ¬Ø¨ Ø£Ù† ØªØ­ØªÙˆÙŠ Ø¹Ù„Ù‰ Ø±Ù‚Ù…")
        if not re.search(r"[^A-Za-z0-9]", v):
            raise ValueError("ÙŠØ¬Ø¨ Ø£Ù† ØªØ­ØªÙˆÙŠ Ø¹Ù„Ù‰ Ø±Ù…Ø² Ø®Ø§Øµ")
        return v


# â”€â”€ ØµÙØ­Ø© Forgot Password â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    model_config = {"populate_by_name": True}
    email       : EmailStr
    otp         : str
    new_password: str = Field(alias="newPassword")

    @field_validator("otp")
    @classmethod
    def otp_length(cls, v):
        if len(v) != 6 or not v.isdigit():
            raise ValueError("Ø§Ù„Ø±Ù…Ø² ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† 6 Ø£Ø±Ù‚Ø§Ù…")
        return v

    @field_validator("new_password")
    @classmethod
    def password_min(cls, v):
        if len(v) < 8:
            raise ValueError("ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± 8 Ø£Ø­Ø±Ù Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„")
        return v


# â”€â”€ ØµÙØ­Ø© Settings â€” ØªØºÙŠÙŠØ± ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± â”€â”€â”€â”€â”€â”€â”€â”€
class ChangePasswordRequest(BaseModel):
    model_config = {"populate_by_name": True}
    current_password: str = Field(alias="currentPassword")
    new_password    : str = Field(alias="newPassword")

    @field_validator("new_password")
    @classmethod
    def password_strong(cls, v):
        if len(v) < 8:
            raise ValueError("8 Ø£Ø­Ø±Ù Ø¹Ù„Ù‰ Ø§Ù„Ø£Ù‚Ù„")
        if not re.search(r"[A-Z]", v):
            raise ValueError("ÙŠØ¬Ø¨ Ø­Ø±Ù ÙƒØ¨ÙŠØ±")
        if not re.search(r"[0-9]", v):
            raise ValueError("ÙŠØ¬Ø¨ Ø±Ù‚Ù…")
        return v


# â”€â”€ ØµÙØ­Ø© MFA â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class MfaVerifyRequest(BaseModel):
    token: str

    @field_validator("token")
    @classmethod
    def token_digits(cls, v):
        if len(str(v)) != 6 or not str(v).isdigit():
            raise ValueError("Ø§Ù„Ø±Ù…Ø² 6 Ø£Ø±Ù‚Ø§Ù…")
        return str(v)


# â”€â”€ ØµÙØ­Ø© Transfer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class TransferRequest(BaseModel):
    model_config = {"populate_by_name": True}
    from_account_id  : str = Field(alias="fromAccountId")
    to_account_number: str = Field(alias="toAccountNumber")
    amount           : float
    note             : Optional[str] = None
    mfa_token        : Optional[str] = Field(default=None, alias="mfaToken")

    @field_validator("amount")
    @classmethod
    def amount_positive(cls, v):
        if v <= 0:
            raise ValueError("Ø§Ù„Ù…Ø¨Ù„Øº ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ø£ÙƒØ¨Ø± Ù…Ù† ØµÙØ±")
        if v > 100000:
            raise ValueError("Ø§Ù„Ù…Ø¨Ù„Øº ÙŠØªØ¬Ø§ÙˆØ² Ø§Ù„Ø­Ø¯ Ø§Ù„Ù…Ø³Ù…ÙˆØ­")
        return round(v, 2)

    @field_validator("note")
    @classmethod
    def sanitize_note(cls, v):
        if v:
            # Ø¥Ø²Ø§Ù„Ø© HTML Ùˆ JS Ù…Ù† Ø§Ù„Ù…Ù„Ø§Ø­Ø¸Ø©
            v = re.sub(r"<[^>]+>", "", v)
            v = v[:100]  # Ø­Ø¯ Ø£Ù‚ØµÙ‰ 100 Ø­Ø±Ù
        return v


class DepositRequest(BaseModel):
    to_account_id: str
    amount       : float

    @field_validator("amount")
    @classmethod
    def amount_positive(cls, v):
        if v <= 0:
            raise ValueError("Ø§Ù„Ù…Ø¨Ù„Øº ÙŠØ¬Ø¨ Ø£Ù† ÙŠÙƒÙˆÙ† Ù…ÙˆØ¬Ø¨Ø§Ù‹")
        return round(v, 2)


# â”€â”€ ØµÙØ­Ø© Settings â€” Ø¥Ø¹Ø¯Ø§Ø¯Ø§Øª Ø§Ù„Ø£Ù…Ø§Ù† â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class SecuritySettingsRequest(BaseModel):
    notify_login    : Optional[bool] = None
    notify_location : Optional[bool] = None
    auto_logout     : Optional[bool] = None
    mfa_transfers   : Optional[bool] = None


# â”€â”€ ØµÙØ­Ø© Admin Accounts â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class CreateUserRequest(BaseModel):
    model_config = {"populate_by_name": True}
    full_name: str = Field(alias="fullName")
    email    : EmailStr
    role     : str = "CUSTOMER"

    @field_validator("role")
    @classmethod
    def valid_role(cls, v):
        if v not in ["CUSTOMER", "MANAGER", "AUDITOR"]:
            raise ValueError("Ø¯ÙˆØ± ØºÙŠØ± ØµØ­ÙŠØ­")
        return v


class FreezeUserRequest(BaseModel):
    reason: Optional[str] = "Ù‚Ø±Ø§Ø± Ø¥Ø¯Ø§Ø±ÙŠ"


class ChangeRoleRequest(BaseModel):
    role: str

    @field_validator("role")
    @classmethod
    def valid_role(cls, v):
        if v not in ["CUSTOMER", "MANAGER", "AUDITOR"]:
            raise ValueError("Ø¯ÙˆØ± ØºÙŠØ± ØµØ­ÙŠØ­")
        return v


# â”€â”€ Ø¥Ø¶Ø§ÙØ© Ù…Ø³ØªÙÙŠØ¯ â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class AddBeneficiaryRequest(BaseModel):
    account_number: str
    name          : str





