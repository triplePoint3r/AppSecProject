# app/services/mfa_service.py
import pyotp
import qrcode
import io
import base64
from sqlalchemy.orm  import Session as DBSession
from app.models.user import MfaConfig
from app.services.encryption import encrypt_data, decrypt_data


def setup_mfa(db: DBSession, user_id: str, email: str) -> dict:
    """إعداد MFA وإرجاع QR Code"""
    secret = pyotp.random_base32()   # مفتاح عشوائي

    # تشفير المفتاح قبل الحفظ
    encrypted, iv = encrypt_data(secret)

    config = db.query(MfaConfig).filter(MfaConfig.user_id == user_id).first()
    if config:
        config.secret     = f"{encrypted}:{iv}"
        config.is_enabled = False
    else:
        config = MfaConfig(
            user_id   = user_id,
            secret    = f"{encrypted}:{iv}",
            is_enabled= False,
        )
        db.add(config)
    db.commit()

    # توليد QR Code
    totp    = pyotp.TOTP(secret)
    uri     = totp.provisioning_uri(name=email, issuer_name="SecureBank")
    qr      = qrcode.make(uri)
    buffer  = io.BytesIO()
    qr.save(buffer, format="PNG")
    qr_b64  = base64.b64encode(buffer.getvalue()).decode()

    return {
        "qr_code"   : f"data:image/png;base64,{qr_b64}",
        "manual_key": secret,
    }


def get_status(db: DBSession, user_id: str) -> dict:
    config = db.query(MfaConfig).filter(MfaConfig.user_id == user_id).first()
    if not config:
        return {"is_enabled": False, "qr_code": None}

    # توليد QR من المفتاح المخزّن
    encrypted, iv = config.secret.split(":")
    secret = decrypt_data(encrypted, iv)

    totp   = pyotp.TOTP(secret)
    uri    = totp.provisioning_uri(name=user_id, issuer_name="SecureBank")
    qr     = qrcode.make(uri)
    buffer = io.BytesIO()
    qr.save(buffer, format="PNG")
    qr_b64 = base64.b64encode(buffer.getvalue()).decode()

    return {
        "is_enabled": config.is_enabled,
        "qr_code"   : f"data:image/png;base64,{qr_b64}",
    }


def verify_and_enable(db: DBSession, user_id: str, token: str) -> bool:
    is_valid = verify_token(db, user_id, token)
    if not is_valid:
        raise ValueError("رمز MFA غير صحيح")

    db.query(MfaConfig).filter(MfaConfig.user_id == user_id).update({"is_enabled": True})
    db.commit()
    return True


def verify_token(db: DBSession, user_id: str, token: str) -> bool:
    config = db.query(MfaConfig).filter(MfaConfig.user_id == user_id).first()
    if not config:
        raise ValueError("MFA غير مُعدّ")

    encrypted, iv = config.secret.split(":")
    secret = decrypt_data(encrypted, iv)

    totp = pyotp.TOTP(secret)
    return totp.verify(str(token), valid_window=1)  # ±30 ثانية


def disable_mfa(db: DBSession, user_id: str):
    db.query(MfaConfig).filter(MfaConfig.user_id == user_id).update({"is_enabled": False})
    db.commit()
