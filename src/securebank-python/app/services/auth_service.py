# app/services/auth_service.py
# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
# Ù…Ù†Ø·Ù‚ Ø§Ù„Ù…ØµØ§Ø¯Ù‚Ø© â€” Ù…Ø«Ù„ auth.service.js
# â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
import uuid
import secrets
from datetime import datetime, timedelta
from jose      import jwt, JWTError
import bcrypt as _bcrypt

from sqlalchemy.orm import Session as DBSession

from app.config.settings  import settings
from app.models.user      import User, PasswordReset
from app.models.session   import Session, TokenBlacklist
from app.services.encryption import hash_sha256
from app.services.audit_service import log_audit, log_security
from app.services.email_service import send_otp, send_login_alert


# Ø¥Ø¹Ø¯Ø§Ø¯ bcrypt â€” Ù…Ø«Ù„ bcrypt.hash() ÙÙŠ JS
class _PwdContext:
    def hash(self, pw: str) -> str:
        return _bcrypt.hashpw(pw[:72].encode(), _bcrypt.gensalt(12)).decode()
    def verify(self, pw: str, hashed: str) -> bool:
        try: return _bcrypt.checkpw(pw[:72].encode(), hashed.encode())
        except: return False

pwd_context = _PwdContext()


# â”€â”€ ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø¯Ø®ÙˆÙ„ â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def login(db: DBSession, email: str, password: str, ip: str, user_agent: str) -> dict:

    user = db.query(User).filter(User.email == email).first()

    # Timing-Safe â€” ÙŠÙ…Ù†Ø¹ User Enumeration
    # Ø­ØªÙ‰ Ù„Ùˆ Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù… ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯ØŒ Ù†ÙØ³ ÙˆÙ‚Øª Ø§Ù„Ù…Ø¹Ø§Ù„Ø¬Ø©
    dummy_hash = "$2b$12$invalidhashtopreventtimingattacks123456"
    stored_hash = user.password_hash if user else dummy_hash
    is_match = pwd_context.verify(password, stored_hash)

    if not user or not is_match:
        if user:
            _handle_failed_login(db, user, ip)
        log_audit(db,
            user_id=user.id if user else None,
            action="LOGIN_FAIL", result="FAILURE",
            severity="WARNING", ip_address=ip,
            metadata={"email": email}
        )
        raise ValueError("Ø¨ÙŠØ§Ù†Ø§Øª Ø§Ù„Ø¯Ø®ÙˆÙ„ ØºÙŠØ± ØµØ­ÙŠØ­Ø©")

    # Ø§Ù„ØªØ­Ù‚Ù‚ Ù…Ù† Ø§Ù„Ù‚ÙÙ„
    if not user.is_active:
        raise PermissionError("Ø§Ù„Ø­Ø³Ø§Ø¨ Ù…Ø¹Ø·Ù‘Ù„")

    if user.locked_until and user.locked_until > datetime.utcnow():
        raise PermissionError(f"Ø§Ù„Ø­Ø³Ø§Ø¨ Ù…Ù‚ÙÙ„ â€” Ø­Ø§ÙˆÙ„ Ø¨Ø¹Ø¯ {settings.LOGIN_LOCKOUT_MINUTES} Ø¯Ù‚ÙŠÙ‚Ø©")

    # Ø¥Ø¹Ø§Ø¯Ø© Ø¶Ø¨Ø· Ø§Ù„Ù…Ø­Ø§ÙˆÙ„Ø§Øª
    user.failed_attempts = 0
    user.locked_until    = None
    user.last_login_at   = datetime.utcnow()
    user.last_login_ip   = ip
    db.commit()

    # Ø¥Ø±Ø³Ø§Ù„ ØªÙ†Ø¨ÙŠÙ‡
    if user.notify_login:
        try:
            send_login_alert(user.email, ip, user_agent)
        except Exception:
            pass

    log_audit(db,
        user_id=user.id,
        action="LOGIN_SUCCESS", result="SUCCESS",
        severity="INFO", ip_address=ip
    )

    return _issue_tokens(db, user, ip, user_agent)


# â”€â”€ Ù…Ø¹Ø§Ù„Ø¬Ø© Ø§Ù„Ù…Ø­Ø§ÙˆÙ„Ø© Ø§Ù„ÙØ§Ø´Ù„Ø© â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _handle_failed_login(db: DBSession, user: User, ip: str):
    user.failed_attempts += 1

    if user.failed_attempts >= settings.LOGIN_MAX_ATTEMPTS:
        user.locked_until = datetime.utcnow() + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
        db.commit()
        log_security(db, "BRUTE_FORCE", ip, {
            "email": user.email,
            "attempts": user.failed_attempts
        })
    else:
        db.commit()


# â”€â”€ Ø¥ØµØ¯Ø§Ø± Tokens â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _issue_tokens(db: DBSession, user: User, ip: str, user_agent: str) -> dict:
    jti = str(uuid.uuid4())  # JWT ID ÙØ±ÙŠØ¯

    # Access Token â€” ÙŠÙ†ØªÙ‡ÙŠ Ø¨Ù€ 15 Ø¯Ù‚ÙŠÙ‚Ø©
    access_token = jwt.encode(
        {
            "sub" : user.id,
            "role": user.role.value,
            "jti" : jti,
            "exp" : datetime.utcnow() + timedelta(minutes=settings.JWT_ACCESS_EXPIRE_MINUTES),
        },
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )

    # Refresh Token â€” Ø¹Ø´ÙˆØ§Ø¦ÙŠ + Ù…Ø´ÙÙ‘Ø±
    refresh_token      = secrets.token_hex(64)
    refresh_token_hash = hash_sha256(refresh_token)

    # Ø¥Ù„ØºØ§Ø¡ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ù‚Ø¯ÙŠÙ…Ø©
    db.query(Session).filter(
        Session.user_id == user.id,
        Session.is_valid == True
    ).update({"is_current": False}, synchronize_session=False)

    # Ø­ÙØ¸ Ø§Ù„Ø¬Ù„Ø³Ø© Ø§Ù„Ø¬Ø¯ÙŠØ¯Ø©
    session = Session(
        user_id            = user.id,
        refresh_token_hash = refresh_token_hash,
        ip_address         = ip,
        user_agent         = user_agent,
        is_current         = True,
        expires_at         = datetime.utcnow() + timedelta(days=settings.JWT_REFRESH_EXPIRE_DAYS),
    )
    db.add(session)
    db.commit()

    return {
        "access_token" : access_token,
        "refresh_token": refresh_token,
        "mfa_required" : bool(user.mfa_config and user.mfa_config.is_enabled),
        "user": {
            "id"       : user.id,
            "full_name": user.full_name,
            "email"    : user.email,
            "role"     : user.role.value,
        }
    }


# â”€â”€ ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø®Ø±ÙˆØ¬ â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def logout(db: DBSession, user_id: str, jti: str, token_exp: int):
    # Ø¥Ø¶Ø§ÙØ© Ø§Ù„Ù€ Token Ù„Ù„Ù€ Blacklist
    bl = TokenBlacklist(
        token_jti = jti,
        user_id   = user_id,
        reason    = "logout",
        expires_at= datetime.utcfromtimestamp(token_exp),
    )
    db.add(bl)

    # Ø¥Ù„ØºØ§Ø¡ ÙƒÙ„ Ø§Ù„Ø¬Ù„Ø³Ø§Øª
    db.query(Session).filter(Session.user_id == user_id).update({"is_valid": False})
    db.commit()


# â”€â”€ ØªØ¬Ø¯ÙŠØ¯ Token â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def refresh_token(db: DBSession, raw_token: str, ip: str, user_agent: str) -> dict:
    token_hash = hash_sha256(raw_token)
    session    = db.query(Session).filter(
        Session.refresh_token_hash == token_hash,
        Session.is_valid           == True,
        Session.expires_at         > datetime.utcnow(),
    ).first()

    if not session:
        raise ValueError("Ø¬Ù„Ø³Ø© Ù…Ù†ØªÙ‡ÙŠØ© Ø£Ùˆ ØºÙŠØ± ØµØ§Ù„Ø­Ø©")

    return _issue_tokens(db, session.user, ip, user_agent)


# â”€â”€ Ø§Ù„ØªØ­Ù‚Ù‚ Ù…Ù† Token â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def verify_token(db: DBSession, token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        raise ValueError("Token ØºÙŠØ± ØµØ§Ù„Ø­")

    # Ø§Ù„ØªØ­Ù‚Ù‚ Ù…Ù† Blacklist
    jti          = payload.get("jti")
    blacklisted  = db.query(TokenBlacklist).filter(TokenBlacklist.token_jti == jti).first()
    if blacklisted:
        raise ValueError("Ù‡Ø°Ù‡ Ø§Ù„Ø¬Ù„Ø³Ø© Ø£ÙÙ„ØºÙŠØª")

    return payload


# â”€â”€ Ø¨ÙŠØ§Ù†Ø§Øª Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù… â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def get_me(db: DBSession, user_id: str) -> User:
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise ValueError("Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù… ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯")
    return user


# â”€â”€ Ù†Ø³ÙŠØª ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def forgot_password(db: DBSession, email: str, ip: str):
    user = db.query(User).filter(User.email == email).first()
    if not user:
        return  # Ù„Ø§ Ù†ÙƒØ´Ù Ø£Ù† Ø§Ù„Ø¨Ø±ÙŠØ¯ ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯

    import random
    otp      = str(random.randint(100000, 999999))
    otp_hash = hash_sha256(otp)

    reset = PasswordReset(
        user_id   = user.id,
        otp_hash  = otp_hash,
        expires_at= datetime.utcnow() + timedelta(minutes=15),
        ip_address= ip,
    )
    db.add(reset)
    db.commit()

    send_otp(email, otp)


# â”€â”€ Ø¥Ø¹Ø§Ø¯Ø© ØªØ¹ÙŠÙŠÙ† ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def reset_password(db: DBSession, email: str, otp: str, new_password: str):
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise ValueError("Ø¨ÙŠØ§Ù†Ø§Øª ØºÙŠØ± ØµØ­ÙŠØ­Ø©")

    otp_hash = hash_sha256(otp)
    reset    = db.query(PasswordReset).filter(
        PasswordReset.user_id   == user.id,
        PasswordReset.otp_hash  == otp_hash,
        PasswordReset.is_used   == False,
        PasswordReset.expires_at > datetime.utcnow(),
    ).first()

    if not reset:
        raise ValueError("Ø§Ù„Ø±Ù…Ø² ØºÙŠØ± ØµØ­ÙŠØ­ Ø£Ùˆ Ù…Ù†ØªÙ‡ÙŠ Ø§Ù„ØµÙ„Ø§Ø­ÙŠØ©")

    user.password_hash   = pwd_context.hash(new_password[:72])
    user.failed_attempts = 0
    user.locked_until    = None
    reset.is_used        = True

    db.query(Session).filter(Session.user_id == user.id).update({"is_valid": False})
    db.commit()


# â”€â”€ ØªØºÙŠÙŠØ± ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def change_password(db: DBSession, user_id: str, current_pw: str, new_pw: str):
    user = db.query(User).filter(User.id == user_id).first()

    if not pwd_context.verify(current_pw, user.password_hash):
        raise ValueError("ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø§Ù„Ø­Ø§Ù„ÙŠØ© Ø®Ø§Ø·Ø¦Ø©")

    user.password_hash = pwd_context.hash(new_pw[:72])
    db.query(Session).filter(Session.user_id == user_id, Session.is_current == False).update({"is_valid": False})
    db.commit()


# â”€â”€ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ù†Ø´Ø·Ø© â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def get_sessions(db: DBSession, user_id: str) -> list:
    return db.query(Session).filter(
        Session.user_id   == user_id,
        Session.is_valid  == True,
        Session.expires_at > datetime.utcnow(),
    ).order_by(Session.created_at.desc()).all()


def revoke_session(db: DBSession, session_id: str, user_id: str):
    db.query(Session).filter(
        Session.id      == session_id,
        Session.user_id == user_id,
    ).update({"is_valid": False})
    db.commit()


def revoke_all_sessions(db: DBSession, user_id: str):
    db.query(Session).filter(
        Session.user_id   == user_id,
        Session.is_current== False,
    ).update({"is_valid": False})
    db.commit()


# â”€â”€ ØªÙ†Ø¨ÙŠÙ‡Ø§Øª Ø£Ù…Ù†ÙŠØ© â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def get_security_alerts(db: DBSession, user_id: str) -> dict:
    sessions  = db.query(Session).filter(
        Session.user_id  == user_id,
        Session.is_valid == True,
    ).limit(5).all()

    unique_ips = list(set(s.ip_address for s in sessions if s.ip_address))

    if len(unique_ips) > 1:
        user = db.query(User).filter(User.id == user_id).first()
        return {
            "has_alert": True,
            "message"  : f"ØªÙ… Ø§Ù„Ø¯Ø®ÙˆÙ„ Ù…Ù† {len(unique_ips)} Ù…ÙˆØ§Ù‚Ø¹ Ù…Ø®ØªÙ„ÙØ© â€” Ø¢Ø®Ø± IP: {user.last_login_ip}",
        }
    return {"has_alert": False}

