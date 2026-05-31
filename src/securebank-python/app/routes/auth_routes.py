from fastapi            import APIRouter, Depends, Request, Response, Cookie
from fastapi            import HTTPException
from sqlalchemy.orm     import Session
from typing             import Optional

from app.config.database            import get_db
from app.middleware.auth_middleware import get_current_user, AnyAuth
from app.validators.schemas         import (
    LoginRequest, ForgotPasswordRequest, ResetPasswordRequest,
    ChangePasswordRequest, MfaVerifyRequest,
)
from app.models.user import User
import app.services.auth_service as auth_svc
import app.services.mfa_service  as mfa_svc

router = APIRouter(prefix="/api/auth", tags=["auth"])


# â”€â”€ ØµÙØ­Ø© Login â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
@router.post("/login")
def login(data: LoginRequest, request: Request, response: Response,
          db: Session = Depends(get_db)):
    try:
        result = auth_svc.login(
            db, data.email, data.password,
            ip=request.client.host,
            user_agent=request.headers.get("user-agent", ""),
        )
        response.set_cookie(
            key="refresh_token", value=result["refresh_token"],
            httponly=True, secure=False,
            samesite="strict", max_age=7*24*3600,
        )
        # camelCase Ù„Ù„Ù€ Frontend
        return {
            "accessToken": result["access_token"],
            "mfaRequired": result.get("mfa_required", False),
            "user": {
                "id"      : result["user"]["id"],
                "fullName": result["user"]["full_name"],
                "email"   : result["user"]["email"],
                "role"    : result["user"]["role"],
            }
        }
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


@router.post("/logout")
def logout(request: Request, response: Response,
           current_user: User = AnyAuth,
           db: Session = Depends(get_db)):
    from jose import jwt as jose_jwt
    from app.config.settings import settings
    token   = request.headers.get("authorization", "").replace("Bearer ", "")
    try:
        payload = jose_jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        auth_svc.logout(db, current_user.id, payload["jti"], payload["exp"])
    except Exception:
        pass
    response.delete_cookie("refresh_token")
    return {"message": "ØªÙ… ØªØ³Ø¬ÙŠÙ„ Ø§Ù„Ø®Ø±ÙˆØ¬ Ø¨Ø£Ù…Ø§Ù†"}


@router.post("/refresh")
def refresh(request: Request, response: Response,
            refresh_token: Optional[str] = Cookie(None),
            db: Session = Depends(get_db)):
    if not refresh_token:
        raise HTTPException(status_code=401, detail="Refresh token Ù…ÙÙ‚ÙˆØ¯")
    try:
        result = auth_svc.refresh_token(
            db, refresh_token,
            request.client.host,
            request.headers.get("user-agent", ""),
        )
        response.set_cookie(
            key="refresh_token", value=result["refresh_token"],
            httponly=True, secure=False, samesite="strict", max_age=7*24*3600,
        )
        return {"accessToken": result["access_token"]}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


# GET /api/auth/me â€” ÙŠÙØ±Ø¬Ø¹ camelCase
@router.get("/me")
def me(current_user: User = AnyAuth):
    return {
        "id"      : current_user.id,
        "fullName": current_user.full_name,
        "email"   : current_user.email,
        "role"    : current_user.role.value,
    }


@router.post("/forgot-password")
def forgot_password(data: ForgotPasswordRequest, request: Request,
                    db: Session = Depends(get_db)):
    auth_svc.forgot_password(db, data.email, request.client.host)
    return {"message": "Ø¥Ø°Ø§ ÙƒØ§Ù† Ø§Ù„Ø¨Ø±ÙŠØ¯ Ù…Ø³Ø¬Ù‘Ù„Ø§Ù‹ØŒ Ø³ØªØµÙ„Ùƒ Ø±Ø³Ø§Ù„Ø©"}


@router.post("/reset-password")
def reset_password(data: ResetPasswordRequest, db: Session = Depends(get_db)):
    try:
        auth_svc.reset_password(db, data.email, data.otp, data.new_password)
        return {"message": "ØªÙ… ØªØºÙŠÙŠØ± ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ± Ø¨Ù†Ø¬Ø§Ø­"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("/password")
def change_password(data: ChangePasswordRequest,
                    current_user: User = AnyAuth,
                    db: Session = Depends(get_db)):
    try:
        auth_svc.change_password(db, current_user.id, data.current_password, data.new_password)
        return {"message": "ØªÙ… ØªØºÙŠÙŠØ± ÙƒÙ„Ù…Ø© Ø§Ù„Ù…Ø±ÙˆØ±"}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


@router.get("/sessions")
def get_sessions(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    sessions = auth_svc.get_sessions(db, current_user.id)
    return {"sessions": [
        {
            "id"       : s.id,
            "ipAddress": s.ip_address,
            "userAgent": s.user_agent,
            "isCurrent": s.is_current,
            "createdAt": s.created_at.isoformat(),
        } for s in sessions
    ]}


@router.delete("/sessions")
def revoke_all(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    auth_svc.revoke_all_sessions(db, current_user.id)
    return {"message": "ØªÙ… Ø¥Ù†Ù‡Ø§Ø¡ Ø¬Ù…ÙŠØ¹ Ø§Ù„Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ø£Ø®Ø±Ù‰"}


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: str, current_user: User = AnyAuth,
                   db: Session = Depends(get_db)):
    auth_svc.revoke_session(db, session_id, current_user.id)
    return {"message": "ØªÙ… Ø¥Ù†Ù‡Ø§Ø¡ Ø§Ù„Ø¬Ù„Ø³Ø©"}


@router.get("/security-alerts")
def security_alerts(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    result = auth_svc.get_security_alerts(db, current_user.id)
    return {
        "hasAlert": result.get("has_alert", False),
        "message" : result.get("message", ""),
    }


@router.post("/mfa/setup")
def mfa_setup(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    result = mfa_svc.setup_mfa(db, current_user.id, current_user.email)
    return {"qrCode": result["qr_code"], "manualKey": result["manual_key"]}


@router.post("/mfa/verify")
def mfa_verify(data: MfaVerifyRequest, current_user: User = AnyAuth,
               db: Session = Depends(get_db)):
    try:
        mfa_svc.verify_and_enable(db, current_user.id, data.token)
        return {"success": True}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


@router.get("/mfa/status")
def mfa_status(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    result = mfa_svc.get_status(db, current_user.id)
    return {
        "isEnabled": result["is_enabled"],
        "qrCode"   : result["qr_code"],
    }


@router.post("/mfa/disable")
def mfa_disable(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    mfa_svc.disable_mfa(db, current_user.id)
    return {"message": "ØªÙ… ØªØ¹Ø·ÙŠÙ„ MFA"}


@router.post("/mfa/backup")
def mfa_backup(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    import random
    from app.services.email_service import send_otp
    otp = str(random.randint(100000, 999999))
    send_otp(current_user.email, otp)
    return {"message": "ØªÙ… Ø¥Ø±Ø³Ø§Ù„ Ø±Ù…Ø² Ø¨Ø¯ÙŠÙ„ Ø¹Ù„Ù‰ Ø¨Ø±ÙŠØ¯Ùƒ"}

