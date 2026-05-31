# app/routes/transactions_routes.py
from fastapi        import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
import io, csv
from app.config.database            import get_db
from app.middleware.auth_middleware import AnyAuth
from app.models.user                import User
from app.validators.schemas         import TransferRequest, DepositRequest
import app.services.transaction_service as tx_svc

router = APIRouter(prefix="/api/transactions", tags=["transactions"])


@router.post("/transfer")
def transfer(data: TransferRequest, current_user: User = AnyAuth,
             db: Session = Depends(get_db)):
    from fastapi import Request
    try:
        return tx_svc.transfer(
            db,
            from_account_id  = data.from_account_id,
            to_account_number= data.to_account_number,
            amount           = data.amount,
            user_id          = current_user.id,
            ip               = "0.0.0.0",
            note             = data.note,
            mfa_token        = data.mfa_token,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/deposit")
def deposit(data: DepositRequest, current_user: User = AnyAuth,
            db: Session = Depends(get_db)):
    try:
        return tx_svc.deposit(db, data.to_account_id, data.amount,
                              current_user.id, "0.0.0.0")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/export")
def export(current_user: User = AnyAuth, db: Session = Depends(get_db),
           from_date: str = None, to_date: str = None,
           tx_type: str = None, tx_status: str = None,
           format: str = "csv",
           from_: str = Query(None, alias="from"),
           to: str = Query(None, alias="to"),
           type_: str = Query(None, alias="type"),
           status_: str = Query(None, alias="status")):
    if format.lower() != "csv":
        raise HTTPException(status_code=400, detail="صيغة غير مدعومة")

    tx_from = from_date or from_
    tx_to = to_date or to
    tx_type = tx_type or type_
    tx_status = tx_status or status_

    result = tx_svc.get_transactions(
        db, current_user.id,
        tx_from=tx_from, tx_to=tx_to,
        tx_type=tx_type, tx_status=tx_status,
        limit=1000, offset=0,
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["المرجع","النوع","الحالة","المبلغ","MFA","التاريخ"])
    for t in result["transactions"]:
        writer.writerow([
            t["reference"], t["type"], t["status"],
            t["amount"], "نعم" if t["mfaVerified"] else "لا",
            t["createdAt"]
        ])
    output.seek(0)
    return StreamingResponse(
        iter(["\ufeff" + output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=transactions.csv"},
    )


@router.get("")
def get_transactions(current_user: User = AnyAuth, db: Session = Depends(get_db),
                     from_date: str = None, to_date: str = None,
                     type: str = None, status: str = None,
                     from_: str = Query(None, alias="from"),
                     to: str = Query(None, alias="to"),
                     limit: int = 20, offset: int = 0):
    tx_from = from_date or from_
    tx_to = to_date or to
    return tx_svc.get_transactions(
        db, current_user.id,
        tx_from=tx_from, tx_to=tx_to,
        tx_type=type, tx_status=status,
        limit=limit, offset=offset,
    )


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# app/routes/users_routes.py
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
from fastapi        import APIRouter as UserRouter, Depends as UDepends, HTTPException as UHTTP
from sqlalchemy.orm import Session as USession
from app.config.database            import get_db as uget_db
from app.middleware.auth_middleware import AnyAuth as UAnyAuth
from app.models.user                import User as UUser
from app.validators.schemas         import SecuritySettingsRequest

users_router = UserRouter(prefix="/api/users", tags=["users"])


@users_router.get("/security-settings")
def get_settings(current_user: UUser = UAnyAuth):
    return {
        "notify_login"   : current_user.notify_login,
        "notify_location": current_user.notify_location,
        "auto_logout"    : current_user.auto_logout,
        "mfa_transfers"  : current_user.mfa_transfers,
    }


@users_router.put("/security-settings")
def update_settings(data: SecuritySettingsRequest,
                    current_user: UUser = UAnyAuth,
                    db: USession = UDepends(uget_db)):
    if data.notify_login    is not None: current_user.notify_login    = data.notify_login
    if data.notify_location is not None: current_user.notify_location = data.notify_location
    if data.auto_logout     is not None: current_user.auto_logout     = data.auto_logout
    if data.mfa_transfers   is not None: current_user.mfa_transfers   = data.mfa_transfers
    db.commit()
    return {"message": "ØªÙ… Ø­ÙØ¸ Ø§Ù„Ø¥Ø¹Ø¯Ø§Ø¯Ø§Øª"}


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# app/routes/admin_routes.py
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
from fastapi        import APIRouter as AdminRouter, Depends as ADepends, HTTPException as AHTTP
from sqlalchemy.orm import Session as ASession
from app.config.database            import get_db as aget_db
from app.middleware.auth_middleware import require_role as arole
from app.models.user import User as AUser, Role
from app.validators.schemas import CreateUserRequest, FreezeUserRequest, ChangeRoleRequest
from app.services.audit_service import log_audit as alog

admin_router = AdminRouter(prefix="/api/admin", tags=["admin"])
_manager = ADepends(arole(Role.MANAGER))


@admin_router.get("/stats")
def admin_stats(current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    from datetime import datetime
    from app.models.transaction import Transaction, TransactionStatus
    from app.models.audit       import AuditLog
    from app.services.encryption import decrypt_data

    today = datetime.utcnow().replace(hour=0, minute=0, second=0)

    total_users  = db.query(AUser).count()
    active_users = db.query(AUser).filter(AUser.is_active == True).count()
    daily_tx     = db.query(Transaction).filter(
        Transaction.created_at >= today,
        Transaction.status     == TransactionStatus.COMPLETED
    ).all()
    daily_volume = sum(float(decrypt_data(t.amount_encrypted, t.amount_iv)) for t in daily_tx)
    failed_logins  = db.query(AuditLog).filter(AuditLog.action.contains("FAIL"), AuditLog.created_at >= today).count()
    critical_events= db.query(AuditLog).filter(AuditLog.severity == "CRITICAL", AuditLog.created_at >= today).count()
    rejected_today = db.query(Transaction).filter(
        Transaction.created_at >= today,
        Transaction.status.in_([TransactionStatus.REJECTED, TransactionStatus.FAILED])
    ).count()

    return {
        "totalUsers"    : total_users,
        "activeUsers"   : active_users,
        "dailyVolume"   : daily_volume,
        "dailyTxCount"  : len(daily_tx),
        "failedLogins"  : failed_logins,
        "rejectedToday" : rejected_today,
        "criticalEvents": critical_events,
    }


@admin_router.get("/security-alerts")
def security_alerts(current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    from datetime import datetime, timedelta
    from app.models.audit import AuditLog
    last24h = datetime.utcnow() - timedelta(hours=24)

    bf = db.query(AuditLog).filter(
        AuditLog.action    == "BRUTE_FORCE",
        AuditLog.created_at >= last24h,
    ).order_by(AuditLog.created_at.desc()).first()

    if bf:
        return {"hasAlert": True, "severity": "CRITICAL",
                "message": f"Ø±ÙØµØ¯Øª Ù…Ø­Ø§ÙˆÙ„Ø§Øª Brute Force Ù…Ù† IP: {bf.ip_address}"}
    return {"hasAlert": False}


@admin_router.get("/users")
def get_users(current_user: AUser = _manager, db: ASession = ADepends(aget_db),
              search: str = None, role: str = None, status: str = None,
              limit: int = 20, offset: int = 0):
    from sqlalchemy import or_
    from app.models.user import MfaConfig
    from datetime import datetime

    query = db.query(AUser)
    if role:   query = query.filter(AUser.role == role)
    if status == "active": query = query.filter(AUser.is_active == True)
    if status == "locked":
        query = query.filter(AUser.locked_until != None, AUser.locked_until > datetime.utcnow())
    if search:
        query = query.filter(or_(
            AUser.email.ilike(f"%{search}%"),
            AUser.full_name.ilike(f"%{search}%"),
        ))
    total = query.count()
    users = query.offset(offset).limit(limit).all()
    return {"users": [
        {
            "id"            : u.id,
            "email"         : u.email,
            "fullName"      : u.full_name,
            "full_name"     : u.full_name,
            "role"          : u.role.value,
            "isActive"      : u.is_active,
            "failedAttempts": u.failed_attempts,
            "lastLoginAt"   : u.last_login_at.isoformat() if u.last_login_at else None,
            "mfaEnabled"    : u.mfa_config.is_enabled if u.mfa_config else False,
        } for u in users
    ], "total": total}


@admin_router.post("/users")
def create_user(data: CreateUserRequest, current_user: AUser = _manager,
                db: ASession = ADepends(aget_db)):
    import bcrypt as _bcrypt_mod
    import secrets as sc
    from app.services.encryption import encrypt_balance
    from app.models.account import Account
    import time

    if db.query(AUser).filter(AUser.email == data.email).first():
        raise AHTTP(status_code=409, detail="Ø§Ù„Ø¨Ø±ÙŠØ¯ Ù…Ø³ØªØ®Ø¯Ù… Ø¨Ø§Ù„ÙØ¹Ù„")

    temp_pw  = sc.token_urlsafe(8) + "A1!"
    pw_hash  = _bcrypt_mod.hashpw(temp_pw[:72].encode(), _bcrypt_mod.gensalt(12)).decode()
    new_user = AUser(full_name=data.full_name, email=data.email,
                     password_hash=pw_hash, role=data.role)
    db.add(new_user)
    db.flush()

    enc, iv  = encrypt_balance(0)
    acc_num  = f"SA{int(time.time())}{sc.token_hex(2).upper()}"
    db.add(Account(user_id=new_user.id, account_number=acc_num,
                   balance_encrypted=enc, balance_iv=iv))
    db.commit()
    return {"user": {"id": new_user.id, "email": new_user.email}}


@admin_router.put("/users/{user_id}/freeze")
def freeze_user(user_id: str, data: FreezeUserRequest,
                current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    user = db.query(AUser).filter(AUser.id == user_id).first()
    if not user: raise AHTTP(status_code=404, detail="Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù… ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯")
    user.is_active = False
    db.commit()
    alog(db, user_id=current_user.id, action="USER_FROZEN",
         result="SUCCESS", severity="WARNING", metadata={"target": user_id, "reason": data.reason})
    return {"message": "ØªÙ… ØªØ¬Ù…ÙŠØ¯ Ø§Ù„Ø­Ø³Ø§Ø¨"}


@admin_router.put("/users/{user_id}/unfreeze")
def unfreeze_user(user_id: str, current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    db.query(AUser).filter(AUser.id == user_id).update(
        {"is_active": True, "failedAttempts": 0, "locked_until": None})
    db.commit()
    return {"message": "ØªÙ… ØªÙØ¹ÙŠÙ„ Ø§Ù„Ø­Ø³Ø§Ø¨"}


@admin_router.put("/users/{user_id}/role")
def change_role(user_id: str, data: ChangeRoleRequest,
                current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    db.query(AUser).filter(AUser.id == user_id).update({"role": data.role})
    db.commit()
    return {"message": "ØªÙ… ØªØºÙŠÙŠØ± Ø§Ù„Ø¯ÙˆØ±"}


@admin_router.delete("/users/{user_id}/sessions")
def force_logout(user_id: str, current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    from app.models.session import Session as Sess
    db.query(Sess).filter(Sess.user_id == user_id).update({"is_valid": False})
    db.commit()
    return {"message": "ØªÙ… Ø¥Ù†Ù‡Ø§Ø¡ Ø¬Ù„Ø³Ø§Øª Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù…"}


@admin_router.get("/blocked-ips")
def blocked_ips(current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    from datetime import datetime, timedelta
    from app.models.audit import AuditLog
    last24h = datetime.utcnow() - timedelta(hours=24)
    logs = db.query(AuditLog).filter(
        AuditLog.severity    == "CRITICAL",
        AuditLog.created_at  >= last24h,
        AuditLog.ip_address  != None,
    ).all()
    ip_map = {}
    for log in logs:
        if log.ip_address not in ip_map:
            ip_map[log.ip_address] = {"ip": log.ip_address, "reason": log.action,
                                      "blocked_at": log.created_at.isoformat()}
    return {"ips": list(ip_map.values())}


@admin_router.delete("/blocked-ips/{ip}")
def unblock_ip(ip: str, current_user: AUser = _manager, db: ASession = ADepends(aget_db)):
    alog(db, user_id=current_user.id, action="IP_UNBLOCKED",
         result="SUCCESS", severity="INFO", metadata={"unblocked_ip": ip})
    return {"message": "ØªÙ… Ø±ÙØ¹ Ø§Ù„Ø­Ø¸Ø±"}


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# app/routes/audit_routes.py
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
from fastapi        import APIRouter as AuditRouter, Depends as AuDepends
from fastapi.responses import StreamingResponse as AuditSR
from sqlalchemy.orm import Session as AuSession
import io as auio, csv as aucsv
from app.config.database            import get_db as auget_db
from app.middleware.auth_middleware import require_role as aurole
from app.models.user  import Role as AuRole
from app.models.audit import AuditLog as AL

audit_router = AuditRouter(prefix="/api/audit", tags=["audit"])
_audit_access = AuDepends(aurole(AuRole.MANAGER, AuRole.AUDITOR))


@audit_router.get("/logs")
def get_logs(current_user=_audit_access, db: AuSession = AuDepends(auget_db),
             severity: str = None, action: str = None, period: str = "24h",
             limit: int = 50, offset: int = 0):
    from datetime import datetime, timedelta
    period_map = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
    since = datetime.utcnow() - period_map.get(period, timedelta(hours=24))

    query = db.query(AL).filter(AL.created_at >= since)
    if severity: query = query.filter(AL.severity == severity)
    if action:   query = query.filter(AL.action.ilike(f"%{action}%"))

    total    = query.count()
    logs     = query.order_by(AL.created_at.desc()).offset(offset).limit(limit).all()
    critical = query.filter(AL.severity == "CRITICAL").count()
    warning  = query.filter(AL.severity == "WARNING").count()
    info     = query.filter(AL.severity == "INFO").count()

    return {
        "logs": [
            {
                "id"        : l.id,
                "action"    : l.action,
                "result"    : l.result.value,
                "severity"  : l.severity.value,
                "ipAddress" : l.ip_address,
                "userId"    : l.user_id,
                "metadata"  : l.extra_data,
                "userAgent" : l.user_agent,
                "createdAt" : l.created_at.isoformat(),
                "created_at": l.created_at.isoformat(),
                "user"      : {"fullName": l.user.full_name, "full_name": l.user.full_name, "email": l.user.email} if l.user else None,
            } for l in logs
        ],
        "total"  : total,
        "summary": {"critical": critical, "warning": warning, "info": info},
    }


@audit_router.get("/export")
def export_logs(current_user=_audit_access, db: AuSession = AuDepends(auget_db)):
    logs = db.query(AL).order_by(AL.created_at.desc()).limit(5000).all()
    out  = auio.StringIO()
    w    = aucsv.writer(out)
    w.writerow(["Ø§Ù„Ø­Ø¯Ø«","Ø§Ù„Ù†ØªÙŠØ¬Ø©","Ø§Ù„Ø®Ø·ÙˆØ±Ø©","IP","Ø§Ù„ØªØ§Ø±ÙŠØ®"])
    for l in logs:
        w.writerow([l.action, l.result.value, l.severity.value,
                    l.ip_address or "â€”", l.created_at.strftime("%Y-%m-%d %H:%M")])
    out.seek(0)
    return AuditSR(
        iter(["\ufeff" + out.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit-logs.csv"},
    )





