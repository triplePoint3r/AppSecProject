# app/services/audit_service.py
from sqlalchemy.orm import Session as DBSession
from app.models.audit import AuditLog, AuditSeverity, AuditResult


def log_audit(db: DBSession, action: str, result: str,
              user_id: str = None, severity: str = "INFO",
              ip_address: str = None, user_agent: str = None,
              resource: str = None, metadata: dict = None):
    # Append-Only — لا يوجد update هنا أبداً
    log = AuditLog(
        user_id   = user_id,
        action    = action,
        resource  = resource,
        result    = AuditResult(result),
        severity  = AuditSeverity(severity),
        ip_address= ip_address,
        user_agent= user_agent,
        extra_data  = metadata,
    )
    db.add(log)
    db.commit()


def log_security(db: DBSession, action: str, ip: str, metadata: dict = None):
    log_audit(db, action=action, result="FAILURE",
              severity="CRITICAL", ip_address=ip, metadata=metadata)
