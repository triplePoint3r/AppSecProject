# app/middleware/auth_middleware.py
# ══════════════════════════════════════════════
# Middleware — مثل auth.middleware.js
# FastAPI يستخدم Dependency Injection بدل middleware
# يعني: كل route تقول "أحتاج مستخدم مسجّل" فتستدعي get_current_user
# ══════════════════════════════════════════════
from fastapi            import Depends, HTTPException, status
from fastapi.security   import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm     import Session
from app.config.database import get_db
from app.services.auth_service import verify_token, get_me
from app.models.user    import User, Role

# يقرأ الـ Token من Header: Authorization: Bearer <token>
bearer_scheme = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    مثل authMiddleware في JS
    يتحقق من JWT وير جع المستخدم
    """
    token = credentials.credentials
    try:
        payload = verify_token(db, token)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
        )

    user = db.query(User).filter(User.id == payload["sub"]).first()

    if not user or not user.is_active:
        raise HTTPException(status_code=403, detail="الحساب معطّل")

    from datetime import datetime
    if user.locked_until and user.locked_until > datetime.utcnow():
        raise HTTPException(status_code=423, detail="الحساب مقفل مؤقتاً")

    return user


def require_role(*roles: Role):
    """
    مثل authorize('MANAGER') في JS
    تُستخدم هكذا: Depends(require_role(Role.MANAGER))
    """
    def checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="ليس لديك صلاحية لهذه العملية",
            )
        return current_user
    return checker


# اختصارات جاهزة للاستخدام في Routes
CustomerOnly = Depends(require_role(Role.CUSTOMER))
ManagerOnly  = Depends(require_role(Role.MANAGER))
AuditAccess  = Depends(require_role(Role.MANAGER, Role.AUDITOR))
AnyAuth      = Depends(get_current_user)
