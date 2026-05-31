# app/models/__init__.py
# يربط كل الجداول في مكان واحد
from app.models.user       import User, MfaConfig, PasswordReset
from app.models.account    import Account, Beneficiary
from app.models.transaction import Transaction
from app.models.session    import Session, TokenBlacklist
from app.models.audit      import AuditLog
