from fastapi        import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.config.database            import get_db
from app.middleware.auth_middleware import AnyAuth
from app.models.user    import User
from app.models.account import Account, Beneficiary
from app.services.encryption        import decrypt_balance
from app.validators.schemas         import AddBeneficiaryRequest
import app.services.transaction_service as tx_svc

router = APIRouter(prefix="/api/accounts", tags=["accounts"])


@router.get("")
def get_accounts(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    accounts = db.query(Account).filter(Account.user_id == current_user.id).all()
    return {"accounts": [
        {
            "id"            : a.id,
            "accountNumber" : a.account_number,
            "type"          : a.type.value,
            "status"        : a.status.value,
            "currency"      : a.currency,
            "dailyLimit"    : float(a.daily_limit),
            "usedToday"     : float(a.used_today),
            "remainingLimit": float(a.daily_limit) - float(a.used_today),
            "balance"       : decrypt_balance(a.balance_encrypted, a.balance_iv),
        } for a in accounts
    ]}


@router.get("/stats")
def get_stats(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    from sqlalchemy import or_
    from app.models.transaction import Transaction, TransactionStatus
    from app.services.encryption import decrypt_data
    from app.models.user import MfaConfig
    from datetime import datetime

    accounts    = db.query(Account).filter(Account.user_id == current_user.id).all()
    account_ids = [a.id for a in accounts]
    month_start = datetime.utcnow().replace(day=1, hour=0, minute=0, second=0)

    incoming = db.query(Transaction).filter(
        Transaction.to_account_id.in_(account_ids),
        Transaction.status    == TransactionStatus.COMPLETED,
        Transaction.created_at >= month_start,
    ).all()

    outgoing = db.query(Transaction).filter(
        Transaction.from_account_id.in_(account_ids),
        Transaction.status    == TransactionStatus.COMPLETED,
        Transaction.created_at >= month_start,
    ).all()

    tx_count  = db.query(Transaction).filter(
        or_(Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)),
        Transaction.created_at >= month_start,
    ).count()

    mfa_config = db.query(MfaConfig).filter(MfaConfig.user_id == current_user.id).first()

    total_in  = sum(float(decrypt_data(t.amount_encrypted, t.amount_iv)) for t in incoming)
    total_out = sum(float(decrypt_data(t.amount_encrypted, t.amount_iv)) for t in outgoing)

    return {
        "totalIn"         : total_in,
        "totalOut"        : total_out,
        "transactionCount": tx_count,
        "securityScore"   : 100 if mfa_config and mfa_config.is_enabled else 70,
    }


@router.get("/lookup")
def lookup(number: str, current_user: User = AnyAuth, db: Session = Depends(get_db)):
    try:
        result = tx_svc.lookup_account(db, number)
        return {"fullName": result["full_name"], "accountNumber": result["account_number"]}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/beneficiaries")
def get_beneficiaries(current_user: User = AnyAuth, db: Session = Depends(get_db)):
    items = db.query(Beneficiary).filter(Beneficiary.user_id == current_user.id).all()
    return {"beneficiaries": [{"name": b.name, "accountNumber": b.account_number} for b in items]}


@router.post("/beneficiaries")
def add_beneficiary(data: AddBeneficiaryRequest,
                    current_user: User = AnyAuth,
                    db: Session = Depends(get_db)):
    existing = db.query(Beneficiary).filter(
        Beneficiary.user_id        == current_user.id,
        Beneficiary.account_number == data.account_number,
    ).first()
    if existing:
        existing.name = data.name
    else:
        db.add(Beneficiary(user_id=current_user.id,
                           name=data.name,
                           account_number=data.account_number))
    db.commit()
    return {"message": "تمت الإضافة"}
