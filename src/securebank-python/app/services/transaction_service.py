# app/services/transaction_service.py
import secrets
import time
from datetime        import datetime, date
from sqlalchemy.orm  import Session as DBSession
from app.models.account     import Account
from app.models.user        import User
from app.models.transaction import Transaction, TransactionType, TransactionStatus
from app.services.encryption    import encrypt_data, decrypt_balance, encrypt_balance, integrity_hash
from app.services.mfa_service   import verify_token as verify_mfa_token
from app.services.audit_service import log_audit
from app.config.settings        import settings


def transfer(db: DBSession, from_account_id: str, to_account_number: str,
             amount: float, user_id: str, ip: str,
             note: str = None, mfa_token: str = None) -> dict:

    # 1. MFA للمبالغ الكبيرة (حسب الإعداد)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise ValueError("المستخدم غير موجود")

    require_mfa = bool(user.mfa_transfers) and amount > settings.MFA_AMOUNT_THRESHOLD
    if require_mfa:
        if not mfa_token:
            raise ValueError(f"المبالغ فوق ${settings.MFA_AMOUNT_THRESHOLD} تتطلب رمز MFA")
        if not verify_mfa_token(db, user_id, mfa_token):
            raise PermissionError("رمز MFA غير صحيح")

    # 2. إيجاد الحسابات
    from_account = db.query(Account).filter(
        Account.id      == from_account_id,
        Account.user_id == user_id,
    ).first()

    to_account = db.query(Account).filter(
        Account.account_number == to_account_number
    ).first()

    if not from_account:
        raise ValueError("الحساب المُرسِل غير موجود أو لا تملكه")
    if not to_account:
        raise ValueError("حساب المستفيد غير موجود")
    if from_account.id == to_account.id:
        raise ValueError("لا يمكن التحويل لنفس الحساب")
    if from_account.status.value != "ACTIVE":
        raise ValueError("الحساب المُرسِل مجمّد")
    if to_account.status.value != "ACTIVE":
        raise ValueError("الحساب المستهدف مجمّد")

    # 3. التحقق من الرصيد
    balance = decrypt_balance(from_account.balance_encrypted, from_account.balance_iv)
    if balance < amount:
        raise ValueError("رصيد غير كافٍ")

    # 4. التحقق من الحد اليومي
    today = date.today()
    if from_account.limit_reset_at and from_account.limit_reset_at.date() < today:
        from_account.used_today = 0  # إعادة ضبط يومية

    used_today = float(from_account.used_today)
    if used_today + amount > float(from_account.daily_limit):
        raise ValueError(f"تجاوزت الحد اليومي (${from_account.daily_limit})")

    # 5. تحديث الأرصدة
    new_from_balance = balance - amount
    new_to_balance   = decrypt_balance(to_account.balance_encrypted, to_account.balance_iv) + amount

    from_enc, from_iv = encrypt_balance(new_from_balance)
    to_enc,   to_iv   = encrypt_balance(new_to_balance)

    from_account.balance_encrypted = from_enc
    from_account.balance_iv        = from_iv
    from_account.used_today        = used_today + amount
    from_account.limit_reset_at    = datetime.utcnow()

    to_account.balance_encrypted = to_enc
    to_account.balance_iv        = to_iv

    # 6. حفظ المعاملة مشفّرة
    reference    = f"TXN-{int(time.time())}-{secrets.token_hex(4).upper()}"
    amt_enc, amt_iv = encrypt_data(str(amount))
    int_hash     = integrity_hash(from_account_id, to_account.id, amount, reference)

    tx = Transaction(
        from_account_id  = from_account_id,
        to_account_id    = to_account.id,
        type             = TransactionType.TRANSFER_OUT,
        status           = TransactionStatus.COMPLETED,
        amount_encrypted = amt_enc,
        amount_iv        = amt_iv,
        reference        = reference,
        note_sanitized   = (note or "")[:100],
        integrity_hash   = int_hash,
        mfa_verified     = bool(require_mfa),
        ip_address       = ip,
        processed_at     = datetime.utcnow(),
    )
    db.add(tx)
    db.commit()

    log_audit(db, user_id=user_id, action="TRANSFER",
              result="SUCCESS", severity="INFO", ip_address=ip,
              metadata={"amount": amount, "reference": reference})

    return {"success": True, "reference": reference}


def deposit(db: DBSession, to_account_id: str, amount: float, user_id: str, ip: str) -> dict:
    account = db.query(Account).filter(
        Account.id      == to_account_id,
        Account.user_id == user_id,
    ).first()
    if not account:
        raise ValueError("Ø§Ù„Ø­Ø³Ø§Ø¨ ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯")

    new_balance    = decrypt_balance(account.balance_encrypted, account.balance_iv) + amount
    enc, iv        = encrypt_balance(new_balance)
    account.balance_encrypted = enc
    account.balance_iv        = iv

    reference  = f"DEP-{int(time.time())}-{secrets.token_hex(4).upper()}"
    amt_enc, amt_iv = encrypt_data(str(amount))
    int_hash   = integrity_hash("", to_account_id, amount, reference)

    tx = Transaction(
        to_account_id    = to_account_id,
        type             = TransactionType.DEPOSIT,
        status           = TransactionStatus.COMPLETED,
        amount_encrypted = amt_enc,
        amount_iv        = amt_iv,
        reference        = reference,
        integrity_hash   = int_hash,
        ip_address       = ip,
        processed_at     = datetime.utcnow(),
    )
    db.add(tx)
    db.commit()
    return {"success": True, "reference": reference}


def get_transactions(db: DBSession, user_id: str,
                     tx_from: str = None, tx_to: str = None,
                     tx_type: str = None, tx_status: str = None,
                     limit: int = 20, offset: int = 0) -> dict:

    # Ø¬Ù„Ø¨ Ø­Ø³Ø§Ø¨Ø§Øª Ø§Ù„Ù…Ø³ØªØ®Ø¯Ù…
    accounts    = db.query(Account).filter(Account.user_id == user_id).all()
    account_ids = [a.id for a in accounts]

    # Ø¨Ù†Ø§Ø¡ Ø§Ù„ÙÙ„ØªØ±
    from sqlalchemy import or_
    query = db.query(Transaction).filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids),
        )
    )

    if tx_type:   query = query.filter(Transaction.type   == tx_type)
    if tx_status: query = query.filter(Transaction.status == tx_status)
    if tx_from:   query = query.filter(Transaction.created_at >= datetime.fromisoformat(tx_from))
    if tx_to:     query = query.filter(Transaction.created_at <= datetime.fromisoformat(tx_to))

    total = query.count()
    txs   = query.order_by(Transaction.created_at.desc()).offset(offset).limit(limit).all()

    from app.services.encryption import decrypt_data
    result = []
    for tx in txs:
        amount = float(decrypt_data(tx.amount_encrypted, tx.amount_iv))
        is_in  = tx.to_account_id in account_ids and tx.type.value in ("TRANSFER_IN", "DEPOSIT")
        account_number = (
            tx.from_account.account_number if is_in and tx.from_account else
            tx.to_account.account_number   if (not is_in) and tx.to_account else
            tx.to_account.account_number   if tx.to_account else
            tx.from_account.account_number if tx.from_account else None
        )

        result.append({
            "id"             : tx.id,
            "reference"      : tx.reference,
            "type"           : tx.type.value,
            "status"         : tx.status.value,
            "amount"         : amount,
            "mfaVerified"    : tx.mfa_verified,
            "createdAt"      : tx.created_at.isoformat(),
            "accountNumber"  : account_number,
            "counterpartName": (
                tx.to_account.user.full_name   if tx.to_account   and not is_in else
                tx.from_account.user.full_name if tx.from_account and is_in     else None
            ),
        })

    return {"transactions": result, "total": total}


def lookup_account(db: DBSession, account_number: str) -> dict:
    account = db.query(Account).filter(
        Account.account_number == account_number,
        Account.status         == "ACTIVE",
    ).first()
    if not account:
        raise ValueError("Ø§Ù„Ø­Ø³Ø§Ø¨ ØºÙŠØ± Ù…ÙˆØ¬ÙˆØ¯ Ø£Ùˆ ØºÙŠØ± Ù†Ø´Ø·")
    return {"full_name": account.user.full_name, "account_number": account_number}





