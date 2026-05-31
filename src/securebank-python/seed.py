from app.config.database  import SessionLocal, engine, Base
from app.models           import *
from app.services.encryption import encrypt_balance
import bcrypt as _bcrypt_seed
import time, secrets

Base.metadata.create_all(bind=engine)
db  = SessionLocal()
class _Pwd:
    def hash(self, pw): return _bcrypt_seed.hashpw(pw[:72].encode(), _bcrypt_seed.gensalt(12)).decode()
pwd = _Pwd()

def make_user(email, name, role, password):
    u = db.query(User).filter(User.email == email).first()
    if not u:
        u = User(email=email, full_name=name, role=role,
                 password_hash=pwd.hash(password))
        db.add(u)
        db.flush()
    return u

def make_account(user_id, acc_num, acc_type, balance):
    a = db.query(Account).filter(Account.account_number == acc_num).first()
    if not a:
        enc, iv = encrypt_balance(balance)
        a = Account(user_id=user_id, account_number=acc_num,
                    type=acc_type, balance_encrypted=enc, balance_iv=iv)
        db.add(a)
    return a


customer = make_user("customer@test.com", "أحمد محمد العلي",  "CUSTOMER", "Test@1234")
manager  = make_user("manager@test.com",  "محمد علي الأحمد",  "MANAGER",  "Manager@1234")
auditor  = make_user("auditor@test.com",  "سارة أحمد الزهراني","AUDITOR", "Auditor@1234")
user2    = make_user("khaled@test.com",   "خالد عبدالله العمري","CUSTOMER","User2@1234")
db.flush()


make_account(customer.id, "SA0000001234", "CHECKING", 12450.00)
make_account(customer.id, "SA0000007293", "SAVINGS",   8200.00)
make_account(user2.id,    "SA0000009382", "CHECKING",  5000.00)


db.add(AuditLog(action="LOGIN_SUCCESS", result="SUCCESS", severity="INFO",
                user_id=customer.id, ip_address="192.168.1.1"))
db.add(AuditLog(action="BRUTE_FORCE",  result="FAILURE", severity="CRITICAL",
                ip_address="185.220.101.34", metadata={"attempts": 5}))

db.commit()
db.close()

print("✅ تمت إضافة البيانات التجريبية")
print("   customer@test.com  /  Test@1234")
print("   manager@test.com   /  Manager@1234")
print("   auditor@test.com   /  Auditor@1234")
