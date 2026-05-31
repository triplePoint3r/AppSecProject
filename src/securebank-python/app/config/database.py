# app/config/database.py
# ══════════════════════════════════════════════
# اتصال قاعدة البيانات بـ SQLAlchemy
# مثل prisma/client في JS
# ══════════════════════════════════════════════
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.config.settings import settings


# إنشاء الاتصال بقاعدة البيانات
engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,   # التحقق من الاتصال قبل كل عملية
    pool_size=10,         # عدد الاتصالات المتزامنة
    echo=settings.DEBUG,  # طباعة SQL في وضع التطوير
)

# مصنع الجلسات — مثل prisma.$transaction
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

# الفئة الأساسية لكل الجداول
class Base(DeclarativeBase):
    pass


# دالة مساعدة — تُستخدم في كل route
# تفتح جلسة وتغلقها تلقائياً
def get_db():
    db = SessionLocal()
    try:
        yield db        # أعطِ الجلسة للـ route
    finally:
        db.close()      # أغلقها دائماً حتى لو حدث خطأ
