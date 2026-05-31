# app/services/encryption.py
# ══════════════════════════════════════════════
# تشفير AES-256-CBC — مثل encryption.service.js
# ══════════════════════════════════════════════
import os
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from app.config.settings import settings


# تحويل الـ KEY من hex إلى bytes — مرة واحدة عند التشغيل
KEY = bytes.fromhex(settings.AES_KEY)  # 32 bytes = 256 bit


def encrypt_data(plain_text: str) -> tuple[str, str]:
    """
    تشفير أي نص بـ AES-256-CBC
    يرجع: (encrypted_hex, iv_hex)
    """
    iv      = os.urandom(16)                  # IV عشوائي لكل عملية
    cipher  = Cipher(
        algorithms.AES(KEY),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()

    # Padding — AES يحتاج مضاعفات 16
    data    = plain_text.encode("utf-8")
    padding = 16 - (len(data) % 16)
    data   += bytes([padding] * padding)

    encrypted = encryptor.update(data) + encryptor.finalize()

    return encrypted.hex(), iv.hex()


def decrypt_data(encrypted_hex: str, iv_hex: str) -> str:
    """
    فك تشفير AES-256-CBC
    """
    iv        = bytes.fromhex(iv_hex)
    encrypted = bytes.fromhex(encrypted_hex)

    cipher    = Cipher(
        algorithms.AES(KEY),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    data      = decryptor.update(encrypted) + decryptor.finalize()

    # إزالة الـ Padding
    padding = data[-1]
    return data[:-padding].decode("utf-8")


def encrypt_balance(amount: float) -> tuple[str, str]:
    """تشفير الرصيد"""
    return encrypt_data(str(amount))


def decrypt_balance(encrypted_hex: str, iv_hex: str) -> float:
    """فك تشفير الرصيد"""
    return float(decrypt_data(encrypted_hex, iv_hex))


def hash_sha256(value: str) -> str:
    """
    SHA-256 للـ Tokens والـ OTP
    لا يمكن عكسه — للمقارنة فقط
    """
    return hashlib.sha256(value.encode()).hexdigest()


def integrity_hash(from_id: str, to_id: str, amount: float, reference: str) -> str:
    """
    Hash للتحقق من سلامة المعاملة
    إذا تغيّر أي حقل → Hash مختلف → تلاعب مكتشف
    """
    data = f"{from_id}{to_id}{amount}{reference}"
    return hashlib.sha256(data.encode()).hexdigest()
