import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText
from app.config.settings  import settings


def _send(to: str, subject: str, html: str):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = f"SecureBank <{settings.SMTP_USER}>"
    msg["To"]      = to
    msg.attach(MIMEText(html, "html", "utf-8"))
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
        server.starttls()
        server.login(settings.SMTP_USER, settings.SMTP_PASS)
        server.sendmail(settings.SMTP_USER, to, msg.as_string())


def send_otp(to: str, otp: str):
    # ══ DEV MODE — يطبع في Terminal بدل إرسال بريد ══
    if settings.DEBUG:
        print("\n" + "="*45)
        print(f"  📧  OTP → {to}")
        print(f"  🔑  الرمز: {otp}")
        print("="*45 + "\n")
        return

    html = f"""
    <div style="font-family:sans-serif;max-width:400px;margin:0 auto;direction:rtl">
        <h2 style="color:#c9a84c">SecureBank</h2>
        <p>رمز التحقق الخاص بك:</p>
        <div style="font-size:32px;font-weight:bold;letter-spacing:8px;
                    color:#0d1117;background:#f5f5f5;padding:16px;
                    text-align:center;border-radius:8px">{otp}</div>
        <p style="color:#666;font-size:12px">صالح لـ 15 دقيقة. لا تشاركه مع أحد.</p>
    </div>"""
    _send(to, "رمز التحقق — SecureBank", html)


def send_login_alert(to: str, ip: str, user_agent: str):
    if settings.DEBUG:
        print(f"  🔔  تنبيه دخول → {to} | IP: {ip}")
        return

    from datetime import datetime
    html = f"""
    <div style="font-family:sans-serif;direction:rtl">
        <h2 style="color:#e05252">تنبيه أمني</h2>
        <p>تم تسجيل الدخول لحسابك:</p>
        <ul>
            <li>IP: {ip}</li>
            <li>الجهاز: {user_agent}</li>
            <li>الوقت: {datetime.now().strftime('%Y-%m-%d %H:%M')}</li>
        </ul>
    </div>"""
    _send(to, "تنبيه: تسجيل دخول — SecureBank", html)
