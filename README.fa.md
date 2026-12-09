<div align="center" dir="rtl">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/amupouya/papilio-security/main/assets/logo-dark.webp">
    <img src="https://raw.githubusercontent.com/amupouya/papilio-security/main/assets/logo-light.webp" width="540" alt="Papilio Security">
  </picture>
  <h1>Papilio Security</h1>
  <p>هش گذرواژه، توکن، امضا و رمزنگاری تایپ‌دار برای برنامه‌های ماژولار پایتون</p>
  <p>
    <a href="https://github.com/amupouya/papilio-security/blob/main/CHANGELOG.md"><img alt="نسخهٔ مخزن 0.1.0" src="https://img.shields.io/badge/version-0.1.0-4155DD"></a>
    <a href="https://pypi.org/project/papilio-security/"><img alt="نسخهٔ منتشرشده در PyPI" src="https://img.shields.io/pypi/v/papilio-security?color=4155DD"></a>
    <a href="https://github.com/amupouya/papilio-security/actions/workflows/ci.yml"><img alt="وضعیت CI روی main" src="https://github.com/amupouya/papilio-security/actions/workflows/ci.yml/badge.svg?branch=main&amp;event=push"></a>
    <a href="https://t.me/papilio_framework"><img alt="کانال تلگرام Papilio" src="https://img.shields.io/badge/Telegram-Papilio-26A5E4?logo=telegram&amp;logoColor=white"></a>
    <a href="https://pypi.org/project/papilio-security/"><img alt="پایتون 3.11–3.14" src="https://img.shields.io/badge/Python-3.11%E2%80%933.14-3776AB?logo=python&amp;logoColor=white"></a>
    <a href="https://github.com/amupouya/papilio-security/blob/main/LICENSE"><img alt="مجوز MIT" src="https://img.shields.io/badge/license-MIT-7C3AED"></a>
  </p>
  <p>
    <a href="https://github.com/amupouya/papilio-security/blob/main/docs/README.md">مستندات</a> ·
    <a href="https://github.com/amupouya/papilio-security/releases">انتشارها</a> ·
    <a href="https://github.com/amupouya/papilio-security/blob/main/CHANGELOG.md">تغییرات</a> ·
    <a href="https://github.com/amupouya/papilio-security/blob/main/README.md">English</a>
  </p>
</div>

<div dir="rtl">

Papilio Security کتابخانه‌ای مستقل در مجموعهٔ Papilio است. افزونهٔ رمز عبور
برای هش‌های جدید از Argon2id استفاده می‌کند و بعد از ورود موفق، در صورت
نیاز هش جایگزین را به برنامه برمی‌گرداند. بستهٔ پایه
[توکن‌های تصادفی](https://github.com/amupouya/papilio-security/blob/main/docs/tokens.md) برای لینک‌های یک‌بارمصرف و کلیدهای API
قابل لغو و [کدهای بازیابی](https://github.com/amupouya/papilio-security/blob/main/docs/mfa.md) را فراهم می‌کند.
افزونه‌ها برای اعتبارسنجی [JWT و کلیدهای چرخشی JWKS](https://github.com/amupouya/papilio-security/blob/main/docs/jwt.md)
و پشتیبانی از [برنامه‌های TOTP](https://github.com/amupouya/papilio-security/blob/main/docs/mfa.md#set-up-totp) جداگانه نصب می‌شوند.
بستهٔ پایه امضای وب‌هوک‌های [GitHub](https://github.com/amupouya/papilio-security/blob/main/docs/signing.md)
و [Standard Webhooks از جمله GitLab](https://github.com/amupouya/papilio-security/blob/main/docs/std.md) را هم بررسی می‌کند.
افزونه‌های [Stripe](https://github.com/amupouya/papilio-security/blob/main/docs/stripe.md)، [Slack](https://github.com/amupouya/papilio-security/blob/main/docs/slack.md) و
[Discord](https://github.com/amupouya/papilio-security/blob/main/docs/discord.md) هم جدا نصب می‌شوند. برای پیام‌های برنامه از
[HMAC یا Ed25519](https://github.com/amupouya/papilio-security/blob/main/docs/verify.md) استفاده کنید. افزونهٔ [Fernet](https://github.com/amupouya/papilio-security/blob/main/docs/fernet.md)
برای رمزنگاری داده‌های ذخیره‌شده و چرخش کلید در دسترس است. از
[AES-GCM، AES-GCM-SIV یا ChaCha20-Poly1305](https://github.com/amupouya/papilio-security/blob/main/docs/aead.md) می‌توانید برای احراز اصالت
زمینهٔ رکورد هم استفاده کنید.
[XChaCha20-Poly1305](https://github.com/amupouya/papilio-security/blob/main/docs/xchacha.md) با nonce تصادفی ۲۴ بایتی، جداگانه نصب می‌شود.
[راهنمای رمزنگاری](https://github.com/amupouya/papilio-security/blob/main/docs/README.md#encryption) رمزنگاری جریانی، کلید عمومی، JWE فشرده و کلیدهای مدیریت‌شده با AWS KMS و Vault Transit را هم پوشش می‌دهد.

## آزمایش رمز عبور

با پایتون ۳٫۱۱ تا ۳٫۱۴ افزونه را از PyPI نصب کنید.

```bash
python -m pip install 'papilio-security[passwords]'
```

نمونه را با نام `example.py` ذخیره و با `python example.py` اجرا کنید.

```python
from papilio_security.pwd import Passwords

passwords = Passwords()
password = "a local demo password"
stored_hash = passwords.hash(password)
print(passwords.verify_and_update(password, stored_hash))
```

خروجی `(True, None)` است. در [راهنمای رمز عبور](https://github.com/amupouya/papilio-security/blob/main/docs/passwords.md) مسیر
مهاجرت از bcrypt و استفاده از workerهای محدود در برنامهٔ async آمده‌اند.

## مجموعهٔ Papilio

| پروژه | کاربرد |
| --- | --- |
| [Papilio API](https://github.com/amupouya/papilio-api/blob/main/README.fa.md) | کنترلرهای تایپ‌دار HTTP، اعتبارسنجی ورودی و پاسخ‌ها |
| [Papilio DB](https://github.com/amupouya/papilio-db/blob/main/README.fa.md) | دیتابیس رابطه‌ای، repository و مدیریت سشن |
| [Papilio Search](https://github.com/amupouya/papilio-search/blob/main/README.fa.md) | جست‌وجوی async و تایپ‌دار با Elasticsearch و Typesense |
| [Papilio Tasks](https://github.com/amupouya/papilio-tasks/blob/main/README.fa.md) | تسک‌های پس‌زمینه، زمان‌بندی و رویدادها |
| [Papilio Tools](https://github.com/amupouya/papilio-tools/blob/main/README.fa.md) | خواندن و نوشتن فایل، تنظیمات، بومی‌سازی و کش |

[اطلاعیهٔ نسخه‌ها در تلگرام](https://t.me/papilio_framework)

## مجوز

Papilio Security از [مجوز MIT](https://github.com/amupouya/papilio-security/blob/main/LICENSE) استفاده می‌کند.

</div>
