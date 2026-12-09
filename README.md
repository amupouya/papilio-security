<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/amupouya/papilio-security/main/assets/logo-dark.webp">
    <img src="https://raw.githubusercontent.com/amupouya/papilio-security/main/assets/logo-light.webp" width="540" alt="Papilio Security">
  </picture>
  <h1>Papilio Security</h1>
  <p>Typed password hashing, tokens, signatures, and cryptography for modular Python applications.</p>
  <p>
    <a href="https://github.com/amupouya/papilio-security/blob/main/CHANGELOG.md"><img alt="Repository version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-4155DD"></a>
    <a href="https://pypi.org/project/papilio-security/"><img alt="Published version on PyPI" src="https://img.shields.io/pypi/v/papilio-security?color=4155DD"></a>
    <a href="https://github.com/amupouya/papilio-security/actions/workflows/ci.yml"><img alt="CI status on main" src="https://github.com/amupouya/papilio-security/actions/workflows/ci.yml/badge.svg?branch=main&amp;event=push"></a>
    <a href="https://t.me/papilio_framework"><img alt="Papilio Telegram channel" src="https://img.shields.io/badge/Telegram-Papilio-26A5E4?logo=telegram&amp;logoColor=white"></a>
    <a href="https://pypi.org/project/papilio-security/"><img alt="Python 3.11–3.14" src="https://img.shields.io/badge/Python-3.11%E2%80%933.14-3776AB?logo=python&amp;logoColor=white"></a>
    <a href="https://github.com/amupouya/papilio-security/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-7C3AED"></a>
  </p>
  <p>
    <a href="https://github.com/amupouya/papilio-security/blob/main/docs/README.md">Documentation</a> ·
    <a href="https://github.com/amupouya/papilio-security/releases">Releases</a> ·
    <a href="https://github.com/amupouya/papilio-security/blob/main/CHANGELOG.md">Changelog</a> ·
    <a href="https://github.com/amupouya/papilio-security/blob/main/README.fa.md">فارسی</a>
  </p>
</div>

Papilio Security is a standalone Python library in the Papilio ecosystem.
The passwords extra hashes new credentials with Argon2id and returns a
replacement for an older supported hash after a successful sign-in.
The base package issues [opaque tokens](https://github.com/amupouya/papilio-security/blob/main/docs/tokens.md) for one-time links
and revocable API keys. It also provides [recovery codes](https://github.com/amupouya/papilio-security/blob/main/docs/mfa.md).
Optional extras verify [JWTs and rotating JWKS](https://github.com/amupouya/papilio-security/blob/main/docs/jwt.md) and support
[TOTP authenticators](https://github.com/amupouya/papilio-security/blob/main/docs/mfa.md#set-up-totp). The base package verifies signatures for
[GitHub](https://github.com/amupouya/papilio-security/blob/main/docs/signing.md) and [Standard Webhooks including GitLab](https://github.com/amupouya/papilio-security/blob/main/docs/std.md).
Optional adapters verify [Stripe](https://github.com/amupouya/papilio-security/blob/main/docs/stripe.md), [Slack](https://github.com/amupouya/papilio-security/blob/main/docs/slack.md),
and [Discord](https://github.com/amupouya/papilio-security/blob/main/docs/discord.md) requests. Use [HMAC or Ed25519](https://github.com/amupouya/papilio-security/blob/main/docs/verify.md)
for application-defined messages. The optional [Fernet adapter](https://github.com/amupouya/papilio-security/blob/main/docs/fernet.md)
protects stored values with native-format key rotation. Use
[AES-GCM, AES-GCM-SIV, or ChaCha20-Poly1305](https://github.com/amupouya/papilio-security/blob/main/docs/aead.md) to authenticate record context.
[XChaCha20-Poly1305](https://github.com/amupouya/papilio-security/blob/main/docs/xchacha.md) is available separately for callers
who want 24-byte random nonces. The [encryption guide](https://github.com/amupouya/papilio-security/blob/main/docs/README.md#encryption)
also covers streams, public-key encryption, compact JWE, and managed keys
with AWS KMS and Vault Transit.

## Try passwords

Use Python 3.11–3.14 and install the extra from PyPI.

```bash
python -m pip install 'papilio-security[passwords]'
```

Save this as `example.py` and run `python example.py`.

```python
from papilio_security.pwd import Passwords

passwords = Passwords()
password = "a local demo password"
stored_hash = passwords.hash(password)
print(passwords.verify_and_update(password, stored_hash))
```

The example prints `(True, None)`. Follow the [passwords guide](https://github.com/amupouya/papilio-security/blob/main/docs/passwords.md)
to enable bcrypt migration or use bounded workers from an async app.

## Papilio ecosystem

| Project | Use it for |
| --- | --- |
| [Papilio API](https://github.com/amupouya/papilio-api) | Typed HTTP controllers, request validation, and responses. |
| [Papilio DB](https://github.com/amupouya/papilio-db) | Relational databases, repositories, and scoped sessions. |
| [Papilio Search](https://github.com/amupouya/papilio-search) | Typed async search with Elasticsearch and Typesense. |
| [Papilio Tasks](https://github.com/amupouya/papilio-tasks) | Background jobs, scheduled work, and events. |
| [Papilio Tools](https://github.com/amupouya/papilio-tools) | File I/O, settings, localization, and caching. |

[Release announcements on Telegram](https://t.me/papilio_framework)

## License

Papilio Security is released under the [MIT license](https://github.com/amupouya/papilio-security/blob/main/LICENSE).
