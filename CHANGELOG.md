# Changelog

## 0.1.0

The first public release of **Papilio Security**, typed security tools for
modular Python applications on Python 3.11–3.14.

### Passwords and account credentials

- Hash new passwords with native Argon2id. Verify and upgrade bcrypt,
  Django or Werkzeug scrypt and PBKDF2, or a caller-selected pwdlib format.
- Use bounded worker pools from asyncio and optional Dishka providers.
- Issue purpose-bound opaque tokens for API keys, one-time links, and
  refresh credentials, with optional HMAC key rotation.
- Verify JWTs against an explicit profile with a fixed key or cached JWKS.
- Enroll TOTP authenticators and issue one-time recovery codes with either
  keyed HMAC verification or salted Argon2id.

### Signatures and encryption

- Verify GitHub, GitLab, Standard Webhooks, Stripe, Slack and Discord
  signatures. HMAC and Ed25519 also support application-defined formats.
- Use Fernet, AES-GCM, AES-GCM-SIV, AES-SIV, ChaCha20-Poly1305,
  XChaCha20-Poly1305, Secretstream, HPKE, compact JWE, or AES key wrap.
  AES-256-IGE is available for legacy interoperability.
- Use native AWS KMS envelope encryption or Vault Transit and rewrap.

### Verification

- The base wheel has no runtime dependencies. Install optional features
  individually.
- See the [ASVS evidence map](https://github.com/amupouya/papilio-security/blob/main/docs/asvs.md)
  for selected OWASP controls, integration tests, and responsibilities
  that stay with the application.

```bash
python -m pip install papilio-security
```
