# Papilio Security documentation

Use Python 3.11 through 3.14. Choose the [passwords guide](passwords.md)
for sign-up, login, bcrypt migration, and asynchronous applications.
Use the [opaque tokens guide](tokens.md) for reset links and API keys.
See [token lifecycles](token-flows.md) for invitations, email verification,
and refresh rotation with application-owned storage.
Use [JWT and JWKS](jwt.md) to verify signed claims from a trusted issuer.
Use [authenticator and recovery codes](mfa.md) for TOTP and single-use recovery.
See the [ASVS evidence map](asvs.md) for tested controls and application boundaries.

## Signature verification

- [GitHub](signing.md) and [Standard Webhooks, including GitLab](std.md)
- [Stripe](stripe.md), [Slack](slack.md), and [Discord](discord.md)
- [HMAC and Ed25519 for application-defined messages](verify.md)

See the [contributor guide](../CONTRIBUTING.md) to verify the checkout and
build the distributions.

Use the [Dishka guide](dishka.md) for the application-scoped password pool,
separate token purposes, and native signing factories.

## Encryption

Choose by the data format you need to read and write.

| What you need | Guide | Install extra |
| --- | --- | --- |
| Store small secrets and read them across key rotation | [Fernet](fernet.md) | `fernet` |
| Bind an encrypted record to its tenant or other external context | [AES-GCM, AES-GCM-SIV, and ChaCha20-Poly1305](aead.md) | `aead` |
| Encrypt independent records with 24-byte random nonces | [XChaCha20-Poly1305](xchacha.md) | `xchacha` |
| Read or write RFC 5297 ciphertext with ordered authenticated context | [AES-SIV](siv.md) | `siv` |
| Process a large file in authenticated, ordered chunks | [Secretstream](stream.md) | `secretstream` |
| Encrypt a message using only the recipient's public key | [HPKE](hpke.md) | `hpke` |
| Exchange a standard encrypted string with another service | [Compact JWE](jwe.md) | `jwe` |
| Protect raw key material without a JWE or KMS service | [AES key wrapping](wrap.md) | `wrap` |
| Keep the wrapping key in AWS KMS and encrypt data locally | [AWS KMS](kms-aws.md) | `kms-aws` |
| Encrypt and rewrap data with a key managed by Vault | [Vault Transit](vault.md) | `kms-vault` |
| Read or write an existing raw AES-256-IGE format | [AES-256-IGE compatibility](ige.md) | `ige` |
