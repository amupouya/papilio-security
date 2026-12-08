# Papilio Security documentation

Use Python 3.11 through 3.14. Choose the [passwords guide](passwords.md)
for sign-up, login, bcrypt migration, and asynchronous applications.
Use the [opaque tokens guide](tokens.md) for reset links and API keys.

## Signature verification

- [GitHub](signing.md) and [Standard Webhooks, including GitLab](std.md)
- [Stripe](stripe.md), [Slack](slack.md), and [Discord](discord.md)
- [HMAC and Ed25519 for application-defined messages](verify.md)

See the [contributor guide](../CONTRIBUTING.md) to verify the checkout and
build the distributions.

Use the [Dishka guide](dishka.md) for the application-scoped password pool,
separate token purposes, and native signing factories.

## Encryption

- [Fernet encryption and key rotation](fernet.md)
- [AES-GCM and ChaCha20-Poly1305 with authenticated context](aead.md)
- [XChaCha20-Poly1305 with 24-byte random nonces](xchacha.md)
