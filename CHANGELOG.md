# Changelog

## 0.1.0.dev0

- Document selected OWASP ASVS controls with installed-wheel tests for JWT
  authentication and resource access through Papilio API.
- Issue HMAC recovery codes with at least 112 bits by default, retain an
  explicit migration path, and offer salted Argon2id for shorter codes.

- Set up the typed package and installed-wheel verification for Python 3.11
  through 3.14.
- Add Argon2id password hashing, upgrade checks, and opt-in bcrypt migration.
  Add an async adapter for application-owned Papilio Tools worker pools.
- Read Django and Werkzeug scrypt and PBKDF2 hashes with independent extras,
  or pass native pwdlib readers. Successful logins can upgrade to Argon2id.
- Add purpose-bound opaque tokens and examples for single-use password resets
  and revocable API keys.
- Add GitHub and symmetric Standard Webhooks verification with the standard
  library. Use the latter with GitLab signing tokens and configure key overlap
  and the timestamp window at startup.
- Add a Stripe signing verifier backed by the official SDK as an optional extra.
- Add Slack and Discord verification with a configurable timestamp window,
  and standalone HMAC and Ed25519 verifiers for application-defined messages.
- Add an optional Dishka provider for an application-scoped password pool
  and composition examples for tokens and signing.
- Add optional Fernet encryption and key rotation without changing the native token format.
- Add optional native AES-GCM and ChaCha20-Poly1305 with associated data and
  separate nonce and ciphertext fields.
- Add an independent XChaCha20-Poly1305 extra backed by libsodium through
  PyNaCl, with 24-byte random nonces by default.
- Add native Secretstream encryption with ordered frames and authenticated
  end-of-stream validation.
- Add an optional HPKE Base-mode adapter for single-message public-key
  encryption, with a default suite and support for native custom suites.
- Add an optional Rust-backed AES-256-IGE adapter for existing protocols.
  Reject misaligned data instead of silently padding it.
- Add AES-GCM-SIV to the existing `aead` extra for resistance to accidental
  nonce reuse, with fresh random nonces by default.
- Add an optional compact JWE adapter with AES key wrapping and authenticated
  encryption using Authlib's JOSE RFC implementation.
- Add optional AWS KMS envelope encryption in the native AWS Encryption SDK
  format, with checked encryption context and read-only previous keys.
- Add standalone AES-KW and AES-KWP for wrapping raw key material.
- Add native RFC 5297 AES-SIV with ordered authenticated context.
- Add optional Vault Transit encryption, decryption, and rewrapping with
  the native ciphertext format and a caller-supplied hvac client.
- Verify signed JWTs against an explicit issuer, audience, and algorithm
  profile, with a fixed key or a cached JWKS endpoint.
- Issue optional HMAC-backed opaque tokens with caller-owned key rotation
  while preserving existing version-one tokens.
- Document invitations, email verification, and refresh rotation and replay.
- Add optional TOTP enrollment and counter matching, plus standalone
  recovery codes with keyed verifiers.
