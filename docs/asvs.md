# ASVS verification evidence

This is a map of selected [OWASP ASVS 5.0.0 requirements](https://asvs.owasp.org/)
to library and example tests. It is not a compliance determination for
an application or deployment. ASVS assesses the application's behavior
and operating environment in addition to its dependencies.

| ASVS 5.0.0 requirement | Evidence in this checkout | Still owned by the application |
| --- | --- | --- |
| `v5.0.0-6.5.1`, `v5.0.0-7.4.1` | [Lifecycle tests](../tests/integration/tokens/test_lifecycle.py) exercise single-use reset and refresh-family revocation. [TOTP tests](../tests/integration/tokens/test_totp.py) verify the counter that an application can consume. | Record and consume MFA counters and recovery codes atomically. Revoke application sessions on logout or termination. |
| `v5.0.0-6.5.2`, `v5.0.0-6.5.3` | Opaque credentials and recovery codes use random secrets. [HMAC recovery codes](../tests/unit/tokens/test_recovery.py) now issue at least 112 bits. [Short recovery codes](../tests/integration/pwd/test_hashed_recovery.py) use native salted Argon2id. | Store the verifier instead of the code, keep keys separate, and retire older 80-bit HMAC records before claiming this control. |
| `v5.0.0-6.5.5`, `v5.0.0-6.5.8` | TOTP uses a server-side clock by default and has a 30-second period with no additional window. The tests verify expiry at a counter boundary. | Keep the verification clock trusted. Do not bind the optional test timestamp to request input. Policy determines the deployed period and tolerated skew. |
| `v5.0.0-8.2.1`–`v5.0.0-8.2.3` | The [Papilio API fixture](../tests/integration/asvs/test_http_security.py) exercises function-level denial, object ownership, and an allowlisted response. | Define and test the policies and output shapes for real routes, roles, and resources. |
| `v5.0.0-9.1.1`–`v5.0.0-9.1.3` | [JWT tests](../tests/integration/tokens/test_jwt.py) check trusted signing keys, algorithm profiles, and JWKS rotation using a loopback key service. | Choose issuers, trusted keys and endpoints, and a rotation policy. This is verifier evidence, not issuer evidence. |
| `v5.0.0-9.2.1`–`v5.0.0-9.2.3` | JWT tests exercise expiration, not-before, expected type and audience. The HTTP fixture confirms that a token for another service is rejected. | Set the allowed type and audience separately for each use. |
| `v5.0.0-11.3.3`, `v5.0.0-11.4.2` | [Crypto](../tests/integration/crypto) and [password](../tests/integration/pwd) tests exercise tamper rejection for authenticated encryption, native Argon2id and hash upgrades. Legacy AES-IGE does not provide authentication. | Choose algorithms, cost factors, key lifecycle and application storage for the deployment. |
| `v5.0.0-16.2.5` | Token and recovery tests check secret-free representations. The HTTP fixture checks that a rejected credential is not reflected in the response. | Verify real application, infrastructure, and audit-log redaction. |

With the contributor environment installed, run the disposable HTTP
fixture from the checkout.

```bash
.venv/bin/python -m pytest -q tests/integration/asvs
```

CI also runs the fixture against an installed wheel. It communicates with
an in-process ASGI app only. It does not check production configuration,
rate limits, cookies, TLS, or external services.

The [dependency audit](../CONTRIBUTING.md#audit-runtime-dependencies) checks
known advisories for the wheel's runtime resolution. Its results are
separate from the ASVS application-control evidence above.
