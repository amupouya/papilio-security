# Verify JWTs and JWKS

Use the optional JWT adapter when your service receives signed JWTs from
a trusted issuer. Choose the issuer, audience, and allowed signing
algorithms in application configuration. Never select them from a token
the application has not verified.

Install the extra from the development checkout.

```bash
python -m pip install '.[jwt]'
```

## Fixed verification key

Save this as `example.py` and run `python example.py`. It prints
`account-42`. The demo creates a temporary issuer with the native PyJWT
encoder. A service that only verifies tokens does not need to import it.

```python
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import encode

from papilio_security.tokens.jwt import JwtVerifier

issuer = "https://issuer.example"
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

token = encode(
    {"iss": issuer, "aud": "billing", "sub": "account-42", "exp": expires_at},
    private_key,
    algorithm="RS256",
    headers={"typ": "at+jwt"},
)
verifier = JwtVerifier(
    public_key, issuer=issuer, audience="billing", algorithms=("RS256",), token_type="at+jwt"
)
claims = verifier.verify(token)
print(claims["sub"])
```

## Use a rotating JWKS endpoint

Create one verifier at startup with
`JwtVerifier.from_jwks(url, issuer=..., audience=..., algorithms=("RS256",))`.
Use an HTTPS URL from trusted configuration. The verifier never follows a
key URL from a token header. PyJWT caches the key set and refreshes it for
an unknown key ID after the configured cooldown. The constructor exposes
`timeout`, `cache_ttl`, and `refresh_cooldown` in seconds. You can also pass
a configured native `PyJWKClient` to `JwtVerifier`.

- The default requires `exp`. Set `required` for the issuer's claim
  contract, such as `("exp", "sub")`. Valid signatures do not by themselves
  grant privileges. Apply the service's own subject, scope, and resource
  policy to the authenticated claims.
- Configure `token_type` when the issuer distinguishes access tokens from
  other token types. Supply a separate verifier for each validation
  profile. Keep symmetric and asymmetric algorithms in separate profiles.
- Invalid tokens raise native `InvalidTokenError` subclasses. Problems
  looking up a JWKS key raise native `PyJWKClientError` subclasses.
  JWKS lookup is synchronous and may perform network I/O on a cache miss.

[PyJWT reference](https://pyjwt.readthedocs.io/en/stable/api.html)
· [JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html)
