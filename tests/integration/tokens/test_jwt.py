import json
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import (
    ExpiredSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    MissingRequiredClaimError,
    encode,
)
from jwt.algorithms import RSAAlgorithm

from papilio_security.tokens.jwt import InvalidTokenError, JwtVerifier

_ISSUER = "https://issuer.example"
_AUDIENCE = "billing"


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _token(
    key: rsa.RSAPrivateKey,
    *,
    kid: str = "first",
    token_type: str = "at+jwt",
    audience: str = _AUDIENCE,
    issuer: str = _ISSUER,
    lifetime: int = 60,
    starts_in: int = 0,
) -> str:
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(seconds=lifetime)
    start = now + timedelta(seconds=starts_in)
    return encode(
        {"iss": issuer, "aud": audience, "sub": "account-42", "exp": expiry, "nbf": start},
        key,
        algorithm="RS256",
        headers={"kid": kid, "typ": token_type},
    )


def test_fixed_key_enforces_audience_issuer_expiry_and_signed_type(
    signing_key: rsa.RSAPrivateKey,
) -> None:
    public_key = signing_key.public_key()
    verify = JwtVerifier(
        public_key, issuer=_ISSUER, audience=_AUDIENCE, algorithms=("RS256",), token_type="at+jwt"
    )
    assert verify(_token(signing_key, token_type="application/at+jwt"))["sub"] == "account-42"

    with pytest.raises(InvalidTokenError, match="Unexpected JWT type"):
        verify(_token(signing_key, token_type="refresh+jwt"))
    with pytest.raises(InvalidAudienceError):
        verify(_token(signing_key, audience="other"))
    with pytest.raises(InvalidIssuerError):
        verify(_token(signing_key, issuer="https://other.example"))
    with pytest.raises(ExpiredSignatureError):
        verify(_token(signing_key, lifetime=-60))

    no_expiration = encode({"iss": _ISSUER, "aud": _AUDIENCE}, signing_key, algorithm="RS256")
    with pytest.raises(MissingRequiredClaimError):
        verify(no_expiration)


def test_fixed_key_rejects_an_untrusted_signer_and_a_future_token(
    signing_key: rsa.RSAPrivateKey,
) -> None:
    public_key = signing_key.public_key()
    verify = JwtVerifier(public_key, issuer=_ISSUER, audience=_AUDIENCE, algorithms=("RS256",))
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signed_elsewhere = _token(other_key)
    future = _token(signing_key, starts_in=30)

    with pytest.raises(InvalidTokenError):
        verify(signed_elsewhere)
    with pytest.raises(InvalidTokenError):
        verify(future)


def _jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, object]:
    public_key = key.public_key()
    encoded = RSAAlgorithm.to_jwk(public_key)
    assert isinstance(encoded, str)
    data: dict[str, object] = json.loads(encoded)
    data.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return data


@contextmanager
def _endpoint(keys: list[dict[str, object]], hits: list[str]) -> Generator[str, None, None]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits.append(self.path)
            body = json.dumps({"keys": keys}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/keys"
        finally:
            server.shutdown()
            thread.join()


def test_jwks_reuses_cache_and_refreshes_for_key_rotation(signing_key: rsa.RSAPrivateKey) -> None:
    keys = [_jwk(signing_key, "first")]
    hits: list[str] = []
    with _endpoint(keys, hits) as url:
        verify = JwtVerifier.from_jwks(
            url,
            issuer=_ISSUER,
            audience=_AUDIENCE,
            algorithms=("RS256",),
            refresh_cooldown=0,
        )
        current = _token(signing_key)
        assert verify(current)["sub"] == "account-42"
        assert verify(current)["sub"] == "account-42"
        assert hits == ["/keys"]

        rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        keys[:] = [_jwk(rotated, "second")]
        assert verify(_token(rotated, kid="second"))["sub"] == "account-42"
        assert hits == ["/keys", "/keys"]


def test_jwks_rejects_symmetric_and_mixed_algorithm_profiles() -> None:
    with pytest.raises(ValueError, match="allowlist"):
        JwtVerifier(bytes(32), issuer=_ISSUER, audience=_AUDIENCE, algorithms=("none",))
    with pytest.raises(ValueError, match="asymmetric"):
        JwtVerifier.from_jwks(
            "https://example.test/keys", issuer=_ISSUER, audience=_AUDIENCE, algorithms=("HS256",)
        )
    with pytest.raises(ValueError, match="separate"):
        JwtVerifier(bytes(32), issuer=_ISSUER, audience=_AUDIENCE, algorithms=("HS256", "RS256"))
    with pytest.raises(ValueError, match="finite"):
        JwtVerifier(
            bytes(32),
            issuer=_ISSUER,
            audience=_AUDIENCE,
            algorithms=("HS256",),
            leeway=float("inf"),
        )
