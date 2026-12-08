"""Verify signed JWTs against an application-selected profile."""

from collections.abc import Callable, Sequence
from math import isfinite
from typing import Self, TypeAlias

try:
    from jwt import (
        InvalidTokenError,
        PyJWK,
        PyJWKClient,
        PyJWKClientError,
        decode_complete,
        get_algorithm_by_name,
    )
    from jwt.algorithms import AllowedPublicKeys
    from jwt.types import Options
except ModuleNotFoundError as error:
    if error.name != "jwt":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[jwt]' to verify signed JWTs.",
        name=error.name,
    ) from error

__all__ = ["InvalidTokenError", "JwtVerifier", "PyJWKClientError"]

_Key: TypeAlias = AllowedPublicKeys | PyJWK | str | bytes


def _token_type(value: str) -> str:
    return value.lower().removeprefix("application/")


class JwtVerifier:
    """Verify signatures and claims against a trusted issuer and audience."""

    def __init__(
        self,
        key: _Key | PyJWKClient,
        *,
        issuer: str,
        audience: str | tuple[str, ...],
        algorithms: Sequence[str],
        required: Sequence[str] = ("exp",),
        token_type: str | None = None,
        leeway: float = 0,
    ) -> None:
        if not issuer or not audience:
            raise ValueError("A JWT issuer and audience must be configured.")
        if isinstance(algorithms, str) or not algorithms or "none" in algorithms:
            raise ValueError("Configure a nonempty allowlist of signing algorithms.")
        allowed = tuple(algorithms)
        for algorithm in allowed:
            get_algorithm_by_name(algorithm)
        symmetric = sum(algorithm.startswith("HS") for algorithm in allowed)
        if 0 < symmetric < len(allowed):
            raise ValueError("Use separate JWT verifiers for symmetric and asymmetric keys.")
        if not isfinite(leeway) or leeway < 0:
            raise ValueError("JWT leeway must be finite and nonnegative.")
        self._options: Options = {
            "require": list(required),
            "enforce_minimum_key_length": True,
        }
        self._issuer = issuer
        self._audience = audience
        self._algorithms = allowed
        self._leeway = leeway
        self._token_type = _token_type(token_type) if token_type is not None else None
        self._key_for: Callable[[str | bytes], _Key]
        if isinstance(key, PyJWKClient):
            if symmetric:
                raise ValueError("JWKS profiles require asymmetric signing algorithms.")
            self._key_for = key.get_signing_key_from_jwt
        else:
            self._key_for = lambda _: key

    @classmethod
    def from_jwks(
        cls,
        url: str,
        *,
        issuer: str,
        audience: str | tuple[str, ...],
        algorithms: Sequence[str],
        required: Sequence[str] = ("exp",),
        token_type: str | None = None,
        leeway: float = 0,
        timeout: float = 5,
        cache_ttl: float = 300,
        refresh_cooldown: float = 30,
    ) -> Self:
        """Use PyJWT's cached JWKS client at a trusted, configured URL."""
        key_source = PyJWKClient(
            url, timeout=timeout, lifespan=cache_ttl, cooldown_duration=refresh_cooldown
        )
        return cls(
            key_source,
            issuer=issuer,
            audience=audience,
            algorithms=algorithms,
            required=required,
            token_type=token_type,
            leeway=leeway,
        )

    def verify(self, token: str | bytes) -> dict[str, object]:
        """Return authenticated claims after all configured checks pass."""
        key = self._key_for(token)
        verified = decode_complete(
            token,
            key,
            algorithms=self._algorithms,
            options=self._options,
            issuer=self._issuer,
            audience=self._audience,
            leeway=self._leeway,
        )
        if self._token_type is not None:
            header: dict[str, object] = verified["header"]
            token_type = header.get("typ")
            if not isinstance(token_type, str) or _token_type(token_type) != self._token_type:
                raise InvalidTokenError("Unexpected JWT type.")
        claims: dict[str, object] = verified["payload"]
        return claims

    __call__ = verify
