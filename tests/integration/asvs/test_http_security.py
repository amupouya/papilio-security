from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import encode
from papilio_api.errors import NotFoundError
from papilio_api.fastapi import Depends, FastAPI, problem_handlers
from papilio_api.fastapi.security import authenticate, authorize

from papilio_security.tokens.jwt import InvalidTokenError, JwtVerifier

_ISSUER = "https://issuer.example"
_AUDIENCE = "reports"


@dataclass(frozen=True)
class Account:
    id: str
    can_read: bool


@dataclass(frozen=True)
class Report:
    id: str
    owner: str
    private_note: str


@dataclass(frozen=True)
class ReportView:
    id: str


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _app(key: rsa.RSAPublicKey) -> FastAPI:
    verifier = JwtVerifier(
        key, issuer=_ISSUER, audience=_AUDIENCE, algorithms=("RS256",), token_type="at+jwt"
    )
    accounts = {
        "owner": Account("owner", can_read=True),
        "other": Account("other", can_read=True),
        "guest": Account("guest", can_read=False),
    }
    report = Report("daily", "owner", "private fixture note")

    async def verify(token: str) -> Account | None:
        try:
            claims = verifier.verify(token)
        except InvalidTokenError:
            return None
        account_id = claims.get("sub")
        return accounts.get(account_id) if isinstance(account_id, str) else None

    current_account = authenticate(verify)
    can_read = authorize(current_account, lambda account: account.can_read)
    app = FastAPI(exception_handlers=problem_handlers())

    @app.get("/reports/{report_id}")
    async def get_report(
        report_id: str, account: Annotated[Account, Depends(can_read)]
    ) -> ReportView:
        if report.id != report_id or report.owner != account.id:
            raise NotFoundError()
        return ReportView(report.id)

    return app


def _token(key: rsa.RSAPrivateKey, subject: str, *, audience: str = _AUDIENCE) -> str:
    expiry = datetime.now(timezone.utc) + timedelta(minutes=2)
    return encode(
        {"sub": subject, "iss": _ISSUER, "aud": audience, "exp": expiry},
        key,
        algorithm="RS256",
        headers={"typ": "at+jwt"},
    )


@pytest.mark.anyio
async def test_authentication_permissions_and_response_shaping_across_http() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = key.public_key()
    app = _app(public_key)
    transport = httpx.ASGITransport(app=app)
    owner = _token(key, "owner")
    other_owner = _token(key, "other")
    guest = _token(key, "guest")
    wrong_audience = _token(key, "owner", audience="billing")

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        missing = await client.get("/reports/daily")
        invalid = await client.get(
            "/reports/daily", headers={"Authorization": f"Bearer {wrong_audience}"}
        )
        denied = await client.get("/reports/daily", headers={"Authorization": f"Bearer {guest}"})
        hidden = await client.get(
            "/reports/daily", headers={"Authorization": f"Bearer {other_owner}"}
        )
        allowed = await client.get("/reports/daily", headers={"Authorization": f"Bearer {owner}"})

    assert missing.status_code == invalid.status_code == 401
    assert invalid.headers["WWW-Authenticate"] == "Bearer"
    assert wrong_audience not in invalid.text
    assert denied.status_code == 403
    assert hidden.status_code == 404
    assert (allowed.status_code, allowed.json()) == (200, {"id": "daily"})
