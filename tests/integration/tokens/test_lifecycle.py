from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from runpy import run_path
from sqlite3 import IntegrityError, connect
from threading import Barrier

import pytest

from papilio_security.tokens import Tokens

_RESETS = Tokens(purpose="password-reset")
_API_KEYS = Tokens(purpose="api-key")


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "tokens.sqlite"
    with closing(connect(path)) as db:
        db.executescript(
            """
            CREATE TABLE accounts (id INTEGER PRIMARY KEY, password_hash TEXT NOT NULL);
            INSERT INTO accounts VALUES (1, 'original');
            CREATE TABLE resets (
                id TEXT PRIMARY KEY, verifier BLOB NOT NULL, account_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE api_keys (
                id TEXT PRIMARY KEY, verifier BLOB NOT NULL, scope TEXT NOT NULL,
                expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            );
            """
        )
    return path


def _issue_reset(database: Path) -> str:
    issued = _RESETS.issue()
    with closing(connect(database)) as db, db:
        db.execute(
            "INSERT INTO resets (id, verifier, account_id, expires_at) VALUES (?, ?, 1, 200)",
            (issued.id, issued.verifier),
        )
    return issued.token


def _redeem_reset(
    database: Path,
    raw: str,
    new_hash: str | None,
    *,
    now: int,
    ready: Barrier | None = None,
) -> bool:
    presented = _RESETS.parse(raw)
    if presented is None:
        return False

    with closing(connect(database)) as db, db:
        record: tuple[bytes, int] | None = db.execute(
            "SELECT verifier, account_id FROM resets WHERE id = ?",
            (presented.id,),
        ).fetchone()
        if record is None or not _RESETS.matches(presented, record[0]):
            return False

        verifier, account_id = record
        if ready is not None:
            ready.wait(timeout=5)

        updated = db.execute(
            """
            UPDATE resets SET consumed = 1
            WHERE id = ? AND verifier = ? AND account_id = ?
            AND expires_at > ? AND consumed = 0
            """,
            (presented.id, verifier, account_id, now),
        )
        if updated.rowcount != 1:
            return False

        db.execute("UPDATE accounts SET password_hash = ? WHERE id = ?", (new_hash, account_id))
        return True


def test_reset_is_consumed_once_under_contention(database: Path) -> None:
    raw = _issue_reset(database)
    ready = Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(_redeem_reset, database, raw, "first", now=100, ready=ready)
        second = pool.submit(_redeem_reset, database, raw, "second", now=100, ready=ready)
        first_won = first.result(timeout=10)
        assert second.result(timeout=10) is not first_won

    with closing(connect(database)) as db:
        expected = "first" if first_won else "second"
        assert db.execute("SELECT password_hash FROM accounts").fetchone() == (expected,)


def test_failed_password_write_rolls_back_consumption(database: Path) -> None:
    raw = _issue_reset(database)
    assert not _redeem_reset(database, raw, "expired", now=200)

    with pytest.raises(IntegrityError):
        _redeem_reset(database, raw, None, now=199)
    with closing(connect(database)) as db:
        assert db.execute("SELECT password_hash FROM accounts").fetchone() == ("original",)
    assert _redeem_reset(database, raw, "replacement", now=199)


def _api_scope(database: Path, raw: str, *, now: int) -> str | None:
    presented = _API_KEYS.parse(raw)
    if presented is None:
        return None

    with closing(connect(database)) as db:
        record: tuple[bytes, str] | None = db.execute(
            """
            SELECT verifier, scope FROM api_keys
            WHERE id = ? AND expires_at > ? AND revoked = 0
            """,
            (presented.id, now),
        ).fetchone()
    if record is None or not _API_KEYS.matches(presented, record[0]):
        return None
    return record[1]


def test_api_key_is_reusable_until_expiry_or_revocation(database: Path) -> None:
    issued = _API_KEYS.issue()
    with closing(connect(database)) as db, db:
        db.execute(
            "INSERT INTO api_keys (id, verifier, scope, expires_at) VALUES (?, ?, ?, 200)",
            (issued.id, issued.verifier, "reports:read"),
        )

    assert _api_scope(database, issued.token, now=99) == "reports:read"
    assert _api_scope(database, issued.token, now=100) == "reports:read"
    assert _api_scope(database, issued.token, now=200) is None

    with closing(connect(database)) as db, db:
        db.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (issued.id,))
    assert _api_scope(database, issued.token, now=100) is None


def test_refresh_replay_revokes_family(capsys: pytest.CaptureFixture[str]) -> None:
    example = Path(__file__).resolve().parents[3] / "docs" / "refresh.py"
    run_path(str(example), run_name="__main__")
    assert capsys.readouterr().out == "True\nTrue\nTrue\n"
