"""Application-owned refresh rotation and replay handling with SQLite."""

from contextlib import closing
from sqlite3 import Connection, connect
from time import time

from papilio_security.tokens import Tokens

_TOKENS = Tokens(purpose="session-refresh")


def initialize(db: Connection) -> None:
    db.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE refresh_sessions (
            id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE refresh_tokens (
            id TEXT PRIMARY KEY, verifier BLOB NOT NULL,
            session_id TEXT NOT NULL REFERENCES refresh_sessions(id),
            consumed INTEGER NOT NULL DEFAULT 0
        );
        """
    )


def issue_session(db: Connection, session_id: str, expires_at: int) -> str:
    issued = _TOKENS.issue()
    with db:
        db.execute(
            "INSERT INTO refresh_sessions (id, expires_at) VALUES (?, ?)",
            (session_id, expires_at),
        )
        db.execute(
            "INSERT INTO refresh_tokens (id, verifier, session_id) VALUES (?, ?, ?)",
            (issued.id, issued.verifier, session_id),
        )
    return issued.token


def rotate(db: Connection, raw: str) -> str | None:
    presented = _TOKENS.parse(raw)
    if presented is None:
        return None

    with db:
        db.execute("BEGIN IMMEDIATE")
        record: tuple[bytes, str, int, int, int] | None = db.execute(
            """
            SELECT t.verifier, t.session_id, t.consumed, s.expires_at, s.revoked
            FROM refresh_tokens AS t JOIN refresh_sessions AS s ON s.id = t.session_id
            WHERE t.id = ?
            """,
            (presented.id,),
        ).fetchone()
        if record is None or not _TOKENS.matches(presented, record[0]):
            return None

        _, session_id, consumed, expires_at, revoked = record
        if revoked or expires_at <= int(time()):
            return None
        if consumed:
            db.execute("UPDATE refresh_sessions SET revoked = 1 WHERE id = ?", (session_id,))
            return None

        replacement = _TOKENS.issue()
        db.execute("UPDATE refresh_tokens SET consumed = 1 WHERE id = ?", (presented.id,))
        db.execute(
            "INSERT INTO refresh_tokens (id, verifier, session_id) VALUES (?, ?, ?)",
            (replacement.id, replacement.verifier, session_id),
        )
        return replacement.token


if __name__ == "__main__":
    with closing(connect(":memory:")) as db:
        initialize(db)
        original = issue_session(db, "session-42", int(time()) + 600)
        replacement = rotate(db, original)
        print(replacement is not None)
        print(rotate(db, original) is None)
        assert replacement is not None
        print(rotate(db, replacement) is None)
