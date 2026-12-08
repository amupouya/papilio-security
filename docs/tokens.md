# Opaque tokens

Use `papilio_security.tokens` for reset links, invitations, or API keys. The
base package is enough to issue and match tokens. Install the development
package with `python -m pip install papilio-security`. For the password reset example,
install `python -m pip install 'papilio-security[passwords]'` instead.

Create one `Tokens` instance per purpose at application startup. `issue()`
returns the URL-safe `token` to deliver, its public lookup `id`, and the
binary `verifier` to store. Persist the ID and verifier, never the token.
Get the lookup ID from `parse()` and match the stored verifier with
`matches()`. A match does not check the account, permissions, time, or
revocation. Do not serialize the result objects into logs or responses.
Return or send only the raw token at the intended delivery boundary.

## Redeem a password reset once

Save this as `reset.py` and run `python reset.py`. It prints `True`, then
`False` for the same link. The app supplies the account and expiration time.
The conditional update rechecks the active record in the same transaction
that sets the password. A failed password update rolls back consumption.

```python
from contextlib import closing
from sqlite3 import Connection, connect
from time import time

from papilio_security.pwd import Passwords
from papilio_security.tokens import Tokens

resets = Tokens(purpose="password-reset")
passwords = Passwords()


def reset_password(db: Connection, raw: str, new_password: str) -> bool:
    presented = resets.parse(raw)
    if presented is None:
        return False

    record = db.execute(
        """
        SELECT verifier, account_id FROM resets
        WHERE id = ? AND expires_at > ? AND consumed = 0
        """,
        (presented.id, int(time())),
    ).fetchone()
    if record is None or not resets.matches(presented, record[0]):
        return False

    verifier, account_id = record
    new_hash = passwords.hash(new_password)
    with db:
        claimed = db.execute(
            """
            UPDATE resets SET consumed = 1
            WHERE id = ? AND verifier = ? AND account_id = ?
            AND expires_at > ? AND consumed = 0
            """,
            (presented.id, verifier, account_id, int(time())),
        )
        if claimed.rowcount != 1:
            return False
        changed = db.execute(
            "UPDATE accounts SET password_hash = ? WHERE id = ?", (new_hash, account_id)
        )
        if changed.rowcount != 1:
            raise RuntimeError("The password update did not succeed.")
    return True


with closing(connect(":memory:")) as db:
    db.executescript(
        """
        CREATE TABLE accounts (id INTEGER PRIMARY KEY, password_hash TEXT NOT NULL);
        CREATE TABLE resets (
            id TEXT PRIMARY KEY, verifier BLOB NOT NULL, account_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    original = passwords.hash("the original demo password")
    issued = resets.issue()
    with db:
        db.execute("INSERT INTO accounts VALUES (1, ?)", (original,))
        db.execute(
            "INSERT INTO resets (id, verifier, account_id, expires_at) VALUES (?, ?, 1, ?)",
            (issued.id, issued.verifier, int(time()) + 600),
        )

    # Send issued.token through the application's delivery service after commit.
    replacement = "a different demo password"
    print(reset_password(db, issued.token, replacement))
    print(reset_password(db, issued.token, replacement))
```

Check active state before doing expensive work such as hashing a new password
in a request handler, then recheck it in the final conditional update.
Return a generic failure outside the application. Keep delivery, rate limits,
session invalidation, and responses in the application or its API layer.

## Use and revoke an API key

Save this as `api_key.py` and run `python api_key.py`. It prints
`reports:read` twice, then `None` after revocation.

```python
from contextlib import closing
from sqlite3 import Connection, connect
from time import time

from papilio_security.tokens import Tokens

api_keys = Tokens(purpose="api-key")


def scope_for(db: Connection, raw: str) -> str | None:
    presented = api_keys.parse(raw)
    if presented is None:
        return None

    record = db.execute(
        """
        SELECT verifier, scope FROM api_keys
        WHERE id = ? AND expires_at > ? AND revoked = 0
        """,
        (presented.id, int(time())),
    ).fetchone()
    if record is None or not api_keys.matches(presented, record[0]):
        return None
    return record[1]


with closing(connect(":memory:")) as db:
    db.execute(
        """
        CREATE TABLE api_keys (
            id TEXT PRIMARY KEY, verifier BLOB NOT NULL, scope TEXT NOT NULL,
            expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    issued = api_keys.issue()
    with db:
        db.execute(
            "INSERT INTO api_keys (id, verifier, scope, expires_at) VALUES (?, ?, ?, ?)",
            (issued.id, issued.verifier, "reports:read", int(time()) + 600),
        )

    # Show issued.token once to the credential owner.
    print(scope_for(db, issued.token))
    print(scope_for(db, issued.token))
    with db:
        db.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (issued.id,))
    print(scope_for(db, issued.token))
```

A real API also stores the owner and enforces the returned scopes on each
operation. Rotate a key by issuing a replacement and revoking the old ID
when the application no longer needs it. Send API keys over TLS in the
Authorization header, not in the URL. Keep token-bearing headers and reset
links out of logs.

The codec makes no network or database calls. Async callers can use it
directly and await only their own store and delivery service.

## Keep the verifier key separate

Use `KeyedTokens` when you can keep a verifier key outside the token
database. Its HMAC binds the entire token, the purpose, and the key ID.
Persist the public ID and `verifier.key_id` and `verifier.digest`, not the
raw token or the HMAC key. The base install is still enough.

Save this as `keyed.py` and run `python keyed.py`. It prints `True`.

```python
from papilio_security.tokens import KeyedTokens, KeyedVerifier

key = KeyedTokens.generate_key()
tokens = KeyedTokens(key, purpose="api-key", key_id="active")
issued = tokens.issue()
saved = KeyedVerifier(issued.verifier.key_id, issued.verifier.digest)
presented = tokens.parse(issued.token)
assert presented is not None
print(tokens.matches(presented, saved))
```

During rotation, create a codec with the new active key and keep trusted
older keys in `previous_keys={"old-key-id": old_key}`. New tokens always
use the active key. A persisted verifier is checked only with its own
key ID. Removing a previous key invalidates its remaining tokens. The
stored digest alone cannot be migrated to a new key.

`Tokens` reads `pt1`. `KeyedTokens` reads `pt2`. For an incremental
migration keep both codecs available for existing records, select the
matching version, and issue new credentials with the keyed codec. Do not
retry failed verification with the other codec.

For invitations, email verification, and refresh replay, see
[token lifecycles](token-flows.md).
