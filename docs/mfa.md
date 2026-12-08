# Authenticator and recovery codes

The application owns enrollment, encrypted storage of authenticator
secrets, attempt limits, one-time consumption, and account recovery
policy. Token helpers do not write to storage.

## Set up TOTP

Install the extra from the development checkout.

```bash
python -m pip install '.[totp]'
```

Generate a secret with `Totp.generate_secret()` and present
`totp.provisioning_uri(account, issuer=...)` during authenticated
enrollment. Never log the secret or provisioning URI. The default is
SHA-1 with six digits and a 30-second period, as expected by common
authenticators. Configure SHA-256 or SHA-512, digits, or period only
when both ends support the same settings.

Save this as `totp_example.py` and run `python totp_example.py`. It
matches a public RFC test code and prints `True`, then `False` after
the code's time step expires. Do not use the test secret for enrollment.

```python
from base64 import b32encode

from papilio_security.tokens.totp import Totp

secret = b32encode(b"12345678901234567890").decode("ascii")
totp = Totp(secret, digits=8)
print(totp.match("94287082", at=59) == 1)
print(totp.match("94287082", at=60) is not None)
```

On sign-in, call `match(code)` with wall-clock time. `None` means no
match. Zero is also a valid counter. Accept the user only if an atomic
update records this counter and the previous recorded counter was
missing or smaller. Apply the same attempt limit to all allowed
time steps. The default window is zero; increase it only if the
deployment must tolerate clock skew.

## Save single-use recovery codes

Recovery codes need only the base package. Generate the HMAC key once
with `RecoveryCodes.generate_key()` and keep it outside the database.
Save each returned `verifier` with its account. Deliver the raw code
only once. Codes contain 80 bits of random material and can be entered
with or without the displayed separators.

Save this as `recovery_example.py` and run it. It prints `True` for the
first submission and `False` for reuse.

```python
from contextlib import closing
from sqlite3 import connect

from papilio_security.tokens import RecoveryCodes

codes = RecoveryCodes(RecoveryCodes.generate_key())
issued = codes.issue()
submitted = codes.verifier_for(issued.code)

with closing(connect(":memory:")) as db, db:
    db.execute(
        "CREATE TABLE saved (account_id INTEGER, verifier BLOB, UNIQUE(account_id, verifier))"
    )
    db.execute("INSERT INTO saved VALUES (?, ?)", (42, issued.verifier))
    for _ in range(2):
        used = db.execute(
            "DELETE FROM saved WHERE account_id = ? AND verifier = ?",
            (42, submitted),
        )
        print(used.rowcount == 1)
```

Rate-limit failed attempts, scope lookup to the expected account, and
make the recovery state change in the same transaction that consumes
the verifier. Reissue the remaining codes when resetting the recovery
set or replacing the verifier key.

[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)
· [NIST guidance on account recovery](https://pages.nist.gov/800-63-4/sp800-63b.html#account-recovery)
