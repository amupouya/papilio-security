# Passwords

Use `Passwords` in the account module that owns credentials. Construct it
once when the application starts. The application stores encoded hashes,
decides its password policy, and maps login outcomes to its own responses.

## Sign up and verify

Install the extra from PyPI with Python 3.11 or later.

```bash
python -m pip install 'papilio-security[passwords]'
```

Save this as `example.py` and run `python example.py`.

```python
from papilio_security.pwd import Passwords

passwords = Passwords()
password = "a local demo password"
stored_hash = passwords.hash(password)
print(passwords.verify_and_update(password, stored_hash))
```

The example prints `(True, None)`. New hashes use Argon2id with the
native defaults and a fresh salt. Use `verify()` for a check that doesn't
need an upgrade. A wrong password returns `False` from `verify()` and
`(False, None)` from `verify_and_update()`. The latter returns
`(True, replacement)` when the stored hash needs upgrading.

Read stored hashes from application-owned records. An unsupported, malformed,
or otherwise unverifiable hash raises `PasswordVerificationError` without
including the supplied credential. Handle this error inside the service and
give callers the applicable login-failure response.

## Migrate stored bcrypt hashes

```bash
python -m pip install 'papilio-security[passwords-bcrypt]'
```

Create `Passwords(legacy_bcrypt=True)` at startup. Existing bcrypt hashes
can be verified and new hashes use Argon2id. During login, apply a replacement
hash only if the stored hash is still the one you verified. In SQL, include
both the account ID and previous hash in the update's condition. This lets a
concurrent password change take precedence over a rehash. Passwords that
exceed bcrypt's supported input length need the application's recovery flow.

## Tune Argon2id

Pass a native `Argon2Hasher` when you need different work factors.

```python
from pwdlib.hashers.argon2 import Argon2Hasher

from papilio_security.pwd import Passwords

argon2 = Argon2Hasher(memory_cost=65_536, time_cost=3, parallelism=4)
passwords = Passwords(argon2=argon2)
```

`memory_cost` is measured in KiB, `time_cost` controls the number of passes,
and `parallelism` selects the number of lanes. These values match the native
defaults. Measure the impact under concurrent logins before changing them.
Successful verification returns a replacement when the native hasher
detects that an existing Argon2 record uses a different profile.

## Migrate stored scrypt and PBKDF2 hashes

Enable the adapter that matches the stored records. Django and Werkzeug use
different encodings even when they use the same underlying algorithm.

| Stored record | Extra | Public import |
| --- | --- | --- |
| Werkzeug `scrypt:…$` or `pbkdf2:…$` | `passwords-werkzeug` | `papilio_security.pwd.werkzeug.WerkzeugLegacy` |
| Django `scrypt$`, `pbkdf2_sha256$`, or `pbkdf2_sha1$` | `passwords-django` | `papilio_security.pwd.django.DjangoLegacy` |

This example enables both. Install only the extra you use if your database
has records from one framework.

```bash
python -m pip install 'papilio-security[passwords-werkzeug,passwords-django]'
```

Save this as `migrate.py` and run `python migrate.py`.

```python
from werkzeug.security import generate_password_hash

from papilio_security.pwd import Passwords
from papilio_security.pwd.django import DjangoLegacy
from papilio_security.pwd.werkzeug import WerkzeugLegacy

password = "a local demo password"
stored_hash = generate_password_hash(password)
passwords = Passwords(legacy_hashers=(WerkzeugLegacy(), DjangoLegacy()))
valid, replacement = passwords.verify_and_update(password, stored_hash)
print(valid, replacement is not None and replacement.startswith("$argon2id$"))
```

It prints `True True`. The app decides when to store the replacement.
Django settings and an ORM are not required. You can also pass your own
`pwdlib.hashers.HasherProtocol` implementations. If two readers recognize a
record, the first reader wins. The configured Argon2 hasher always comes
first and writes every new or replacement hash.

## Use from an asyncio app

Install the async passwords extra.

```bash
python -m pip install 'papilio-security[passwords-async]'
```

Open one dedicated pool during application startup and share it across
requests. The number of workers limits simultaneous password operations in the
process. Choose it based on the process memory and CPU budget.

```python
from asyncio import run

from papilio_security.pwd.asyncio import AsyncPasswords
from papilio_tools.asyncio import thread


async def main() -> None:
    password = "a local demo password"
    async with thread.pool(2) as pool:
        passwords = AsyncPasswords(pool)
        stored_hash = await passwords.hash(password)
        print(await passwords.verify_and_update(password, stored_hash))


run(main())
```

This prints `(True, None)`. The application owns the pool lifetime.
Papilio Tools closes the pool at shutdown and waits for running tasks.
Cancelling an await can leave an operation running in its worker. To enable
bcrypt migration, install both extras and pass
`passwords=Passwords(legacy_bcrypt=True)` to `AsyncPasswords`.

## Register with Dishka

Use the optional [AsyncPasswordsProvider](dishka.md#async-passwords) to
manage one worker pool per async container. If the application owns the
pool already, keep its existing lifecycle and register a factory for
`AsyncPasswords(pool)`.
