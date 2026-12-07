# Passwords

Use `Passwords` in the account module that owns credentials. Construct it
once when the application starts. The application stores encoded hashes,
decides its password policy, and maps login outcomes to its own responses.

## Sign up and verify

Install the extra from the development checkout with Python 3.11 or later.

```bash
python -m pip install '.[passwords]'
```

Save this as `example.py` and run `python example.py`.

```python
from papilio_security.passwords import Passwords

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
python -m pip install '.[passwords-bcrypt]'
```

Create `Passwords(legacy_bcrypt=True)` at startup. Existing bcrypt hashes
can be verified and new hashes use Argon2id. During login, apply a replacement
hash only if the stored hash is still the one you verified. In SQL, include
both the account ID and previous hash in the update's condition. This lets a
concurrent password change take precedence over a rehash. Passwords that
exceed bcrypt's supported input length need the application's recovery flow.

Use a configured `pwdlib.hashers.argon2.Argon2Hasher` as the `argon2=` argument
when your deployment needs a different Argon2id work factor. Measure memory
and verification time on your deployment hardware before choosing settings.

## Use from an asyncio app

Install the async passwords extra.

```bash
python -m pip install '.[passwords-async]'
```

Open one dedicated pool during application startup and share it across
requests. The number of workers limits simultaneous password operations in the
process. Choose it based on the process memory and CPU budget.

```python
from asyncio import run

from papilio_security.passwords.asyncio import AsyncPasswords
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

In a project that already uses Dishka, register a factory in the application's
provider. The factory can apply the application's own password settings, and
`Scope.APP` shares the resulting service across requests and other scopes.

```python
from dishka import Provider, Scope

from papilio_security.passwords import Passwords


def make_passwords() -> Passwords:
    return Passwords()


provider = Provider(scope=Scope.APP)
provider.provide(make_passwords)
```


With an async container, a generator factory can give the service and its
worker pool the same application lifetime. Close the container on shutdown.

```python
from collections.abc import AsyncIterator

from dishka import Provider, Scope, provide
from papilio_tools.asyncio import thread

from papilio_security.passwords.asyncio import AsyncPasswords


class AccountsProvider(Provider):
    @provide(scope=Scope.APP)
    async def passwords(self) -> AsyncIterator[AsyncPasswords]:
        async with thread.pool(2) as pool:
            yield AsyncPasswords(pool)
```
