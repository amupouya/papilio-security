# Use Papilio Security with Dishka

Register security services at application scope. Providers stay optional, and
the application still owns settings, keys, request handling, and persistence.

## Async passwords

Install the integration from the development checkout.

```bash
python -m pip install '.[passwords-dishka]'
```

Save as `passwords.py` and run `python passwords.py`. It prints `True`.
The provider creates a dedicated pool when first resolved. The service and
pool are shared at `Scope.APP` and the pool closes when the async container
closes.

```python
from asyncio import run

from dishka import make_async_container

from papilio_security.pwd.asyncio import AsyncPasswords
from papilio_security.pwd.dishka import AsyncPasswordsProvider


async def main() -> None:
    provider = AsyncPasswordsProvider(workers=2)
    container = make_async_container(provider)
    try:
        passwords = await container.get(AsyncPasswords)
        stored_hash = await passwords.hash("a local example password")
        print(await passwords.verify("a local example password", stored_hash))
    finally:
        await container.close()


run(main())
```

Choose the number of workers based on the process memory and CPU budget.
Pass `passwords=Passwords(...)` if you already configure the hasher.
When the caller owns an existing pool, keep using `AsyncPasswords(pool)`
and register it with a native Dishka factory. You can also register a
synchronous `Passwords` instance with a factory at `Scope.APP`.
[Dishka factory scopes and finalization](https://dishka.readthedocs.io/en/stable/provider/provide.html)

## Opaque tokens

Use ordinary Dishka providers for tokens. The reset and API key instances
have the same Python type but different purposes. Use named components
so one cannot accidentally replace the other.

Save as `tokens.py` and run `python tokens.py`. It prints `True` for the
reset verifier and `False` for the API key verifier.

```python
from dishka import Provider, Scope, make_container

from papilio_security.tokens import Tokens


def reset_tokens() -> Tokens:
    return Tokens(purpose="password-reset")


def api_tokens() -> Tokens:
    return Tokens(purpose="api-key")


accounts = Provider(scope=Scope.APP, component="accounts")
accounts.provide(reset_tokens)

api = Provider(scope=Scope.APP, component="api")
api.provide(api_tokens)

container = make_container(accounts, api)
try:
    resets = container.get(Tokens, component="accounts")
    api_keys = container.get(Tokens, component="api")

    issued = resets.issue()
    presented = resets.parse(issued.token)
    assert presented is not None

    print(resets.matches(presented, issued.verifier))
    print(api_keys.matches(presented, issued.verifier))
finally:
    container.close()
```

These instances own no database connection or expiry policy. Keep
storage and consumption in the module that owns the workflow.
[Dishka components](https://dishka.readthedocs.io/en/stable/advanced/components.html)

## Signing

Use a native factory for each configured verifier. The application is the
source of the secret. When two endpoints use the same verifier type with
different secrets, give them separate components as in the token example.

Save as `signing.py` and run `python signing.py`. It prints `True` for
GitHub's public test signature. Use the actual endpoint secret from settings
in production.

```python
from dishka import Provider, Scope, make_container

from papilio_security.signing.gh import GitHubVerifier


def github_verifier() -> GitHubVerifier:
    return GitHubVerifier("It's a Secret to Everybody")


provider = Provider(scope=Scope.APP)
provider.provide(github_verifier)
container = make_container(provider)
try:
    verifier = container.get(GitHubVerifier)
    signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    print(verifier.verify(b"Hello, World!", signature))
finally:
    container.close()
```

For FastAPI or Litestar, use the framework's existing Dishka integration
to inject these services. Verification still receives the raw body and
provider-specific headers from the handler.
