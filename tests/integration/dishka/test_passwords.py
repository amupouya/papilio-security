from asyncio import run

import pytest
from dishka import make_async_container
from pwdlib.hashers.argon2 import Argon2Hasher

from papilio_security.pwd import Passwords
from papilio_security.pwd.asyncio import AsyncPasswords
from papilio_security.pwd.dishka import AsyncPasswordsProvider


def test_passwords_reuse_the_app_pool_and_release_it_at_shutdown() -> None:
    async def check() -> None:
        hasher = Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1)
        configured = Passwords(argon2=hasher)
        provider = AsyncPasswordsProvider(workers=1, passwords=configured)
        container = make_async_container(provider)
        try:
            passwords = await container.get(AsyncPasswords)
            async with container() as request:
                assert await request.get(AsyncPasswords) is passwords

            stored = await passwords.hash("test password")
            assert "$m=8192,t=1,p=1$" in stored
            assert await passwords.verify("test password", stored)
            assert not await passwords.verify("wrong password", stored)
        finally:
            await container.close()

        with pytest.raises(RuntimeError, match="shutdown"):
            await passwords.hash("test password")

    run(check())
