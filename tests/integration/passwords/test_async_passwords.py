from asyncio import run

from papilio_tools.asyncio import thread

from papilio_security.passwords.asyncio import AsyncPasswords


def test_async_passwords_uses_an_application_pool() -> None:
    async def check() -> None:
        async with thread.pool(1) as pool:
            passwords = AsyncPasswords(pool)
            stored_hash = await passwords.hash("test password")

            assert await passwords.verify("test password", stored_hash)
            assert not await passwords.verify("wrong password", stored_hash)
            assert await passwords.verify_and_update("test password", stored_hash) == (True, None)
            assert await thread.run_in(pool, str, 42) == "42"

    run(check())
