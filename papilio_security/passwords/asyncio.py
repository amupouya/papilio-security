"""Run password operations in an application-owned thread pool."""

from concurrent.futures import ThreadPoolExecutor

try:
    from papilio_tools.asyncio import thread
except ModuleNotFoundError as error:
    if error.name != "papilio_tools":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[passwords-async]' to use async passwords."
    ) from error

from ._passwords import Passwords


class AsyncPasswords:
    """Use a shared thread pool for password hashing and verification."""

    def __init__(self, pool: ThreadPoolExecutor, *, passwords: Passwords | None = None) -> None:
        self._pool = pool
        self._passwords = passwords if passwords is not None else Passwords()

    async def hash(self, password: str | bytes) -> str:
        """Hash a password with a fresh salt."""
        return await thread.run_in(self._pool, self._passwords.hash, password)

    async def verify(self, password: str | bytes, stored_hash: str | bytes) -> bool:
        """Check a password without generating a replacement hash."""
        return await thread.run_in(self._pool, self._passwords.verify, password, stored_hash)

    async def verify_and_update(
        self, password: str | bytes, stored_hash: str | bytes
    ) -> tuple[bool, str | None]:
        """Check a password and return a replacement hash when it needs upgrading."""
        return await thread.run_in(
            self._pool, self._passwords.verify_and_update, password, stored_hash
        )
