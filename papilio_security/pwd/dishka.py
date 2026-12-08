"""Optional Dishka provider for an application-scoped password worker pool."""

from collections.abc import AsyncIterator

try:
    from dishka import Provider, Scope
    from papilio_tools.asyncio import thread
except ModuleNotFoundError as error:
    if error.name not in {"dishka", "papilio_tools"}:
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[passwords-dishka]' to use AsyncPasswordsProvider.",
        name=error.name,
    ) from error

from ._passwords import Passwords
from .asyncio import AsyncPasswords

__all__ = ["AsyncPasswordsProvider"]


class AsyncPasswordsProvider(Provider):
    """Own one password worker pool for the lifetime of an async container."""

    def __init__(self, *, workers: int, passwords: Passwords | None = None) -> None:
        if workers < 1:
            raise ValueError("A password worker pool needs at least one worker.")
        super().__init__(scope=Scope.APP)
        self._workers = workers
        self._passwords = passwords
        self.provide(self._open)

    async def _open(self) -> AsyncIterator[AsyncPasswords]:
        async with thread.pool(self._workers) as pool:
            yield AsyncPasswords(pool, passwords=self._passwords)
