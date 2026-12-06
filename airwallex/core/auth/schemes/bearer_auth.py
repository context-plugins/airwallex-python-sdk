"""``http`` / ``bearer`` -- and, on the wire, ``openIdConnect`` too."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from ...params import param
from ..models import AuthParams


@dataclass(frozen=True, slots=True)
class BearerAuthScheme:
    """``http``/``bearer``: ``Authorization: Bearer <token>``.

    Also the wire form of an ``openIdConnect`` scheme, whose discovery document says how a token is
    obtained but not how it is sent. ``token`` is the token, or a function called for it on every request."""

    token: str | Callable[[], str] = field(repr=False)

    def apply(self) -> AuthParams:
        token = self.token() if callable(self.token) else self.token
        if not token:
            raise ValueError("the bearer credential has no value")
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))


@dataclass(frozen=True, slots=True)
class AsyncBearerAuthScheme:
    """:class:`BearerAuthScheme` for the asynchronous client: the function is awaited."""

    token: str | Callable[[], Awaitable[str]] = field(repr=False)

    async def apply(self) -> AuthParams:
        token = await self.token() if callable(self.token) else self.token
        if not token:
            raise ValueError("the bearer credential has no value")
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))
