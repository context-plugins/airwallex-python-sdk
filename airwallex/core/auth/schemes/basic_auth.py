"""``http`` / ``basic`` -- RFC 7617."""

from __future__ import annotations

import os
from base64 import b64encode
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TypeAlias

from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing_extensions import Self, TypedDict

from ...params import param
from ..models import AuthParams


class BasicAuthCredentials(BaseModel):
    """The user-id and password of an ``http``/``basic`` scheme (RFC 7617)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    username: str
    password: str = Field(repr=False)

    @field_validator("username")
    @classmethod
    def _reject_colon(cls, value: str) -> str:
        if ":" in value:
            raise ValueError(
                "username must not contain ':' -- RFC 7617 encodes 'user-id:password', so a colon "
                f"in the user-id cannot be decoded unambiguously; got {value!r}"
            )
        return value

    @classmethod
    def from_environment(cls, *, username_env: str, password_env: str) -> Self | None:
        """The credential from two environment variables, or ``None`` unless both are set.

        All-or-nothing on the required members: one set without the other is no credential at all, never
        half of one. An optional member is read when set. A value the model rejects raises exactly as the
        same value passed in code would, so a typo surfaces at construction.

        Args:
            username_env: The complete name of the variable holding the user-id.
            password_env: The complete name of the variable holding the password.

        Returns:
            The validated credential, or ``None`` when either variable is unset or blank. A value is read
            with the whitespace around it removed.

        Raises:
            ValidationError: If the user-id holds a colon."""
        username = os.environ.get(username_env, "").strip()
        password = os.environ.get(password_env, "").strip()
        if not (username and password):
            return None
        return cls.model_validate({"username": username, "password": password})

    @classmethod
    def coerce(cls, value: BasicAuthCredentialsOrDict) -> BasicAuthCredentials:
        """Accept either spelling, validating the mapping form.

        Unlike the other coercion seams in this runtime, no credential model's ``coerce`` takes
        ``None``: an absent credential means *no scheme*, which the client decides before this.

        Args:
            value: The credential, as the typed model or as a mapping.

        Returns:
            The validated model, passed straight through when it already is one.

        Raises:
            ValidationError: If the mapping is missing a key, carries an unknown one, or holds a
                user-id with a colon. It subclasses ``ValueError``."""
        if isinstance(value, cls):
            return value
        return cls.model_validate(value)


class BasicAuthCredentialsDict(TypedDict):
    username: str
    password: str


BasicAuthCredentialsOrDict: TypeAlias = BasicAuthCredentials | BasicAuthCredentialsDict
"""What a Basic credential accepts: the typed model, or a mapping carrying the same two keys."""


@dataclass(frozen=True, slots=True, init=False)
class BasicAuthScheme:
    """``http``/``basic``: ``Authorization: Basic base64(user-id:password)``.

    ``credentials`` is the validated pair, or a function called for one on every request."""

    credentials: BasicAuthCredentials | Callable[[], BasicAuthCredentials]

    def __init__(self, credentials: BasicAuthCredentialsOrDict | Callable[[], BasicAuthCredentials]) -> None:
        """Validate a fixed pair now, so a bad one fails when the client is built; keep a function as given.

        Args:
            credentials: The pair, as the model or a mapping, or a function returning the model.

        Raises:
            ValidationError: If a fixed pair is missing a key, carries an unknown one, or holds a user-id
                with a colon."""
        object.__setattr__(
            self, "credentials", credentials if callable(credentials) else BasicAuthCredentials.coerce(credentials)
        )

    def apply(self) -> AuthParams:
        credentials: BasicAuthCredentials | None = (
            self.credentials() if callable(self.credentials) else self.credentials
        )
        if credentials is None:
            raise ValueError("the basic credential has no value")
        raw = f"{credentials.username}:{credentials.password}"
        encoded = b64encode(raw.encode()).decode()
        return AuthParams(headers=(param[str]("Authorization", f"Basic {encoded}"),))


@dataclass(frozen=True, slots=True, init=False)
class AsyncBasicAuthScheme:
    """:class:`BasicAuthScheme` for the asynchronous client: the function is awaited."""

    credentials: BasicAuthCredentials | Callable[[], Awaitable[BasicAuthCredentials]]

    def __init__(self, credentials: BasicAuthCredentialsOrDict | Callable[[], Awaitable[BasicAuthCredentials]]) -> None:
        """See :meth:`BasicAuthScheme.__init__`.

        Args:
            credentials: The pair, as the model or a mapping, or a coroutine function returning the model.

        Raises:
            ValidationError: If a fixed pair is invalid."""
        object.__setattr__(
            self, "credentials", credentials if callable(credentials) else BasicAuthCredentials.coerce(credentials)
        )

    async def apply(self) -> AuthParams:
        credentials: BasicAuthCredentials | None = (
            await self.credentials() if callable(self.credentials) else self.credentials
        )
        if credentials is None:
            raise ValueError("the basic credential has no value")
        raw = f"{credentials.username}:{credentials.password}"
        encoded = b64encode(raw.encode()).decode()
        return AuthParams(headers=(param[str]("Authorization", f"Basic {encoded}"),))
