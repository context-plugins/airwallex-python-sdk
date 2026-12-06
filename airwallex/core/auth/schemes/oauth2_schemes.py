"""Managed OAuth 2.0's caching schemes: two tiers, four classes, and no fetching code at all.

:class:`OAuth2Scheme` owns the token cache, the deadline, ``invalidate`` and the ``Bearer``
application, and obtains a token by calling ``source.fetch(credentials, scopes)``. Its own token is a default
slot's, and it keeps one more private slot per scope set, each reading the same credentials object -- C#'s
``Slot``.
:class:`OAuth2RefreshableScheme` is its sibling for a grant whose endpoint may issue a refresh token,
and prefers a refresh over a re-acquisition. Two tiers and not one with a flag: client credentials can
never reach a refresh branch (RFC 6749 §4.4.3), so making that branch reachable would need an
``isinstance`` on the token.

``invalidate`` drops a token only when the rejected request carried it, and answers ``True`` only for a token
this cache issued. The token a cache last replaced is remembered, so a 401 arriving after another call renewed
it is still re-sent.

The one module in this directory that names no grant, which is what lets four classes serve every one."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from math import inf
from typing import Final, Generic, TypeVar

from ...params import param
from ..models import AuthParams, OAuthToken
from ..protocols import (
    AsyncAuthScheme,
    AsyncRefreshableTokenSource,
    AsyncTokenSource,
    AuthScheme,
    RefreshableTokenSource,
    TokenSource,
)

CredentialsT = TypeVar("CredentialsT")
"""A grant's credentials, as the scheme holds them. Unbounded: a scheme reads ``scopes`` from them by name,
unchecked, and credentials without one request the provider's default.

Declared here and not beside its contravariant twin in ``protocols``: the four classes below are its
only consumers."""

_EXPIRY_BUFFER_SECONDS: Final = 30.0


@dataclass(frozen=True, slots=True)
class _CachedToken:
    """An access token and the monotonic instant it stops being usable.

    One object rather than two fields on the scheme, so the lock-free fast path reads a *single*
    attribute and can never observe a new token beside a stale deadline."""

    access_token: str = field(repr=False)
    expires_at: float

    def is_expired(self) -> bool:
        return time.monotonic() >= self.expires_at


def _expires_at(expires_in: int | None) -> float:
    """The monotonic instant a token issued *now* stops being usable.

    ``time.monotonic``, because ``expires_in`` is a duration and a wall clock an NTP step can move
    does not measure one. Named for the conversion it performs: a duration in, an instant out.

    Args:
        expires_in: RFC 6749 §5.1's lifetime in seconds; ``None`` or non-positive means no
            client-side deadline, and the token is cached until a 401 dislodges it.

    Returns:
        The monotonic deadline, or ``inf`` when there is none."""
    if expires_in is None or expires_in <= 0:
        return inf

    # ``max``, not a flat subtraction: subtracting outright is non-monotonic near the buffer, so a
    # longer-lived token would be cached for less time. The two cross at 60 s.
    return time.monotonic() + max(expires_in - _EXPIRY_BUFFER_SECONDS, expires_in / 2)


def _cache(token: OAuthToken) -> _CachedToken:
    """Deadline a token on the monotonic clock.

    Args:
        token: The token endpoint's success body.

    Returns:
        The cache entry: the token, plus the deadline :func:`_expires_at` computes for it."""
    return _CachedToken(token.access_token, _expires_at(token.expires_in))


def _was_sent_with(authorization: str | None, token: str | None) -> bool:
    """Whether a rejected request's ``Authorization`` value carried ``token``."""
    return token is not None and authorization == f"Bearer {token}"


class _TokenSlot(Generic[CredentialsT]):
    """One scope set's token: the cache, the deadline, the lock and ``invalidate`` -- C#'s ``Slot``.

    Private: :class:`OAuth2Scheme` builds its default slot and one per scope set, and an endpoint sees a slot
    only as an ``AuthScheme``. The credentials and source are read through the owner, and the scopes requested
    are the slot's own or, for the default slot, the caller's. Not frozen -- the token cache is the one thing a
    slot legitimately mutates."""

    __slots__ = ("_cached", "_lock", "_owner", "_retired", "_scopes")

    def __init__(self, owner: OAuth2Scheme[CredentialsT], scopes: Sequence[str] | None) -> None:
        self._owner = owner
        self._scopes = scopes
        self._lock = threading.Lock()
        self._cached: _CachedToken | None = None
        self._retired: str | None = None

    def apply(self) -> AuthParams:
        token = self._get_and_cache_token()
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))

    def invalidate(self, authorization: str | None) -> bool:
        """Drop the cached token if ``authorization`` carried it.

        ``True`` for the token held and for the last token that left the cache; ``False`` for anything else.

        Never waits on the token lock. Where the lock is held a token request is replacing the token
        already, so the answer is ``True`` and nothing is dropped here.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        cached = self._cached
        if cached is not None and _was_sent_with(authorization, cached.access_token):
            if self._lock.acquire(blocking=False):
                try:
                    # Identity, not equality: a token published in between is one the server never saw.
                    if self._cached is cached:
                        self._cached, self._retired = None, cached.access_token
                finally:
                    self._lock.release()
            return True
        return _was_sent_with(authorization, self._retired)

    def _get_and_cache_token(self) -> str:
        """The cached access token, obtaining and caching one when none is fresh.

        Double-checked: the fast path is one lock-free attribute read, and the second check inside
        the lock is what makes a burst of concurrent requests pay for **one** acquisition.

        Returns:
            The access token to apply."""
        cached = self._cached
        if cached is not None and not cached.is_expired():
            return cached.access_token

        with self._lock:
            cached = self._cached
            if cached is not None and not cached.is_expired():
                return cached.access_token

            owner = self._owner
            scopes = self._scopes if self._scopes is not None else owner._scopes
            acquired = _cache(owner._source.fetch(owner._credentials, scopes))
            if cached is not None:
                self._retired = cached.access_token
            self._cached = acquired
            return acquired.access_token


class OAuth2Scheme(Generic[CredentialsT]):
    """A bearer token obtained through a :class:`TokenSource` and cached until it expires.

    Grant-agnostic, and holds no fetching code and no cache of its own: its token is its default slot's, and
    :meth:`for_scopes` keeps one more slot per scope set. Acquisition is lazy and one instance serves a client's
    whole life, so the slots do too."""

    __slots__ = ("_credentials", "_default", "_scopes", "_slots", "_source")

    def __init__(self, *, credentials: CredentialsT, source: TokenSource[CredentialsT]) -> None:
        self._credentials = credentials
        self._source = source
        self._scopes: Sequence[str] | None = getattr(credentials, "scopes", None)
        self._slots: dict[str, _TokenSlot[CredentialsT]] = {}
        self._default = _TokenSlot(self, None)

    def for_scopes(self, *scopes: str) -> AuthScheme:
        """The scheme for an operation requiring ``scopes``: one slot, so one cached token, per scope set.

        Keyed exactly -- sorted, de-duplicated, space-joined (RFC 6749 §3.3) -- so a token for ``a b`` is never
        reused for ``a``. Returns itself when ``scopes`` is empty or the credentials carry the caller's own
        ``scopes``. A slot reads this scheme's credentials object and source, and has its own cache.

        Args:
            scopes: The scopes the operation's security requirement lists.

        Returns:
            The slot holding that scope set's token, or this scheme."""
        if not scopes or self._scopes is not None:
            return self
        unique_scopes = sorted(set(scopes))
        joined_scopes = " ".join(unique_scopes)
        slot = self._slots.get(joined_scopes)
        if slot is None:
            # setdefault: two racing first calls agree on one slot, so on one token.
            slot = self._slots.setdefault(joined_scopes, _TokenSlot(self, unique_scopes))
        return slot

    def apply(self) -> AuthParams:
        return self._default.apply()

    def invalidate(self, authorization: str | None) -> bool:
        """Drop the default slot's token if ``authorization`` carried it; see :meth:`_TokenSlot.invalidate`.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        return self._default.invalidate(authorization)


class _AsyncTokenSlot(Generic[CredentialsT]):
    """:class:`_TokenSlot` for the asynchronous client: the token is awaited.

    The lock is an ``asyncio.Lock``, which binds to the running loop on first *use* rather than at
    construction, so building the client outside a loop is fine. Thereafter the slot belongs to
    one loop -- the same constraint the connection pool beside it already imposes."""

    __slots__ = ("_cached", "_lock", "_owner", "_retired", "_scopes")

    def __init__(self, owner: AsyncOAuth2Scheme[CredentialsT], scopes: Sequence[str] | None) -> None:
        self._owner = owner
        self._scopes = scopes
        self._lock = asyncio.Lock()
        self._cached: _CachedToken | None = None
        self._retired: str | None = None

    async def apply(self) -> AuthParams:
        token = await self._get_and_cache_token()
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`_TokenSlot.invalidate`. Takes no lock: nothing awaits between the read and the write.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        cached = self._cached
        if cached is not None and _was_sent_with(authorization, cached.access_token):
            self._cached, self._retired = None, cached.access_token
            return True
        return _was_sent_with(authorization, self._retired)

    async def _get_and_cache_token(self) -> str:
        """See :meth:`_TokenSlot._get_and_cache_token`; the source may need to be awaited.

        Returns:
            The access token to apply."""
        cached = self._cached
        if cached is not None and not cached.is_expired():
            return cached.access_token

        async with self._lock:
            cached = self._cached
            if cached is not None and not cached.is_expired():
                return cached.access_token

            owner = self._owner
            scopes = self._scopes if self._scopes is not None else owner._scopes
            acquired = _cache(await owner._source.fetch(owner._credentials, scopes))
            if cached is not None:
                self._retired = cached.access_token
            self._cached = acquired
            return acquired.access_token


class AsyncOAuth2Scheme(Generic[CredentialsT]):
    """:class:`OAuth2Scheme` for the asynchronous client: the token is awaited."""

    __slots__ = ("_credentials", "_default", "_scopes", "_slots", "_source")

    def __init__(self, *, credentials: CredentialsT, source: AsyncTokenSource[CredentialsT]) -> None:
        self._credentials = credentials
        self._source = source
        self._scopes: Sequence[str] | None = getattr(credentials, "scopes", None)
        self._slots: dict[str, _AsyncTokenSlot[CredentialsT]] = {}
        self._default = _AsyncTokenSlot(self, None)

    def for_scopes(self, *scopes: str) -> AsyncAuthScheme:
        """See :meth:`OAuth2Scheme.for_scopes`.

        Args:
            scopes: The scopes the operation's security requirement lists.

        Returns:
            The slot holding that scope set's token, or this scheme."""
        if not scopes or self._scopes is not None:
            return self
        unique_scopes = sorted(set(scopes))
        joined_scopes = " ".join(unique_scopes)
        slot = self._slots.get(joined_scopes)
        if slot is None:
            # setdefault: two racing first calls agree on one slot, so on one token.
            slot = self._slots.setdefault(joined_scopes, _AsyncTokenSlot(self, unique_scopes))
        return slot

    async def apply(self) -> AuthParams:
        return await self._default.apply()

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`OAuth2Scheme.invalidate`.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        return self._default.invalidate(authorization)


class OAuth2RefreshableScheme(Generic[CredentialsT]):
    """:class:`OAuth2Scheme` for a grant whose token endpoint may issue a refresh token.

    **Refreshing is preferred over re-acquiring**, which is the whole value of the tier: for the
    authorization-code grant a re-acquisition runs the caller's prompt again. A 401 drops the access token
    only, so it is answered by a refresh. A refresh the provider refuses drops the refresh token and falls
    through to the full grant; one that raises keeps it. There is no ``for_scopes``: a refresh token is
    bound to the scopes it was granted, so the tier holds one token."""

    __slots__ = ("_cached", "_credentials", "_lock", "_refresh_token", "_retired", "_scopes", "_source")

    def __init__(
        self,
        *,
        credentials: CredentialsT,
        source: RefreshableTokenSource[CredentialsT],
    ) -> None:
        """Nothing is requested until the first ``apply``.

        Args:
            credentials: The grant's credentials, as the caller configured them.
            source: Where tokens come from, and where a refresh token is spent."""
        self._credentials = credentials
        self._source = source
        self._scopes: Sequence[str] | None = getattr(credentials, "scopes", None)
        self._lock = threading.Lock()
        self._cached: _CachedToken | None = None
        self._refresh_token: str | None = None
        self._retired: str | None = None

    def apply(self) -> AuthParams:
        token = self._get_and_cache_token()
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`OAuth2Scheme.invalidate`; the refresh token is kept.

        Not waiting matters most here: the lock may be held across the caller's prompt.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        cached = self._cached
        if cached is not None and _was_sent_with(authorization, cached.access_token):
            if self._lock.acquire(blocking=False):
                try:
                    if self._cached is cached:
                        self._cached, self._retired = None, cached.access_token
                finally:
                    self._lock.release()
            return True
        return _was_sent_with(authorization, self._retired)

    def _get_and_cache_token(self) -> str:
        """The cached access token, refreshing or re-acquiring when none is fresh.

        Double-checked as :meth:`OAuth2Scheme._get_and_cache_token` is, with one branch added: a held
        refresh token is spent first. The fallback calls ``fetch``, which for an interactive grant blocks
        on a human *while this lock is held*.

        Returns:
            The access token to apply."""
        cached = self._cached
        if cached is not None and not cached.is_expired():
            return cached.access_token

        with self._lock:
            cached = self._cached
            if cached is not None and not cached.is_expired():
                return cached.access_token

            previous = self._refresh_token
            token = self._source.refresh(self._credentials, previous) if previous is not None else None
            if token is None:
                # No refresh token, or the provider refused it: run the full grant and forget the old one.
                token, previous = self._source.fetch(self._credentials, self._scopes), None
            # RFC 6749 §6: a refresh response may omit refresh_token, and the one just spent stays valid.
            self._refresh_token = token.refresh_token if token.refresh_token is not None else previous
            acquired = _cache(token)
            if cached is not None:
                self._retired = cached.access_token
            self._cached = acquired
            return acquired.access_token


class AsyncOAuth2RefreshableScheme(Generic[CredentialsT]):
    """:class:`OAuth2RefreshableScheme` for the asynchronous client: both source calls are awaited."""

    __slots__ = ("_cached", "_credentials", "_lock", "_refresh_token", "_retired", "_scopes", "_source")

    def __init__(
        self,
        *,
        credentials: CredentialsT,
        source: AsyncRefreshableTokenSource[CredentialsT],
    ) -> None:
        """Nothing is requested until the first ``apply``.

        Args:
            credentials: The grant's credentials, as the caller configured them.
            source: Where tokens come from, and where a refresh token is spent."""
        self._credentials = credentials
        self._source = source
        self._scopes: Sequence[str] | None = getattr(credentials, "scopes", None)
        self._lock = asyncio.Lock()
        self._cached: _CachedToken | None = None
        self._refresh_token: str | None = None
        self._retired: str | None = None

    async def apply(self) -> AuthParams:
        token = await self._get_and_cache_token()
        return AuthParams(headers=(param[str]("Authorization", f"Bearer {token}"),))

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`AsyncOAuth2Scheme.invalidate`; the refresh token is kept.

        Args:
            authorization: The ``Authorization`` value the rejected request went out with.

        Returns:
            Whether sending again would carry a token other than the rejected one."""
        cached = self._cached
        if cached is not None and _was_sent_with(authorization, cached.access_token):
            self._cached, self._retired = None, cached.access_token
            return True
        return _was_sent_with(authorization, self._retired)

    async def _get_and_cache_token(self) -> str:
        """See :meth:`OAuth2RefreshableScheme._get_and_cache_token`; both source calls are awaited.

        Returns:
            The access token to apply."""
        cached = self._cached
        if cached is not None and not cached.is_expired():
            return cached.access_token

        async with self._lock:
            cached = self._cached
            if cached is not None and not cached.is_expired():
                return cached.access_token

            previous = self._refresh_token
            token = await self._source.refresh(self._credentials, previous) if previous is not None else None
            if token is None:
                token, previous = await self._source.fetch(self._credentials, self._scopes), None
            self._refresh_token = token.refresh_token if token.refresh_token is not None else previous
            acquired = _cache(token)
            if cached is not None:
                self._retired = cached.access_token
            self._cached = acquired
            return acquired.access_token
