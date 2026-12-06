"""The absent requirement, the unset credential, and the ways an operation's ``security`` composes schemes.

:data:`no_auth` is an operation that declares no ``security``. :class:`UnconfiguredAuthScheme` is a credential
the caller left unset: applying it fails the call before anything is sent. :func:`is_configured` asks the
scheme, so a composite answers for its members; a *blank* bearer token or API key is configured, and applying
it fails the call before anything is sent.

:class:`AllSchemes` and :class:`AnySchemes` are OpenAPI's AND and OR requirements, and :class:`OptionalScheme`
its ``{}`` beside them -- the one way a secured operation goes out bare. Each has an async twin. An OR group
whose every configured member raised raises :class:`AnySchemesError`; every other refusal here is a
``ValueError``. ``execute`` wraps both in ``AuthSchemeError`` naming the call.

Every composite carries ``invalidate``, so a nested one is revocable too."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, overload

from .models import AuthParams
from .protocols import (
    AsyncAuthScheme,
    AsyncScopedAuthScheme,
    AuthScheme,
    RevocableAuthScheme,
    ScopedAuthScheme,
)


def _missing_credentials_message(names: Sequence[str]) -> str:
    """The refusal's wording for one or several unset credentials."""
    verb = "credentials are" if len(names) > 1 else "credential is"
    return f"the {' and '.join(names)} {verb} not configured"


async def resolve_auth(scheme: AsyncAuthScheme) -> AuthParams:
    """The async client's counterpart to a plain ``scheme.apply()``.

    Narrowing is on :class:`AuthParams` rather than on awaitability, so the awaited branch keeps its
    precise type instead of widening to ``Any``.

    Args:
        scheme: The scheme to apply, whether or not it needs I/O to produce its parameters.

    Returns:
        What the scheme contributes to this request."""
    applied = scheme.apply()
    return applied if isinstance(applied, AuthParams) else await applied


@dataclass(frozen=True, slots=True)
class _NoAuth:
    """The absent requirement: a scheme that contributes nothing.

    Private, so :data:`no_auth` below is the only spelling of it."""

    def apply(self) -> AuthParams:
        return AuthParams()


no_auth: Final[AuthScheme] = _NoAuth()
"""``execute``'s default, taken by an endpoint whose operation declares no ``security``.

Never an unset credential -- that is :class:`UnconfiguredAuthScheme` -- and never a member of a composite:
OpenAPI's ``{}`` is :class:`OptionalScheme`."""


@dataclass(frozen=True, slots=True)
class UnconfiguredAuthScheme:
    """A credential the caller left unset: applying it fails the call before anything is sent.

    ``name`` is the client's keyword argument, so the ``ValueError`` says what to pass. ``execute`` wraps it in
    ``AuthSchemeError`` before any hook runs."""

    name: str

    def apply(self) -> AuthParams:
        raise ValueError(_missing_credentials_message([self.name]))


def is_configured(scheme: AuthScheme | AsyncAuthScheme) -> bool:
    """Whether ``scheme`` can be applied without a credential the caller left unset.

    A shipped composite answers for its members; any other scheme, a caller's own included, is configured.
    A *blank* bearer token or API key is configured; applying it fails the call before anything is sent.

    Args:
        scheme: The scheme to test.

    Returns:
        ``False`` for an :class:`UnconfiguredAuthScheme`, or a composite its members leave unmet."""
    if isinstance(scheme, UnconfiguredAuthScheme):
        return False
    if isinstance(
        scheme, (AllSchemes, AnySchemes, AsyncAllSchemes, AsyncAnySchemes, OptionalScheme, AsyncOptionalScheme)
    ):
        return scheme.is_configured()
    return True


def invalidate(scheme: AuthScheme | AsyncAuthScheme, authorization: str | None) -> bool:
    """Ask ``scheme`` to drop the credential a 401 rejected.

    ``False`` for any scheme that is not a :class:`RevocableAuthScheme` -- every static one and every unset
    credential -- so its 401 is never re-sent.

    Args:
        scheme: The scheme a 401 was received against.
        authorization: The ``Authorization`` value the rejected request went out with.

    Returns:
        Whether sending again would carry a credential other than the rejected one."""
    return isinstance(scheme, RevocableAuthScheme) and scheme.invalidate(authorization)


@overload
def for_scopes(scheme: AuthScheme, *scopes: str) -> AuthScheme: ...
@overload
def for_scopes(scheme: AsyncAuthScheme, *scopes: str) -> AsyncAuthScheme: ...
def for_scopes(scheme: AuthScheme | AsyncAuthScheme, *scopes: str) -> AuthScheme | AsyncAuthScheme:
    """The scheme to apply for an operation whose requirement lists ``scopes``.

    A scheme that keeps a token per scope set is asked for that set's; any other is handed back unchanged --
    an unset credential included, so applying it still refuses the call.

    Args:
        scheme: The scheme the operation's requirement names.
        scopes: The scopes that requirement lists.

    Returns:
        ``scheme.for_scopes(*scopes)`` for a :class:`ScopedAuthScheme`, otherwise ``scheme`` itself."""
    return scheme.for_scopes(*scopes) if isinstance(scheme, (ScopedAuthScheme, AsyncScopedAuthScheme)) else scheme


class AllSchemes:
    """AND-composition: every member applies.

    An unset *direct* member fails the call before any member applies, and the refusal names all of them at
    once. An unmet nested group raises its own refusal when it is applied."""

    __slots__ = ("_schemes",)

    def __init__(self, *schemes: AuthScheme) -> None:
        self._schemes = schemes

    def apply(self) -> AuthParams:
        if unset := [scheme.name for scheme in self._schemes if isinstance(scheme, UnconfiguredAuthScheme)]:
            raise ValueError(_missing_credentials_message(unset))
        applied = [scheme.apply() for scheme in self._schemes]
        return AuthParams(
            headers=tuple(p for a in applied for p in a.headers),
            query_params=tuple(p for a in applied for p in a.query_params),
            cookies=tuple(p for a in applied for p in a.cookies),
        )

    def is_configured(self) -> bool:
        """Whether every member is configured; see :func:`is_configured`."""
        return all(is_configured(scheme) for scheme in self._schemes)

    def invalidate(self, authorization: str | None) -> bool:
        """Ask every member, via the module-level :func:`invalidate`; whether any could re-send.

        A list, not a short-circuiting ``any``: every member must be asked. Only the one whose token the
        request carried answers ``True``."""
        return any([invalidate(scheme, authorization) for scheme in self._schemes])


class AnySchemesError(Exception):
    """Every configured member of an OR group raised: each failure, in the order the members were tried.

    What :class:`AnySchemes` and :class:`AsyncAnySchemes` raise, and never what a caller catches. A scheme
    is applied without the request, so the group cannot name the call; ``execute`` wraps this in
    ``AuthSchemeError`` naming it, with these failures as its ``scheme_failures`` and this as its cause,
    under the message ``could not be authenticated: no configured scheme succeeded``. An OR group nested
    in another is one of the outer group's failures, never flattened."""

    def __init__(self, scheme_failures: Sequence[Exception]) -> None:
        super().__init__("no configured scheme succeeded")
        self.scheme_failures: tuple[Exception, ...] = tuple(scheme_failures)
        """What each configured member raised, in the order they were tried; never empty."""

    def __reduce__(self) -> tuple[type[AnySchemesError], tuple[tuple[Exception, ...]]]:
        # BaseException's own reduce replays ``args`` -- the message -- into ``scheme_failures``.
        return type(self), (self.scheme_failures,)


class AnySchemes:
    """OR-composition: the first *configured* member that applies wins.

    Candidates are chosen on credential presence, never on "applying it did not fail": an unconfigured
    member is never tried. A candidate that raises yields to the next; when every one raised,
    :class:`AnySchemesError` carries each failure, the first as its cause. A failure a later member recovers
    from is absorbed, and the failed token request's own WARNING or ERROR line is the only signal -- a scheme
    is applied outside the call's log scope, so the group logs nothing itself. A caller's cancellation is not
    an ``Exception`` and is never collected.

    With nothing configured the call fails with a ``ValueError`` naming every unset *direct* member; where
    none is a bare unset credential it says only that none of the accepted credentials is configured."""

    __slots__ = ("_schemes",)

    def __init__(self, *schemes: AuthScheme) -> None:
        self._schemes = schemes

    def apply(self) -> AuthParams:
        failures: list[Exception] = []
        for scheme in self._schemes:
            if not is_configured(scheme):
                continue
            try:
                return scheme.apply()
            except Exception as error:
                failures.append(error)
        if failures:
            raise AnySchemesError(failures) from failures[0]
        names = [scheme.name for scheme in self._schemes if isinstance(scheme, UnconfiguredAuthScheme)]
        raise ValueError(
            f"none of {' or '.join(names)} is configured" if names else "none of the accepted credentials is configured"
        )

    def is_configured(self) -> bool:
        """Whether any member is configured; see :func:`is_configured`."""
        return any(is_configured(scheme) for scheme in self._schemes)

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`AllSchemes.invalidate`."""
        return any([invalidate(scheme, authorization) for scheme in self._schemes])


@dataclass(frozen=True, slots=True)
class OptionalScheme:
    """OpenAPI's ``{}`` beside other requirements: ``scheme`` when it is configured, otherwise nothing.

    The one way a secured operation goes out without a credential. Decided on configuration alone: a
    configured scheme that fails still fails the call."""

    scheme: AuthScheme

    def apply(self) -> AuthParams:
        return self.scheme.apply() if is_configured(self.scheme) else AuthParams()

    def is_configured(self) -> bool:
        """Always: going out anonymous is what this requirement allows."""
        return True

    def invalidate(self, authorization: str | None) -> bool:
        """Forward to the wrapped scheme; see :meth:`AllSchemes.invalidate`."""
        return invalidate(self.scheme, authorization)


class AsyncAllSchemes:
    """:class:`AllSchemes` for the asynchronous client: a member may await its credential."""

    __slots__ = ("_schemes",)

    def __init__(self, *schemes: AsyncAuthScheme) -> None:
        self._schemes = schemes

    async def apply(self) -> AuthParams:
        if unset := [scheme.name for scheme in self._schemes if isinstance(scheme, UnconfiguredAuthScheme)]:
            raise ValueError(_missing_credentials_message(unset))
        applied = [await resolve_auth(scheme) for scheme in self._schemes]
        return AuthParams(
            headers=tuple(p for a in applied for p in a.headers),
            query_params=tuple(p for a in applied for p in a.query_params),
            cookies=tuple(p for a in applied for p in a.cookies),
        )

    def is_configured(self) -> bool:
        """See :meth:`AllSchemes.is_configured`."""
        return all(is_configured(scheme) for scheme in self._schemes)

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`AllSchemes.invalidate`. Not a coroutine: dropping a cache never awaits."""
        return any([invalidate(scheme, authorization) for scheme in self._schemes])


class AsyncAnySchemes:
    """:class:`AnySchemes` for the asynchronous client: a candidate may await its credential.

    The candidates are still chosen without I/O, so no unconfigured member is ever resolved, and none
    after the one that wins. A failure a later member recovers from is dropped, as it is there."""

    __slots__ = ("_schemes",)

    def __init__(self, *schemes: AsyncAuthScheme) -> None:
        self._schemes = schemes

    async def apply(self) -> AuthParams:
        failures: list[Exception] = []
        for scheme in self._schemes:
            if not is_configured(scheme):
                continue
            try:
                return await resolve_auth(scheme)
            except Exception as error:
                failures.append(error)
        if failures:
            raise AnySchemesError(failures) from failures[0]
        names = [scheme.name for scheme in self._schemes if isinstance(scheme, UnconfiguredAuthScheme)]
        raise ValueError(
            f"none of {' or '.join(names)} is configured" if names else "none of the accepted credentials is configured"
        )

    def is_configured(self) -> bool:
        """See :meth:`AnySchemes.is_configured`."""
        return any(is_configured(scheme) for scheme in self._schemes)

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`AllSchemes.invalidate`."""
        return any([invalidate(scheme, authorization) for scheme in self._schemes])


@dataclass(frozen=True, slots=True)
class AsyncOptionalScheme:
    """:class:`OptionalScheme` for the asynchronous client."""

    scheme: AsyncAuthScheme

    async def apply(self) -> AuthParams:
        return await resolve_auth(self.scheme) if is_configured(self.scheme) else AuthParams()

    def is_configured(self) -> bool:
        """See :meth:`OptionalScheme.is_configured`."""
        return True

    def invalidate(self, authorization: str | None) -> bool:
        """See :meth:`OptionalScheme.invalidate`."""
        return invalidate(self.scheme, authorization)
