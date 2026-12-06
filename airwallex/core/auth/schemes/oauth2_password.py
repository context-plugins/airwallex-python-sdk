"""``oauth2`` / ``password`` -- RFC 6749 §4.3, the resource owner password credentials grant.

Two credential pairs on one request: the resource owner's, always as form fields, and the client's
own, wherever ``x-oauth2-credentials-placement`` puts them.

**Refreshable.** §4.3.3 permits a refresh token here. While the scheme holds one, a new token comes from
a refresh, so the resource owner's password is re-sent only where there is none or the provider refuses
it (§10.7)."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Generic, TypeAlias

from pydantic import ConfigDict, Field
from typing_extensions import NotRequired, Self, TypedDict

from ...bodies import form_body
from ...decoding import async_json_decoder, json_decoder, raw_error_response
from ...params import UrlTemplate, param
from ...raw_client import AsyncRawClient, RawClient
from ...results import Success, unwrap
from ..models import (
    CredentialsPlacement,
    OAuth2Credentials,
    OAuthParams,
    OAuthTokenRefreshable,
    ScopeT,
    scope_params,
)


class PasswordCredentials(OAuth2Credentials, Generic[ScopeT]):
    """The resource owner's credentials, plus the client's own (RFC 6749 §4.3.2).

    ``client_secret`` is optional because a public client has none -- §3.2.1 then makes ``client_id``
    the required identification, which the placement function writes. ``scopes`` is typed by the
    flow's declared vocabulary, as every grant's is."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    client_id: str
    client_secret: str | None = Field(default=None, repr=False)
    username: str
    password: str = Field(repr=False)
    scopes: list[ScopeT] | None = None

    @classmethod
    def from_environment(
        cls, *, client_id_env: str, client_secret_env: str, username_env: str, password_env: str, scopes_env: str
    ) -> Self | None:
        """The credential from the environment, or ``None`` unless the client id, user-id and password are set.

        All-or-nothing on the required members: one set without the other is no credential at all, never
        half of one. An optional member is read when set. A value the model rejects raises exactly as the
        same value passed in code would, so a typo surfaces at construction.

        Args:
            client_id_env: The complete name of the variable holding the client identifier.
            client_secret_env: The complete name of the variable holding its secret; optional, for a public
                client.
            username_env: The complete name of the variable holding the resource owner's user-id.
            password_env: The complete name of the variable holding the resource owner's password.
            scopes_env: The complete name of the variable holding the scopes, space-delimited; optional.

        Returns:
            The validated credential, or ``None`` when a required variable is unset or blank. A value is
            read with the whitespace around it removed.

        Raises:
            ValidationError: If the scopes name one this flow does not declare -- when called on the class
                subscripted with the flow's vocabulary."""
        client_id = os.environ.get(client_id_env, "").strip()
        username = os.environ.get(username_env, "").strip()
        password = os.environ.get(password_env, "").strip()
        if not (client_id and username and password):
            return None
        return cls.model_validate(
            {
                "client_id": client_id,
                "client_secret": os.environ.get(client_secret_env, "").strip() or None,
                "username": username,
                "password": password,
                "scopes": os.environ.get(scopes_env, "").split() or None,
            }
        )

    @classmethod
    def coerce(
        cls, value: PasswordCredentialsOrDict[ScopeT], *, default_scopes: list[ScopeT] | None = None
    ) -> PasswordCredentials[ScopeT]:
        """Accept either spelling, validating the mapping form.

        Args:
            value: The credential, as the typed model or as a mapping.
            default_scopes: The flow's declared scopes, requested when the caller set no ``scopes``.

        Returns:
            The validated model; see :meth:`BasicAuthCredentials.coerce` for why it takes no
            ``None``.

        Raises:
            ValidationError: If the mapping is missing a key, carries an unknown one, or names a
                scope this flow does not declare."""
        credentials = value if isinstance(value, cls) else cls.model_validate(value)
        if default_scopes and credentials.scopes is None:
            return credentials.model_copy(update={"scopes": list(default_scopes)})
        return credentials


class PasswordCredentialsDict(TypedDict, Generic[ScopeT]):
    client_id: str
    client_secret: NotRequired[str | None]
    username: str
    password: str
    scopes: NotRequired[list[ScopeT] | None]


PasswordCredentialsOrDict: TypeAlias = PasswordCredentials[ScopeT] | PasswordCredentialsDict[ScopeT]
"""What a password credential accepts: the typed model, or a mapping of the same keys."""


def _token_params(credentials: PasswordCredentials[ScopeT], scopes: Sequence[str] | None) -> OAuthParams:
    """RFC 6749 §4.3.2's token request, less the client's own half.

    Shared by both flavours rather than duplicated, so an edit cannot land in one only.

    Args:
        credentials: The configured password credentials.
        scopes: The scopes to request, or ``None`` for the provider's default.

    Returns:
        The ``grant_type``, the resource owner's pair and the scopes. The client's half is
        deliberately absent: it comes from the source's ``placement``."""
    return (
        param[str]("grant_type", "password"),
        param[str]("username", credentials.username),
        param[str]("password", credentials.password),
        *scope_params(scopes),
    )


# Not slotted: Python 3.10 raises ``TypeError`` when a frozen, slotted dataclass is created as
# ``Source[Scope](...)``.
@dataclass(frozen=True, kw_only=True)
class PasswordTokenSource(Generic[ScopeT]):
    """The built-in :class:`RefreshableTokenSource` for the password grant: POST the token request.

    ``placement`` is the flow's ``x-oauth2-credentials-placement``. ``refresh_url`` is its ``refreshUrl``,
    or its ``tokenUrl`` where it declares none (RFC 6749 §6). Carries no ``auth_scheme=`` -- the
    credentials are on the request already, so a fetch cannot recurse into itself."""

    client: RawClient
    token_url: UrlTemplate
    refresh_url: UrlTemplate
    placement: CredentialsPlacement

    def fetch(self, credentials: PasswordCredentials[ScopeT], scopes: Sequence[str] | None) -> OAuthTokenRefreshable:
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        return unwrap(
            self.client.execute(
                http_method="POST",
                url_template=self.token_url,
                headers=headers,
                body=form_body(*_token_params(credentials, scopes), *client_params),
                decoder=json_decoder[OAuthTokenRefreshable],
                error_mapper=raw_error_response,
            )
        )

    def refresh(self, credentials: PasswordCredentials[ScopeT], refresh_token: str) -> OAuthTokenRefreshable | None:
        """RFC 6749 §6's refresh request.

        Args:
            credentials: The configured credentials; the client's own half authenticates the refresh.
            refresh_token: The refresh token to spend.

        Returns:
            The new token, or ``None`` where the provider refuses -- the scheme then falls back to the
            password. A transport failure propagates as ``SdkConnectionError``, and a success whose body
            will not decode as ``ResponseDecodeError``."""
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        result = self.client.execute(
            http_method="POST",
            url_template=self.refresh_url,
            headers=headers,
            body=form_body(
                param[str]("grant_type", "refresh_token"),
                param[str]("refresh_token", refresh_token),
                *client_params,
            ),
            decoder=json_decoder[OAuthTokenRefreshable],
            error_mapper=raw_error_response,
        )
        return result.payload if isinstance(result, Success) else None


# Not slotted: Python 3.10 raises ``TypeError`` when a frozen, slotted dataclass is created as
# ``Source[Scope](...)``.
@dataclass(frozen=True, kw_only=True)
class AsyncPasswordTokenSource(Generic[ScopeT]):
    """:class:`PasswordTokenSource` for the asynchronous client: both requests are awaited."""

    client: AsyncRawClient
    token_url: UrlTemplate
    refresh_url: UrlTemplate
    placement: CredentialsPlacement

    async def fetch(
        self, credentials: PasswordCredentials[ScopeT], scopes: Sequence[str] | None
    ) -> OAuthTokenRefreshable:
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        return unwrap(
            await self.client.execute(
                http_method="POST",
                url_template=self.token_url,
                headers=headers,
                body=form_body(*_token_params(credentials, scopes), *client_params),
                decoder=async_json_decoder[OAuthTokenRefreshable],
                error_mapper=raw_error_response,
            )
        )

    async def refresh(
        self, credentials: PasswordCredentials[ScopeT], refresh_token: str
    ) -> OAuthTokenRefreshable | None:
        """See :meth:`PasswordTokenSource.refresh`.

        Args:
            credentials: The configured credentials; the client's own half authenticates the refresh.
            refresh_token: The refresh token to spend.

        Returns:
            The new token, or ``None`` for a provider refusal."""
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        result = await self.client.execute(
            http_method="POST",
            url_template=self.refresh_url,
            headers=headers,
            body=form_body(
                param[str]("grant_type", "refresh_token"),
                param[str]("refresh_token", refresh_token),
                *client_params,
            ),
            decoder=async_json_decoder[OAuthTokenRefreshable],
            error_mapper=raw_error_response,
        )
        return result.payload if isinstance(result, Success) else None
