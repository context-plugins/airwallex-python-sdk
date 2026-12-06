"""``oauth2`` / ``clientCredentials`` -- RFC 6749 §4.4.

The grant with the least to it: no resource owner, so no second credential pair and no human. The
whole request is a ``grant_type``, the scopes, and whatever the placement contributes."""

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
from ...results import unwrap
from ..models import (
    CredentialsPlacement,
    OAuth2Credentials,
    OAuthParams,
    OAuthToken,
    ScopeT,
    scope_params,
)


class ClientCredentials(OAuth2Credentials, Generic[ScopeT]):
    """The client identifier and secret of an OAuth 2.0 ``clientCredentials`` flow (RFC 6749 §4.4).

    ``scopes`` is a list this SDK joins for the wire, so a caller never writes §3.3's delimiter, and
    it is typed by the flow's declared vocabulary -- so a scope the flow does not document fails the
    build at the call site instead of the request at the provider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    client_id: str
    client_secret: str = Field(repr=False)
    scopes: list[ScopeT] | None = None

    @classmethod
    def from_environment(cls, *, client_id_env: str, client_secret_env: str, scopes_env: str) -> Self | None:
        """The credential from the environment, or ``None`` unless the client id and secret are both set.

        All-or-nothing on the required members: one set without the other is no credential at all, never
        half of one. An optional member is read when set. A value the model rejects raises exactly as the
        same value passed in code would, so a typo surfaces at construction.

        Args:
            client_id_env: The complete name of the variable holding the client identifier.
            client_secret_env: The complete name of the variable holding its secret.
            scopes_env: The complete name of the variable holding the scopes, space-delimited; optional.

        Returns:
            The validated credential, or ``None`` when a required variable is unset or blank. A value is
            read with the whitespace around it removed.

        Raises:
            ValidationError: If the scopes name one this flow does not declare -- when called on the class
                subscripted with the flow's vocabulary."""
        client_id = os.environ.get(client_id_env, "").strip()
        client_secret = os.environ.get(client_secret_env, "").strip()
        if not (client_id and client_secret):
            return None
        return cls.model_validate(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "scopes": os.environ.get(scopes_env, "").split() or None,
            }
        )

    @classmethod
    def coerce(cls, value: ClientCredentialsOrDict[ScopeT]) -> ClientCredentials[ScopeT]:
        """Accept either spelling, validating the mapping form.

        Args:
            value: The credential, as the typed model or as a mapping.

        Returns:
            The validated model; see :meth:`BasicAuthCredentials.coerce` for why it takes no
            ``None``.

        Raises:
            ValidationError: If the mapping is missing a key, carries an unknown one, or names a
                scope this flow does not declare."""
        if isinstance(value, cls):
            return value
        return cls.model_validate(value)


class ClientCredentialsDict(TypedDict, Generic[ScopeT]):
    client_id: str
    client_secret: str
    scopes: NotRequired[list[ScopeT] | None]


ClientCredentialsOrDict: TypeAlias = ClientCredentials[ScopeT] | ClientCredentialsDict[ScopeT]
"""What a client-credentials credential accepts: the typed model, or a mapping of the same keys."""


def _token_params(scopes: Sequence[str] | None) -> OAuthParams:
    """RFC 6749 §4.4.2's token request, minus the client's own credentials.

    Shared by both flavours rather than duplicated, so an edit cannot land in one only.

    Args:
        scopes: The scopes to request, or ``None`` for the provider's default.

    Returns:
        The ``grant_type`` and the scopes; the placement's half is spliced in by each ``fetch``."""
    return param[str]("grant_type", "client_credentials"), *scope_params(scopes)


# Not slotted: Python 3.10 raises ``TypeError`` when a frozen, slotted dataclass is created as
# ``Source[Scope](...)``.
@dataclass(frozen=True, kw_only=True)
class ClientCredentialsTokenSource(Generic[ScopeT]):
    """The built-in :class:`TokenSource` for the client-credentials grant: POST the token request.

    ``placement`` is a field rather than two subclasses, because the placements differ in *data* and
    not in behaviour: :meth:`fetch` is identical for both. Carries no ``auth_scheme=`` -- the
    credentials are on this request already, so the fetch provably cannot recurse into itself."""

    client: RawClient
    token_url: UrlTemplate
    placement: CredentialsPlacement

    def fetch(self, credentials: ClientCredentials[ScopeT], scopes: Sequence[str] | None) -> OAuthToken:
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        return unwrap(
            self.client.execute(
                http_method="POST",
                url_template=self.token_url,
                headers=headers,
                body=form_body(*_token_params(scopes), *client_params),
                decoder=json_decoder[OAuthToken],
                error_mapper=raw_error_response,
            )
        )


# Not slotted: Python 3.10 raises ``TypeError`` when a frozen, slotted dataclass is created as
# ``Source[Scope](...)``.
@dataclass(frozen=True, kw_only=True)
class AsyncClientCredentialsTokenSource(Generic[ScopeT]):
    """:class:`ClientCredentialsTokenSource` for the asynchronous client: the request is awaited."""

    client: AsyncRawClient
    token_url: UrlTemplate
    placement: CredentialsPlacement

    async def fetch(self, credentials: ClientCredentials[ScopeT], scopes: Sequence[str] | None) -> OAuthToken:
        headers, client_params = self.placement(credentials.client_id, credentials.client_secret)
        return unwrap(
            await self.client.execute(
                http_method="POST",
                url_template=self.token_url,
                headers=headers,
                body=form_body(*_token_params(scopes), *client_params),
                decoder=async_json_decoder[OAuthToken],
                error_mapper=raw_error_response,
            )
        )
