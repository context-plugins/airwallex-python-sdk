from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Sequence
from functools import cached_property
from types import TracebackType

from typing_extensions import Self

from .apis.authentication import AsyncAuthentication
from .apis.balances import AsyncBalances
from .apis.beneficiaries import AsyncBeneficiaries
from .apis.customers import AsyncCustomers
from .apis.payment_intents import AsyncPaymentIntents
from .apis.payouts import AsyncPayouts
from .apis.refunds import AsyncRefunds
from .apis.transfers import AsyncTransfers
from .auth import AsyncAuthSchemes
from .base_client import DEFAULT_TIMEOUT, BaseAirwallexClient
from .core import (
    OPERATING_SYSTEM,
    PYTHON_RUNTIME,
    AsyncApiKeyHeaderScheme,
    AsyncBearerAuthScheme,
    AsyncHttpClient,
    AsyncHttpx2Client,
    AsyncRawClient,
    AsyncSdkHook,
    AsyncSdkHooksDict,
    LoggingOptionsOrDict,
    RetryOptionsOrDict,
    UnconfiguredAuthScheme,
    param,
)
from .server.server_config import ServerConfigOrDict


class AsyncAirwallexClient(BaseAirwallexClient[AsyncRawClient]):
    def __init__(
        self,
        *,
        server_config: ServerConfigOrDict | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        retry_options: int | RetryOptionsOrDict | None = None,
        logging_options: LoggingOptionsOrDict | None = None,
        hooks: Sequence[AsyncSdkHook] | AsyncSdkHooksDict | None = None,
        custom_async_http_client: AsyncHttpClient | None = None,
        bearer_auth: str | Callable[[], Awaitable[str]] | None = None,
        client_id_header: str | Callable[[], Awaitable[str]] | None = None,
        api_key_header: str | Callable[[], Awaitable[str]] | None = None,
    ) -> None:
        super().__init__(
            server_config=server_config, timeout=timeout, retry_options=retry_options, logging_options=logging_options
        )
        self._raw_client = AsyncRawClient(
            http_client=(
                custom_async_http_client if custom_async_http_client is not None else AsyncHttpx2Client(timeout=timeout)
            ),
            retry_options=self._retry_options,
            logging_options=self._logging_options,
            hooks=hooks if hooks is not None else [],
            global_headers=[
                param[str]("User-Agent", "AirwallexClient/v1 Python"),
                param[str]("X-APIMatic-Lang", "Python"),
                param[str]("X-APIMatic-Package-Version", "v1"),
                param[str]("X-APIMatic-Gen-Version", "4.0.0"),
                param[str]("X-APIMatic-OS", OPERATING_SYSTEM),
                param[str]("X-APIMatic-Runtime", PYTHON_RUNTIME),
            ],
        )
        if bearer_auth is None:
            bearer_auth = os.environ.get("AIRWALLEX_BEARER_AUTH", "").strip() or None
        if client_id_header is None:
            client_id_header = os.environ.get("AIRWALLEX_CLIENT_ID_HEADER", "").strip() or None
        if api_key_header is None:
            api_key_header = os.environ.get("AIRWALLEX_API_KEY_HEADER", "").strip() or None
        self._auth = AsyncAuthSchemes(
            bearer_auth=(
                AsyncBearerAuthScheme(bearer_auth) if bearer_auth is not None else UnconfiguredAuthScheme("bearer_auth")
            ),
            client_id_header=(
                AsyncApiKeyHeaderScheme("x-client-id", client_id_header)
                if client_id_header is not None
                else UnconfiguredAuthScheme("client_id_header")
            ),
            api_key_header=(
                AsyncApiKeyHeaderScheme("x-api-key", api_key_header)
                if api_key_header is not None
                else UnconfiguredAuthScheme("api_key_header")
            ),
        )

    @cached_property
    def authentication(self) -> AsyncAuthentication:
        return AsyncAuthentication(self._raw_client, self._server, self._auth)

    @cached_property
    def balances(self) -> AsyncBalances:
        return AsyncBalances(self._raw_client, self._server, self._auth)

    @cached_property
    def beneficiaries(self) -> AsyncBeneficiaries:
        return AsyncBeneficiaries(self._raw_client, self._server, self._auth)

    @cached_property
    def customers(self) -> AsyncCustomers:
        return AsyncCustomers(self._raw_client, self._server, self._auth)

    @cached_property
    def payment_intents(self) -> AsyncPaymentIntents:
        return AsyncPaymentIntents(self._raw_client, self._server, self._auth)

    @cached_property
    def payouts(self) -> AsyncPayouts:
        return AsyncPayouts(self._raw_client, self._server, self._auth)

    @cached_property
    def refunds(self) -> AsyncRefunds:
        return AsyncRefunds(self._raw_client, self._server, self._auth)

    @cached_property
    def transfers(self) -> AsyncTransfers:
        return AsyncTransfers(self._raw_client, self._server, self._auth)

    async def aclose(self) -> None:
        await self._raw_client.http_client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, exc_tb: TracebackType | None
    ) -> None:
        await self.aclose()


AsyncClient = AsyncAirwallexClient
