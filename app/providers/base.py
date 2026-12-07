# Import asyncio, used to wait between retries without blocking other requests.
import asyncio

# Import the logging module, used to log retry warnings.
import logging

# Import Protocol, used to describe the methods a class must have without making it inherit anything.
from typing import Protocol

# Import httpx, the HTTP client, along with its error types.
import httpx

# Import the indicator types and the provider result model.
from app.models import IOCType, ProviderResult

# Create a logger named after this module (app.providers.base).
log = logging.getLogger(__name__)

# HTTP status codes worth retrying: 429 (rate limited) and 5xx (temporary server errors).
RETRYABLE = {429, 500, 502, 503, 504}


# Describe what every provider must look like. Any class with these members counts as a Provider.
class Provider(Protocol):
    # Every provider has a short name, such as "virustotal".
    name: str

    # Every provider can say whether it handles a given indicator type. (`...` means no body here.)
    def supports(self, ioc_type: IOCType) -> bool: ...

    # Every provider has an async lookup method...
    async def lookup(
        # ...that takes the shared HTTP client, the indicator value and its type...
        self, client: httpx.AsyncClient, value: str, ioc_type: IOCType
    # ...and returns a ProviderResult.
    ) -> ProviderResult: ...


# Call a provider safely: retry temporary failures, and turn every error into a result instead of raising.
async def safe_lookup(
    # The provider to call.
    provider: Provider,
    # The shared HTTP client.
    client: httpx.AsyncClient,
    # The indicator to look up.
    value: str,
    # The indicator's type.
    ioc_type: IOCType,
    # How many extra attempts to make after the first one (default 2, so 3 attempts in total).
    retries: int = 2,
# The function returns a ProviderResult.
) -> ProviderResult:
    # Docstring: explains why this function must never raise.
    """Call a provider with retries and backoff. Never raises: one failing
    provider must not break the whole enrichment."""
    # Loop once per attempt: attempt is 0, 1, 2.
    for attempt in range(retries + 1):
        # Try the lookup.
        try:
            # If it works, return the result straight away.
            return await provider.lookup(client, value, ioc_type)
        # The provider answered with an HTTP error status (4xx or 5xx).
        except httpx.HTTPStatusError as exc:
            # Get the status code, e.g. 429.
            status = exc.response.status_code
            # If this status is worth retrying and attempts remain...
            if status in RETRYABLE and attempt < retries:
                # ...wait as long as the Retry-After header asks, or else 1s, then 2s (exponential backoff).
                delay = float(exc.response.headers.get("Retry-After", 2**attempt))
                # Log a warning saying which provider failed and how long the wait will be.
                log.warning("%s returned %s, retrying in %.1fs", provider.name, status, delay)
                # Pause without blocking other requests, never for more than 10 seconds.
                await asyncio.sleep(min(delay, 10))
                # Go back to the top of the loop for the next attempt.
                continue
            # Not retryable, or out of attempts: return a failed result with the status code.
            return ProviderResult(provider=provider.name, ok=False, error=f"HTTP {status}")
        # Any other HTTP problem, such as a timeout or a refused connection.
        except httpx.HTTPError as exc:
            # If attempts remain...
            if attempt < retries:
                # ...wait 1s, then 2s...
                await asyncio.sleep(2**attempt)
                # ...and try again.
                continue
            # Out of attempts: return a failed result naming the error type, e.g. "ReadTimeout".
            return ProviderResult(provider=provider.name, ok=False, error=type(exc).__name__)
    # Safety net: the loop always returns before reaching here, but just in case, report failure.
    return ProviderResult(provider=provider.name, ok=False, error="retries exhausted")
