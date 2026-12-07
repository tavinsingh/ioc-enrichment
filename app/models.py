# Import StrEnum: an enum whose members are also plain strings, so they turn into JSON text cleanly.
from enum import StrEnum

# Import BaseModel (for typed, validated data classes) and Field (to add rules and defaults to a field).
from pydantic import BaseModel, Field


# The kinds of indicator the service understands.
class IOCType(StrEnum):
    # An IPv4 or IPv6 address.
    ip = "ip"
    # A domain name such as example.com.
    domain = "domain"
    # A file hash (MD5, SHA-1 or SHA-256).
    hash = "hash"


# The final answers the service can give about an indicator.
class Verdict(StrEnum):
    # Very likely bad.
    malicious = "malicious"
    # Possibly bad; worth an analyst's look.
    suspicious = "suspicious"
    # No sign of anything bad.
    benign = "benign"
    # No provider had usable data.
    unknown = "unknown"


# The JSON body a client sends to POST /enrich.
class EnrichRequest(BaseModel):
    # The indicator to look up: required (...), 1-256 characters, with an example for the /docs page.
    value: str = Field(..., min_length=1, max_length=256, examples=["118.25.6.39"])


# What one threat-intel provider returned for one lookup.
class ProviderResult(BaseModel):
    # The provider's name, e.g. "virustotal".
    provider: str
    # True if the lookup succeeded, False if it failed.
    ok: bool
    # The provider's risk score on a 0-100 scale, or None if it had no data.
    score: int | None = None  # normalized 0-100, None = provider had no data
    # Any extra facts from the provider; each result gets its own new empty dict by default.
    details: dict = Field(default_factory=dict)
    # A short error message when ok is False, otherwise None.
    error: str | None = None


# The JSON the service sends back from POST /enrich.
class EnrichResponse(BaseModel):
    # The indicator that was looked up, with spaces trimmed.
    value: str
    # The detected kind of indicator: ip, domain or hash.
    type: IOCType
    # The combined verdict across all providers.
    verdict: Verdict
    # The combined score, or None if no provider had data.
    score: int | None
    # The individual result from each provider that was asked.
    results: list[ProviderResult]
