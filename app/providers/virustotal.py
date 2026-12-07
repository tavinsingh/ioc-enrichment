# Import ClassVar, which marks an attribute as belonging to the class rather than to each instance.
from typing import ClassVar

# Import httpx, the HTTP client.
import httpx

# Import the indicator types and the provider result model.
from app.models import IOCType, ProviderResult


# The VirusTotal provider: asks dozens of antivirus engines what they think of an indicator.
class VirusTotal:
    # Docstring: what the provider covers and its public-API limits.
    """IPs, domains and file hashes. Public API: 4 requests/min, 500/day,
    non-commercial use only."""

    # The provider's name, shown in results and on /health.
    name = "virustotal"
    # The base URL of the VirusTotal v3 API.
    base = "https://www.virustotal.com/api/v3"
    # Map each indicator type to its URL path in the VirusTotal API.
    paths: ClassVar[dict[IOCType, str]] = {
        # IPs are looked up under /ip_addresses/<ip>.
        IOCType.ip: "ip_addresses",
        # Domains are looked up under /domains/<domain>.
        IOCType.domain: "domains",
        # Hashes are looked up under /files/<hash>.
        IOCType.hash: "files",
    }

    # Runs when the provider is created; takes the VirusTotal API key.
    def __init__(self, api_key: str):
        # Save the key for use in requests.
        self.api_key = api_key

    # Say whether this provider can handle a given indicator type.
    def supports(self, ioc_type: IOCType) -> bool:
        # It handles any type that has a path in the map above (all three).
        return ioc_type in self.paths

    # Look up one indicator with VirusTotal.
    async def lookup(self, client: httpx.AsyncClient, value: str, ioc_type: IOCType) -> ProviderResult:
        # Send a GET request and wait for the response.
        resp = await client.get(
            # Build the URL, e.g. https://www.virustotal.com/api/v3/domains/example.com.
            f"{self.base}/{self.paths[ioc_type]}/{value}",
            # Send the API key in the "x-apikey" header.
            headers={"x-apikey": self.api_key},
        )
        # 404 means VirusTotal has never seen this indicator...
        if resp.status_code == 404:  # VT has never seen it: not an error, just no data
            # ...which isn't a failure: return a successful result with no score.
            return ProviderResult(provider=self.name, ok=True, score=None, details={"seen": False})
        # Raise an HTTPStatusError for any other 4xx or 5xx (safe_lookup handles it).
        resp.raise_for_status()

        # Get the counts of engine verdicts, e.g. {"malicious": 5, "harmless": 60, ...}.
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        # Count the engines that flagged it as malicious or suspicious (0 if the key is missing).
        flagged = stats.get("malicious", 0) + stats.get("suspicious", 0)
        # Count all the engines; use 1 if the total is 0, to avoid dividing by zero.
        total = sum(stats.values()) or 1
        # Build and return a successful result.
        return ProviderResult(
            # Which provider this came from.
            provider=self.name,
            # The lookup worked.
            ok=True,
            # The score is the percentage of engines that flagged it, rounded to a whole number.
            score=round(100 * flagged / total),
            # Mark it as seen, and include every engine count (** unpacks the stats dict into this one).
            details={"seen": True, **stats},
        )
