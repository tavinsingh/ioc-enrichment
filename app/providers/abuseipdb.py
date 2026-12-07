# Import httpx, the HTTP client.
import httpx

# Import the indicator types and the provider result model.
from app.models import IOCType, ProviderResult


# The AbuseIPDB provider: looks up how often an IP has been reported for abuse.
class AbuseIPDB:
    # Docstring: what the provider covers and its free-tier limit.
    """IP reputation. Free tier: 1,000 checks/day."""

    # The provider's name, shown in results and on /health.
    name = "abuseipdb"
    # The AbuseIPDB API endpoint for checking an IP.
    url = "https://api.abuseipdb.com/api/v2/check"

    # Runs when the provider is created; takes the AbuseIPDB API key.
    def __init__(self, api_key: str):
        # Save the key for use in requests.
        self.api_key = api_key

    # Say whether this provider can handle a given indicator type.
    def supports(self, ioc_type: IOCType) -> bool:
        # AbuseIPDB only handles IP addresses.
        return ioc_type == IOCType.ip

    # Look up one IP address with AbuseIPDB.
    async def lookup(self, client: httpx.AsyncClient, value: str, ioc_type: IOCType) -> ProviderResult:
        # Send a GET request and wait for the response.
        resp = await client.get(
            # To the AbuseIPDB check endpoint.
            self.url,
            # Send the API key in the "Key" header, and ask for a JSON response.
            headers={"Key": self.api_key, "Accept": "application/json"},
            # Pass the IP, and only count reports from the last 90 days.
            params={"ipAddress": value, "maxAgeInDays": 90},
        )
        # Raise an HTTPStatusError if the response is 4xx or 5xx (safe_lookup handles it).
        resp.raise_for_status()
        # Parse the JSON body and take its "data" section.
        data = resp.json()["data"]
        # Build and return a successful result.
        return ProviderResult(
            # Which provider this came from.
            provider=self.name,
            # The lookup worked.
            ok=True,
            # AbuseIPDB's confidence score is already on a 0-100 scale, so use it as is.
            score=data["abuseConfidenceScore"],  # already 0-100
            # Extra context for an analyst. .get() gives None if a field is missing.
            details={
                # How many abuse reports the IP has.
                "total_reports": data.get("totalReports"),
                # The IP's country code, e.g. "CN".
                "country": data.get("countryCode"),
                # The internet provider that owns the IP.
                "isp": data.get("isp"),
                # What the IP is used for, e.g. "Data Center/Web Hosting/Transit".
                "usage_type": data.get("usageType"),
            },
        )
