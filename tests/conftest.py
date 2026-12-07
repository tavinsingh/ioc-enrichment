# Import os, used to set environment variables for the tests.
import os

# Import pytest, the test framework.
import pytest

# Import FastAPI's test client, which sends requests to the app without starting a real server.
from fastapi.testclient import TestClient

# Use "test-key" as the service API key, unless SERVICE_API_KEY is already set.
os.environ.setdefault("SERVICE_API_KEY", "test-key")
# Remove any real AbuseIPDB key so the tests never call the real API.
os.environ.pop("ABUSEIPDB_API_KEY", None)
# Remove any real VirusTotal key for the same reason.
os.environ.pop("VIRUSTOTAL_API_KEY", None)

# Import the app. This comes after the environment changes above, so the app sees them.
from app.main import app

# Import the indicator types and the provider result model.
from app.models import IOCType, ProviderResult


# A fake provider the tests can control.
class FakeProvider:
    # Docstring: why this class exists.
    """Stands in for a real threat-intel API so tests never hit the network."""

    # Create a fake with a name, the score it should return, and the types it supports (IPs by default).
    def __init__(self, name: str, score: int | None, supported=(IOCType.ip,)):
        # Save all three values on the object in one line.
        self.name, self.score, self.supported = name, score, supported

    # Say whether this fake handles a given indicator type.
    def supports(self, ioc_type):
        # True if the type is in the supported list.
        return ioc_type in self.supported

    # Pretend to look up an indicator.
    async def lookup(self, client, value, ioc_type):
        # Return a successful result with the preset score, without touching the network.
        return ProviderResult(provider=self.name, ok=True, score=self.score)


# Register a fixture: any test that takes a `client` argument gets the value this yields.
@pytest.fixture
# Provide a test client for the app.
def client():
    # Open the test client; using `with` runs the app's startup and shutdown code.
    with TestClient(app) as c:  # runs the lifespan
        # Give the client to the test; cleanup runs after the test finishes.
        yield c


# The header to send for an authorized request, using the test key set above.
AUTH = {"X-API-Key": "test-key"}
