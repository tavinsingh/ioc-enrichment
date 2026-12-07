# Import asyncio, used to run several provider lookups at the same time.
import asyncio

# Import the logging module, used to print log messages.
import logging

# Import secrets, used to compare API keys safely.
import secrets

# Import a decorator that turns an async generator into a startup/shutdown context manager.
from contextlib import asynccontextmanager

# Import httpx, an HTTP client that supports async requests.
import httpx

# Import FastAPI pieces: dependency injection, the app class, HTTP errors, the request object, and security.
from fastapi import Depends, FastAPI, HTTPException, Request, Security

# Import a helper that reads an API key from a request header.
from fastapi.security import APIKeyHeader

# Import the function that loads settings from .env and the environment.
from app.config import get_settings

# Import the function that works out whether a value is an IP, domain or hash.
from app.ioc import detect_type

# Import the request and response body models for /enrich.
from app.models import EnrichRequest, EnrichResponse

# Import the AbuseIPDB provider.
from app.providers.abuseipdb import AbuseIPDB

# Import the wrapper that calls a provider with retries and never raises.
from app.providers.base import safe_lookup

# Import the VirusTotal provider.
from app.providers.virustotal import VirusTotal

# Import the function that combines provider results into one verdict.
from app.scoring import score_results

# Set up logging so messages at INFO level and above are printed.
logging.basicConfig(level=logging.INFO)


# Mark the function below as the app's startup/shutdown handler.
@asynccontextmanager
# Code before `yield` runs when the server starts; code after it runs when the server stops.
async def lifespan(app: FastAPI):
    # Load the settings (API keys and timeout).
    settings = get_settings()
    # Start with an empty list of enabled providers.
    providers = []
    # If an AbuseIPDB key is set...
    if settings.abuseipdb_api_key:
        # ...turn on the AbuseIPDB provider with that key.
        providers.append(AbuseIPDB(settings.abuseipdb_api_key))
    # If a VirusTotal key is set...
    if settings.virustotal_api_key:
        # ...turn on the VirusTotal provider with that key.
        providers.append(VirusTotal(settings.virustotal_api_key))
    # Store the provider list on the app so the endpoints can reach it.
    app.state.providers = providers
    # Create one HTTP client with the configured timeout; it closes automatically when the block ends.
    async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
        # Store the client on the app so every request reuses its open connections.
        app.state.http = client  # one shared client = connection pooling
        # Hand control to FastAPI: the server handles requests here until it shuts down.
        yield


# Create the FastAPI app with a title and version (shown on /docs) and the startup/shutdown handler.
app = FastAPI(title="IOC Enrichment Service", version="0.1.0", lifespan=lifespan)

# Read the API key from the X-API-Key header. auto_error=False gives None instead of an error if it's missing.
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


# Check that the request has the correct API key; used as a dependency on protected endpoints.
def require_api_key(key: str | None = Security(api_key_header)) -> None:
    # Get the correct key from the settings.
    expected = get_settings().service_api_key
    # If no key was sent, or it doesn't match (compared in constant time to resist timing attacks)...
    if not key or not secrets.compare_digest(key, expected):
        # ...reject the request with 401 Unauthorized.
        raise HTTPException(status_code=401, detail="Invalid or missing API key")

# Health
@app.get("/health")
async def health(request: Request):
    return {"status": "ok", "providers": [p.name for p in request.app.state.providers]}

@app.post("/enrich", response_model=EnrichResponse, dependencies=[Depends(require_api_key)])
# Handle an enrich request. FastAPI parses and validates the JSON body into `body`.
async def enrich(request: Request, body: EnrichRequest) -> EnrichResponse:
    # Trim spaces from the submitted indicator.
    value = body.value.strip()
    # Try to work out what kind of indicator it is.
    try:
        # Get ip, domain or hash.
        ioc_type = detect_type(value)
    # If it isn't any recognized kind...
    except ValueError as exc:
        # ...reply with 422 and the error message, keeping the original error attached for debugging.
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Keep only the providers that can look up this kind of indicator.
    providers = [p for p in request.app.state.providers if p.supports(ioc_type)]
    # Query every provider at the same time instead of one after another.
    # Wait for all the lookups to finish; the results come back in the same order as the providers.
    results = await asyncio.gather(
        # Start one safe lookup per provider, all sharing the same HTTP client.
        *(safe_lookup(p, request.app.state.http, value, ioc_type) for p in providers)
    )
    # Combine the results into one overall score and verdict.
    score, verdict = score_results(list(results))
    # Build and return the response; FastAPI turns it into JSON.
    return EnrichResponse(value=value, type=ioc_type, verdict=verdict, score=score, results=list(results))





'''
# Register a GET /health endpoint (no API key needed).
@app.get("/health")
# Report that the service is up.
async def health(request: Request):
    # Return "ok" plus the names of the enabled providers.
    return {"status": "ok", "providers": [p.name for p in request.app.state.providers]}


# Register POST /enrich: shape the output as EnrichResponse, and require a valid API key first.
@app.post("/enrich", response_model=EnrichResponse, dependencies=[Depends(require_api_key)])
# Handle an enrich request. FastAPI parses and validates the JSON body into `body`.
async def enrich(body: EnrichRequest, request: Request) -> EnrichResponse:
    # Trim spaces from the submitted indicator.
    value = body.value.strip()
    # Try to work out what kind of indicator it is.
    try:
        # Get ip, domain or hash.
        ioc_type = detect_type(value)
    # If it isn't any recognized kind...
    except ValueError as exc:
        # ...reply with 422 and the error message, keeping the original error attached for debugging.
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Keep only the providers that can look up this kind of indicator.
    providers = [p for p in request.app.state.providers if p.supports(ioc_type)]
    # Query every provider at the same time instead of one after another.
    # Wait for all the lookups to finish; the results come back in the same order as the providers.
    results = await asyncio.gather(
        # Start one safe lookup per provider, all sharing the same HTTP client.
        *(safe_lookup(p, request.app.state.http, value, ioc_type) for p in providers)
    )
    # Combine the results into one overall score and verdict.
    score, verdict = score_results(list(results))
    # Build and return the response; FastAPI turns it into JSON.
    return EnrichResponse(value=value, type=ioc_type, verdict=verdict, score=score, results=list(results))
'''