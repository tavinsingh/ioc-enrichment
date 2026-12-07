# Import lru_cache, a decorator that remembers a function's return value so it only runs once.
from functools import lru_cache

# Import the base class for settings that load from environment variables, plus its config helper.
from pydantic_settings import BaseSettings, SettingsConfigDict


# Define the app's settings. Each field is filled from an environment variable with the same name.
class Settings(BaseSettings):
    # Also read values from the .env file, and ignore any variables in it that aren't fields here.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Required: the secret clients must send to use the API (loaded from SERVICE_API_KEY).
    service_api_key: str  # clients must send this in the X-API-Key header
    # Optional AbuseIPDB key. If it's missing, the AbuseIPDB provider is turned off.
    abuseipdb_api_key: str | None = None
    # Optional VirusTotal key. If it's missing, the VirusTotal provider is turned off.
    virustotal_api_key: str | None = None
    # How many seconds to wait for a threat-intel API before giving up (default 10).
    http_timeout_seconds: float = 10.0


# Cache the result so the .env file and environment are only read the first time this is called.
@lru_cache
# Return the app's settings; every later call returns the same cached Settings object.
def get_settings() -> Settings:
    # Build the Settings object, which reads and validates the environment variables.
    return Settings()
