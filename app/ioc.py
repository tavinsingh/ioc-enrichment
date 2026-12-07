# Import Python's built-in module for parsing and checking IP addresses.
import ipaddress

# Import Python's regular-expression (text pattern matching) module.
import re

# Import the list of indicator types (ip, domain, hash).
from app.models import IOCType

# Pattern for a hash: exactly 32, 40 or 64 hex characters (MD5, SHA-1, SHA-256), and nothing else.
_HASH = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")  # md5 / sha1 / sha256
# Pattern for a domain: at most 253 characters, dot-separated labels of up to 63 letters, digits or
# hyphens (not starting or ending with a hyphen), ending in a 2-63 letter top-level domain like "com".
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9-]{1,63}(?<!-)\.)+[a-zA-Z]{2,63}$")


# Decide which kind of indicator a string is.
def detect_type(value: str) -> IOCType:
    # Docstring: a one-line description of the function.
    """Work out whether a value is an IP, a file hash or a domain."""
    # Remove spaces and newlines from both ends.
    value = value.strip()
    # Try treating the value as an IP address.
    try:
        # Raises ValueError if the value isn't a valid IPv4 or IPv6 address.
        ipaddress.ip_address(value)
        # No error was raised, so it's an IP.
        return IOCType.ip
    # The value isn't an IP...
    except ValueError:
        # ...so do nothing and go on to the next check.
        pass
    # If it matches the hash pattern...
    if _HASH.match(value):
        # ...it's a file hash.
        return IOCType.hash
    # If it matches the domain pattern...
    if _DOMAIN.match(value):
        # ...it's a domain.
        return IOCType.domain
    # It matched nothing, so raise an error; the API turns this into a 422 response.
    raise ValueError(f"Unrecognized indicator: {value!r}")
