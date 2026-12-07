# Import pytest, the test framework.
import pytest

# Import the indicator-type detection function under test.
from app.ioc import detect_type

# Import the models the tests need.
from app.models import IOCType, ProviderResult, Verdict

# Import the scoring function under test.
from app.scoring import score_results


# Run the test below once for each (value, expected) pair in the list.
@pytest.mark.parametrize(
    # The names of the two arguments each case passes in.
    "value,expected",
    # The test cases.
    [
        # An IPv4 address.
        ("8.8.8.8", IOCType.ip),
        # An IPv6 address.
        ("2001:4860:4860::8888", IOCType.ip),
        # A domain.
        ("example.com", IOCType.domain),
        # A 32-character MD5 hash.
        ("44d88612fea8a8f36de82e1278abb02f", IOCType.hash),  # md5
        # A 64-character SHA-256 hash (here just 64 "a"s).
        ("a" * 64, IOCType.hash),  # sha256
    ],
)
# Check that detect_type identifies each value correctly.
def test_detect_type(value, expected):
    # Pass if the detected type matches the expected one.
    assert detect_type(value) == expected


# Check that text that isn't an indicator is rejected.
def test_detect_type_rejects_junk():
    # The test passes only if the code inside raises a ValueError.
    with pytest.raises(ValueError):
        # This should raise, because "not an ioc" isn't an IP, hash or domain.
        detect_type("not an ioc")


# A short helper that builds a ProviderResult with a given score and success flag.
def _r(score, ok=True):
    # Return a result from a dummy provider named "x".
    return ProviderResult(provider="x", ok=ok, score=score)


# Run the test below once for each (results, verdict) pair in the list.
@pytest.mark.parametrize(
    # The names of the two arguments each case passes in.
    "results,verdict",
    # The test cases.
    [
        # With scores 90 and 10, the higher one decides: malicious.
        ([_r(90), _r(10)], Verdict.malicious),  # worst score wins
        # 30 is between 25 and 75: suspicious.
        ([_r(30)], Verdict.suspicious),
        # 0 is under 25: benign.
        ([_r(0)], Verdict.benign),
        # A provider with no data: unknown.
        ([_r(None)], Verdict.unknown),
        # A failed provider's score is ignored, even a high one: unknown.
        ([_r(99, ok=False)], Verdict.unknown),  # failed providers are ignored
        # No providers at all: unknown.
        ([], Verdict.unknown),
    ],
)
# Check that score_results gives the expected verdict.
def test_score_results(results, verdict):
    # score_results returns (score, verdict); [1] takes the verdict and compares it.
    assert score_results(results)[1] == verdict
