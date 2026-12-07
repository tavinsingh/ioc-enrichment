# Import the provider result type and the list of possible verdicts.
from app.models import ProviderResult, Verdict

# A score of 75 or more means "malicious".
MALICIOUS_AT = 75
# A score of 25 or more (but under 75) means "suspicious".
SUSPICIOUS_AT = 25


# Combine all provider results into one score and one verdict.
def score_results(results: list[ProviderResult]) -> tuple[int | None, Verdict]:
    # Docstring: explains why the worst (highest) score is used.
    """Take the worst score any provider reported. Simple and conservative:
    in a SOC, a missed threat costs more than an extra analyst look."""
    # Collect the scores from providers that succeeded and actually returned a score.
    scores = [r.score for r in results if r.ok and r.score is not None]
    # If there are no usable scores at all...
    if not scores:
        # ...there's no score, and the verdict is "unknown".
        return None, Verdict.unknown
    # Take the highest (most dangerous) score.
    worst = max(scores)
    # If it's at or above the malicious threshold...
    if worst >= MALICIOUS_AT:
        # ...return it with a "malicious" verdict.
        return worst, Verdict.malicious
    # Otherwise, if it's at or above the suspicious threshold...
    if worst >= SUSPICIOUS_AT:
        # ...return it with a "suspicious" verdict.
        return worst, Verdict.suspicious
    # Anything lower counts as "benign".
    return worst, Verdict.benign
