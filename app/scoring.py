"""Turn a list of Findings into one score and a verdict."""
from dataclasses import dataclass

from app.checks import Finding
from app.config import LOW_CONFIDENCE_MARGIN, PHISHING_AT, SUSPICIOUS_AT


@dataclass
class Verdict:
    score: int
    label: str            # "Likely phishing" / "Suspicious" / "Likely legitimate"
    low_confidence: bool  # True when the score is close to a band edge
    findings: list[Finding]


def score_findings(findings: list[Finding]) -> Verdict:
    score = min(100, sum(f.points for f in findings))
    if score >= PHISHING_AT:
        label = "Likely phishing"
    elif score >= SUSPICIOUS_AT:
        label = "Suspicious"
    else:
        label = "Likely legitimate"
    edges = (SUSPICIOUS_AT, PHISHING_AT)
    low = any(abs(score - edge) <= LOW_CONFIDENCE_MARGIN for edge in edges)
    ordered = sorted(findings, key=lambda f: f.points, reverse=True)
    return Verdict(score, label, low, ordered)