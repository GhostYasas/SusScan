"""
scorer.py
Aggregates findings into a 0-100 risk score with diminishing returns.
"""

SEVERITY_WEIGHTS = {"high": 45, "medium": 15, "low": 5}

# Each successive finding is worth less; a pile of noise cannot fake a verdict.
DECAY = (1.0, 0.7, 0.5, 0.35, 0.25, 0.2)

HIGH_TIER = 45
MEDIUM_TIER = 20


def score_findings(all_findings: list, labels: dict = None) -> dict:
    seen, unique = set(), []
    for finding in all_findings:
        message = finding.get("message", "")
        if message in seen:
            continue
        seen.add(message)
        unique.append(finding)

    unique.sort(key=lambda f: -SEVERITY_WEIGHTS.get(f.get("severity", "low"), 0))

    score = 0.0
    for index, finding in enumerate(unique):
        decay = DECAY[min(index, len(DECAY) - 1)]
        score += SEVERITY_WEIGHTS.get(finding.get("severity", "low"), 0) * decay

    score = int(round(min(score, 100)))
    labels = labels or {}

    if score >= HIGH_TIER:
        label = labels.get("high", "HIGH RISK")
    elif score >= MEDIUM_TIER:
        label = labels.get("medium", "MEDIUM RISK")
    elif score > 0:
        label = labels.get("low", "LOW RISK")
    else:
        label = labels.get("clean", "CLEAN — no indicators found")

    return {"score": score, "label": label, "findings": unique}