"""
Calculate a risk score from rule indicators and assign an email category.
"""


def calc_score(rules_dict):
    indicators = rules_dict.get("indicators", {})
    score = 0

    score_weights = {
        "is_junk_sender": 25,
        "junk_body": 20,
        "junk_subject": 15,
        "academic_spam": 15,
        "financial_scam": 25,
        "phishing": 30,
    }

    for indicator, weight in score_weights.items():
        if indicators.get(indicator):
            score += weight

    return min(score, 100)


def classifier(rules_dict):
    score = calc_score(rules_dict)

    if score < 25:
        category = "normal"
    elif score < 50:
        category = "suspicious"
    elif score < 75:
        category = "highly suspicious"
    else:
        category = "junk"

    classified_dict = rules_dict.copy()
    classified_dict["category"] = category
    classified_dict["score"] = score
    classified_dict["requires_review"] = score >= 25

    return classified_dict
