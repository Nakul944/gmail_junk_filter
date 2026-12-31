"""
takes input from rules.py
calculate score and assigns them category

indicators = {
      "is_special_sender" : is_special_sender,
      "junk_body" : bool(body_matches),
      "junk_subject" : bool(subject_matches),
      "academic_spam" : bool(academic_spam),
      "financial_scam" : bool(financial_scam),
      "phishing" : bool(phishing)
    }

"""


def calc_score(rules_dict):
    
    indicators = rules_dict.get("indicators", {})
    score = 0
    
    
    
    if indicators.get("is_junk_sender"):
        score += 25
    
    if indicators.get("junk_body"):
        score += 20
    
    if indicators.get("junk_subject"):
        score += 15
    
    if indicators.get("academic_spam"):
        score += 15
    
    if indicators.get("financial_scam"):
        score += 25
    
    if indicators.get("phishing"):
        score += 30
    
    return score
    


def classifier(rules_dict):
    
    score = calc_score(rules_dict)
    
    category = ""
    
    if score <= 24:
      category = "normal"
    elif score >= 25 and score <= 49:
      category =  "suspicious"
    elif score >= 50 and score <= 74:
      category = "highly suspicious"
    else:
      category = "junk"
    
    # need owner review ? 
    requires_review = score >= 25
    
    classified_dict = rules_dict.copy()
    
    classified_dict["category"] = category
    
    classified_dict["score"] = min(score, 100)
    
    classified_dict["requires_review"] = requires_review
    
    return classified_dict